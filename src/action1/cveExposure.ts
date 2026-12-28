import { createHash } from "node:crypto";
import { z } from "zod";
import { Action1Error } from "../errors.js";
import { parseDateInput } from "../services/time.js";
import type { Action1Client } from "./client.js";

export const organizationIdSchema = z
  .string()
  .regex(/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i);
export const cveIdSchema = z
  .string()
  .max(128)
  .regex(/^CVE-[0-9]{4}-[0-9]{4,}$/);

const PAGE_SIZE = 100;
const MAX_PAGES = 20;
const MAX_ROWS = 2000;
const STALE_AFTER_HOURS = 24;
const shortText = z.string().trim().min(1).max(512);
const integer = z
  .union([z.number(), z.string().regex(/^(0|[1-9][0-9]*)$/)])
  .transform(Number)
  .pipe(z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER));
const successfulEnvelope = {
  status: z.enum(["Success", "SUCCESS", "success"]).optional(),
  success: z.literal(true).optional(),
  ok: z.literal(true).optional(),
  error: z.null().optional(),
};
const pageSchema = z.object({
  from: integer,
  limit: integer.refine((n) => n > 0),
  total_items: integer,
  items: z.array(z.unknown()).max(PAGE_SIZE),
  // The abridged envelope is offset based. Never follow an undocumented cursor or URL.
  next_page: z.null().optional(),
  nextPage: z.null().optional(),
  ...successfulEnvelope,
});
const detailSchema = z.object({
  cve_id: cveIdSchema,
  organization_id: organizationIdSchema.optional(),
  published_date: shortText.optional(),
  base_severity: z.enum(["Critical", "High", "Medium", "Low", "None"]).optional(),
  cvss_score: z
    .string()
    .regex(/^(?:10(?:\.0+)?|[0-9](?:\.[0-9]+)?)$/)
    .optional(),
  ...successfulEnvelope,
});
const endpointSchema = z.object({
  endpoint_id: shortText,
  endpoint_name: shortText.optional(),
  organization_id: organizationIdSchema.optional(),
  cve_id: cveIdSchema.optional(),
  last_seen: z.string().nullish(),
  last_scan: z.string().nullish(),
  last_vulnerability_scan: z.string().nullish(),
  software: z
    .array(
      z.object({
        product_name: shortText,
        versions: z
          .array(z.object({ version: shortText }))
          .max(1000)
          .optional(),
      }),
    )
    .max(1000)
    .optional(),
});

type Failure = "authentication_failed" | "forbidden" | "not_found" | "rate_limited" | "unavailable";
type Freshness = "fresh" | "stale" | "unknown";
export interface CveExposure {
  organizationId: string;
  cveId: string;
  status: Failure | "affected" | "no_affected_endpoints" | "partial";
  complete: boolean;
  affectedEndpointCount: number | null;
  observedEndpointCount: number;
  reportedItemCount: number | null;
  detail: {
    cveId: string;
    publishedAt: string | null;
    baseSeverity: string | null;
    cvssScore: number | null;
  } | null;
  endpoints: Array<{
    endpointId: string;
    endpointName: string | null;
    products: { name: string; versions: string[] }[];
    lastSeenAt: string | null;
    lastScanAt: string | null;
    freshness: Freshness;
  }>;
  evidence: {
    retrievedAt: string;
    observedAt: string | null;
    freshness: Freshness;
    staleAfterHours: number;
  };
  issues: Array<{
    source: "detail" | "endpoints";
    code: Failure | "invalid_evidence" | "truncated";
    message: string;
    apiCode?: Action1Error["code"];
    retryable?: boolean;
  }>;
  limitations: string[];
  retryAfterSeconds?: number;
}

function timestamp(value?: string | null): string | null {
  if (
    !value ||
    !/^\d{4}-\d{2}-\d{2}(?:_\d{2}-\d{2}-\d{2}|T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))$/.test(
      value,
    )
  )
    return null;
  try {
    // JavaScript normalizes out-of-range calendar dates (e.g. February 30).
    const day = value.slice(0, 10);
    if (new Date(day + "T00:00:00Z").toISOString().slice(0, 10) !== day) return null;
    return parseDateInput(value).toISOString();
  } catch {
    return null;
  }
}

function freshness(value: string | null, now: number): Freshness {
  const age = value ? now - Date.parse(value) : NaN;
  if (!Number.isFinite(age) || age < 0) return "unknown";
  return age > STALE_AFTER_HOURS * 3_600_000 ? "stale" : "fresh";
}

function failure(error: unknown): Failure {
  if (error instanceof Action1Error) {
    // A token endpoint rejection is authentication evidence, even if it used HTTP 403.
    if (error.code === "ACTION1_AUTH_FAILED" || error.status === 401)
      return "authentication_failed";
    if (error.status === 403) return "forbidden";
    if (error.status === 404) return "not_found";
    if (error.status === 429) return "rate_limited";
  }
  return "unavailable";
}

function recordFailure(result: CveExposure, error: unknown, source: "detail" | "endpoints") {
  const code = failure(error);
  result.status = result.observedEndpointCount > 0 ? "partial" : code;
  result.issues.push({
    source,
    code,
    ...(error instanceof Action1Error ? { apiCode: error.code, retryable: error.retryable } : {}),
    message: {
      authentication_failed:
        "Action1 authentication failed; vulnerability evidence is unavailable.",
      forbidden: "Action1 denied access to this evidence.",
      not_found: "Action1 did not find this requested resource.",
      rate_limited: "Action1 rate-limited the read.",
      unavailable: "Action1 evidence could not be retrieved.",
    }[code],
  });
  if (
    error instanceof Action1Error &&
    code === "rate_limited" &&
    error.retryAfterSeconds !== undefined
  ) {
    result.retryAfterSeconds = error.retryAfterSeconds;
  }
}

/** Return the earlier scan date for merged rows. A missing date on either row keeps freshness unknown. */
function oldest(a: string | null, b: string | null) {
  return a && b ? (a < b ? a : b) : null;
}

export async function getCveExposure(
  client: Pick<Action1Client, "get">,
  organizationId: string,
  cveId: string,
): Promise<CveExposure> {
  organizationIdSchema.parse(organizationId);
  cveIdSchema.parse(cveId);
  const path = `vulnerabilities/${organizationId}/${cveId}`;
  const now = Date.now();
  const result: CveExposure = {
    organizationId,
    cveId,
    status: "partial",
    complete: false,
    affectedEndpointCount: null,
    observedEndpointCount: 0,
    reportedItemCount: null,
    detail: null,
    endpoints: [],
    issues: [],
    evidence: {
      retrievedAt: new Date(now).toISOString(),
      observedAt: null,
      freshness: "unknown",
      staleAfterHours: STALE_AFTER_HOURS,
    },
    limitations: [
      "Exposure reflects visible Action1 vulnerability inventory. Agent last-seen, CVE publication and request time do not establish an endpoint scan time.",
    ],
  };
  const problem = (
    source: "detail" | "endpoints",
    code: "invalid_evidence" | "truncated",
    message: string,
  ) => {
    if (!result.issues.some((issue) => issue.message === message))
      result.issues.push({ source, code, message });
  };
  let raw: unknown;
  try {
    raw = await client.get<unknown>(path);
  } catch (error) {
    recordFailure(result, error, "detail");
    return result;
  }
  const detail = detailSchema.safeParse(raw);
  if (
    !detail.success ||
    detail.data.cve_id !== cveId ||
    (detail.data.organization_id &&
      detail.data.organization_id.toLowerCase() !== organizationId.toLowerCase())
  ) {
    problem("detail", "invalid_evidence", "Action1 returned malformed or mismatched CVE metadata.");
    return result;
  }
  result.detail = {
    cveId,
    publishedAt: timestamp(detail.data.published_date),
    baseSeverity: detail.data.base_severity ?? null,
    cvssScore: detail.data.cvss_score === undefined ? null : Number(detail.data.cvss_score),
  };
  const records = new Map<string, CveExposure["endpoints"][number]>();
  const seenPages = new Set<string>();
  let from = 0;
  let exhausted = false;
  for (let i = 0; i < MAX_PAGES && from < MAX_ROWS; i++) {
    const limit = Math.min(PAGE_SIZE, MAX_ROWS - from);
    try {
      raw = await client.get<unknown>(`${path}/endpoints`, { from, limit });
    } catch (error) {
      recordFailure(result, error, "endpoints");
      break;
    }
    const parsed = pageSchema.safeParse(raw);
    if (
      !parsed.success ||
      parsed.data.from !== from ||
      parsed.data.limit > limit ||
      parsed.data.items.length > parsed.data.limit ||
      from + parsed.data.items.length > parsed.data.total_items
    ) {
      problem(
        "endpoints",
        "invalid_evidence",
        "Affected-endpoint pagination is invalid or discontinuous.",
      );
      break;
    }
    const page = parsed.data;
    if (result.reportedItemCount !== null && result.reportedItemCount !== page.total_items) {
      problem(
        "endpoints",
        "invalid_evidence",
        "Affected-endpoint total changed while reading the inventory.",
      );
      break;
    }
    result.reportedItemCount = page.total_items;
    const signature = createHash("sha256").update(JSON.stringify(page.items)).digest("hex");
    if (seenPages.has(signature) || (!page.items.length && from < page.total_items)) {
      problem(
        "endpoints",
        "invalid_evidence",
        "Affected-endpoint pagination repeated a page or stopped early.",
      );
      break;
    }
    seenPages.add(signature);
    for (const item of page.items) {
      const decoded = endpointSchema.safeParse(item);
      if (
        !decoded.success ||
        (decoded.data.organization_id &&
          decoded.data.organization_id.toLowerCase() !== organizationId.toLowerCase()) ||
        (decoded.data.cve_id && decoded.data.cve_id !== cveId)
      ) {
        problem(
          "endpoints",
          "invalid_evidence",
          "At least one affected-endpoint row was malformed or outside the requested scope.",
        );
        continue;
      }
      const row = decoded.data;
      const scan = timestamp(row.last_vulnerability_scan ?? row.last_scan);
      const seen = timestamp(row.last_seen);
      let entry = records.get(row.endpoint_id);
      if (!entry) {
        entry = {
          endpointId: row.endpoint_id,
          endpointName: row.endpoint_name ?? null,
          products: [],
          lastSeenAt: seen,
          lastScanAt: scan,
          freshness: "unknown",
        };
        records.set(row.endpoint_id, entry);
      } else {
        if (entry.endpointName && row.endpoint_name && entry.endpointName !== row.endpoint_name)
          problem(
            "endpoints",
            "invalid_evidence",
            "Conflicting endpoint names were returned for one ID.",
          );
        entry.endpointName ??= row.endpoint_name ?? null;
        entry.lastSeenAt = oldest(entry.lastSeenAt, seen);
        entry.lastScanAt = oldest(entry.lastScanAt, scan);
      }
      entry.freshness = freshness(entry.lastScanAt, now);
      for (const product of row.software ?? []) {
        let matched = entry.products.find((p) => p.name === product.product_name);
        if (!matched) {
          matched = { name: product.product_name, versions: [] };
          entry.products.push(matched);
        }
        for (const { version } of product.versions ?? [])
          if (!matched.versions.includes(version)) matched.versions.push(version);
      }
    }
    result.observedEndpointCount = records.size;
    from += page.items.length;
    if (from === page.total_items) {
      exhausted = true;
      break;
    }
  }
  if (!exhausted && !result.issues.length)
    problem(
      "endpoints",
      "truncated",
      "Affected-endpoint inventory exceeded the bounded page or item limit.",
    );
  result.endpoints = [...records.values()];
  if (
    result.endpoints.some(
      (row) => !row.products.length || row.products.some((product) => !product.versions.length),
    )
  ) {
    result.limitations.push(
      "Action1 omitted product or version evidence for one or more listed endpoints.",
    );
  }
  result.complete = exhausted && !result.issues.length;
  if (result.complete) {
    result.affectedEndpointCount = records.size;
    result.status = records.size ? "affected" : "no_affected_endpoints";
  }
  if (result.endpoints.length) {
    const scans = result.endpoints.map((e) => e.lastScanAt);
    result.evidence.observedAt = scans.reduce(oldest);
    result.evidence.freshness = result.endpoints.some((e) => e.freshness === "stale")
      ? "stale"
      : result.complete && result.endpoints.every((e) => e.freshness === "fresh")
        ? "fresh"
        : "unknown";
  }
  return result;
}
