import { z } from "zod";
import { Action1Error } from "../errors.js";
import { identifier } from "../execution/policy.js";
import { redactSecrets } from "../security/redact.js";
import type { Action1Client } from "./client.js";
import { cveIdSchema } from "./cveExposure.js";
import {
  pageOffset,
  projectPage,
  readPage,
  safeSegment,
  scoped,
  verifyOrganization,
} from "./readPage.js";

const paging = {
  organizationId: identifier.optional().describe("Exact Action1 organization ID"),
  cursor: z
    .string()
    .min(1)
    .max(128)
    .optional()
    .describe("nextCursor from the same tool and filters"),
  limit: z.number().int().min(1).max(100).default(25).describe("Maximum source rows per page"),
};
const severity = z.enum(["Critical", "High", "Medium", "Low"]);
const membership = z.enum(["Yes", "No"]);
const status = z.enum(["Overdue", "Due_soon", "Due_later", "Control_applied"]);

export const vulnerabilitiesInput = z
  .strictObject({
    ...paging,
    endpointId: identifier.optional().describe("Exact endpoint ID from endpoint inventory"),
    cveIds: z
      .array(cveIdSchema)
      .min(1)
      .max(20)
      .refine((ids) => new Set(ids).size === ids.length, "Supply unique CVE IDs")
      .optional(),
    severity: severity.optional().describe("Exact Action1 severity category"),
    cisaKev: membership
      .optional()
      .describe("Explicit CISA Known Exploited Vulnerabilities membership"),
    remediable: z
      .boolean()
      .optional()
      .describe("Filter by reported update availability. Unknowns match neither value."),
    remediationStatus: z
      .enum([...status.options, "Overdue_due_soon", "All_except_control_applied"])
      .optional(),
    remediationDaysMin: z.number().int().nonnegative().optional(),
    remediationDaysMax: z.number().int().nonnegative().optional(),
  })
  .refine(
    ({ remediationDaysMin: min, remediationDaysMax: max }) =>
      min === undefined || max === undefined || min <= max,
    "remediationDaysMin must not exceed remediationDaysMax",
  );

export const remediationsInput = z.strictObject({
  ...paging,
  cveId: cveIdSchema.describe("Exact CVE ID whose recorded compensating controls should be read"),
});

const text = z.string().trim().min(1).max(512).transform(redactSecrets);
const availableText = text.nullish().transform((v) => (v === "N/A" ? null : (v ?? null)));
const count = z
  .union([z.number(), z.string().regex(/^\d+$/)])
  .transform(Number)
  .pipe(z.number().int().nonnegative())
  .nullish();
const score = z
  .union([z.number(), z.string().regex(/^\d+(?:\.\d+)?$/)])
  .transform(Number)
  .pipe(z.number().min(0).max(10))
  .or(z.literal("N/A").transform(() => null))
  .nullish();

const product = z.object({
  product_name: text,
  platform: z.enum(["Windows", "Mac", "Linux"]).nullish(),
  endpoints_count: count,
  versions: z
    .array(z.object({ version: text }))
    .max(2000)
    .nullish(),
  available_updates: z
    .array(
      z.object({
        package_id: text,
        version_id: text,
        version: text.nullish(),
      }),
    )
    .max(2000)
    .nullish(),
});
const vulnerability = scoped.extend({
  endpoint_id: identifier.nullish(),
  cve_id: cveIdSchema,
  base_severity: z.enum([...severity.options, "None"]).nullish(),
  cvss_score: score,
  cisa_kev: membership.nullish(),
  published_date: availableText,
  remediation_status: z
    .enum([...status.options, "Due soon", "Due later", "Control applied", "N/A"])
    .nullish(),
  remediation_deadline: availableText,
  endpoints_count: count,
  software: z.array(product).max(2000).nullish(),
});
const remediation = scoped.extend({
  cve_id: cveIdSchema.nullish(),
  remediation_id: text,
  product_name: text,
  creation_date: availableText,
  comment: z.string().max(65_536).transform(redactSecrets).nullish(),
  remediated_by: z.object({ id: text.nullish(), display_name: text.nullish() }).nullish(),
});

function invalidEvidence(): never {
  throw new Action1Error("ACTION1_API_ERROR", "Invalid or out-of-scope vulnerability evidence.");
}

function summarize(row: z.infer<typeof vulnerability>) {
  // Determine availability before limiting the displayed product and update details.
  const software = row.software ?? [];
  const remediable = software.some((p) => p.available_updates?.length)
    ? true
    : software.length > 0 && software.every((p) => p.available_updates?.length === 0)
      ? false
      : null;
  const max = 25;
  let nestedEvidencePartial = software.length > max;
  const affectedProducts = software.slice(0, max).map((p) => {
    const versions = p.versions ?? [];
    const updates = p.available_updates ?? [];
    if (versions.length > max || updates.length > max) nestedEvidencePartial = true;
    return {
      productName: p.product_name,
      platform: p.platform ?? null,
      endpointCount: p.endpoints_count ?? null,
      vulnerableVersions: versions.slice(0, max).map((v) => v.version),
      remediationAvailable: p.available_updates == null ? null : updates.length > 0,
      availableUpdates: updates.slice(0, max).map((u) => ({
        packageId: u.package_id,
        versionId: u.version_id,
        version: u.version ?? null,
      })),
    };
  });
  return {
    cveId: row.cve_id,
    baseSeverity: row.base_severity ?? null,
    cvssScore: row.cvss_score ?? null,
    publishedDate: row.published_date,
    cisaKev: row.cisa_kev ?? null,
    affectedEndpointCount: row.endpoints_count ?? null,
    remediationStatus:
      row.remediation_status === "N/A" ? null : (row.remediation_status?.replace(" ", "_") ?? null),
    remediationDeadline: row.remediation_deadline,
    remediable,
    affectedProducts,
    nestedEvidencePartial,
  };
}

export async function listVulnerabilities(
  client: Action1Client,
  {
    organizationId,
    limit,
    cursor,
    ...filters
  }: z.infer<typeof vulnerabilitiesInput> & { organizationId: string },
) {
  const path = `vulnerabilities/${encodeURIComponent(safeSegment.parse(organizationId))}`;
  const scope = { path, filters };
  const offset = pageOffset(scope, cursor);
  const page = await readPage(
    client,
    path,
    {
      endpoint_id: filters.endpointId,
      CVEIDs: filters.cveIds?.join(","),
      score: filters.severity,
      filter: filters.cisaKev,
      remediation_status: filters.remediationStatus,
      remediation_required_start_day: filters.remediationDaysMin,
      remediation_required_end_day: filters.remediationDaysMax,
    },
    offset,
    limit,
  );
  const seen = new Set<string>();
  const { items, meta } = projectPage(page, offset, scope, (raw) => {
    const parsed = vulnerability.safeParse(raw);
    if (!parsed.success) invalidEvidence();
    const row = parsed.data;
    verifyOrganization(row, organizationId);
    if (
      seen.has(row.cve_id) ||
      (filters.cveIds && !filters.cveIds.includes(row.cve_id)) ||
      (filters.endpointId && row.endpoint_id && row.endpoint_id !== filters.endpointId) ||
      (filters.severity && row.base_severity && row.base_severity !== filters.severity)
    )
      invalidEvidence();
    seen.add(row.cve_id);
    if (filters.cisaKev && row.cisa_kev !== filters.cisaKev) return null;
    const item = summarize(row);
    const requested = filters.remediationStatus;
    const reported = item.remediationStatus;
    if (
      requested &&
      reported &&
      requested !== reported &&
      !(requested === "Overdue_due_soon" && ["Overdue", "Due_soon"].includes(reported)) &&
      !(requested === "All_except_control_applied" && reported !== "Control_applied")
    )
      invalidEvidence();
    if (filters.remediable !== undefined && item.remediable !== filters.remediable) return null;
    if (Buffer.byteLength(JSON.stringify(item)) > 48_000)
      return { ...item, affectedProducts: [], nestedEvidencePartial: true };
    return item;
  });
  const filtered = filters.cisaKev !== undefined || filters.remediable !== undefined;
  const truncated = items.some((item) => item.nestedEvidencePartial);
  const warnings = ["Vulnerability inventory scan time is unknown."];
  if (filtered)
    warnings.push(
      "Local filters exclude unknown values. The matching total is unknown. Follow nextCursor even on empty pages.",
    );
  if (truncated) warnings.push("Product, version or update details were capped.");
  if (meta.nextCursor && !filtered) warnings.push("Continue with nextCursor and the same filters.");
  return {
    data: {
      organizationId,
      filters,
      vulnerabilities: items,
      ...meta,
      totalItems: filtered ? null : page.total,
      complete: offset === 0 && meta.nextCursor === null && !truncated,
    },
    warnings,
  };
}

export async function listVulnerabilityRemediations(
  client: Action1Client,
  {
    organizationId,
    cveId,
    limit,
    cursor,
  }: z.infer<typeof remediationsInput> & { organizationId: string },
) {
  const path = `vulnerabilities/${encodeURIComponent(safeSegment.parse(organizationId))}/${cveIdSchema.parse(cveId)}/remediations`;
  const offset = pageOffset(path, cursor);
  const page = await readPage(client, path, {}, offset, limit);
  const seen = new Set<string>();
  const { items, meta } = projectPage(page, offset, path, (raw) => {
    const parsed = remediation.safeParse(raw);
    if (!parsed.success) invalidEvidence();
    const row = parsed.data;
    verifyOrganization(row, organizationId);
    if ((row.cve_id && row.cve_id !== cveId) || seen.has(row.remediation_id)) invalidEvidence();
    seen.add(row.remediation_id);
    return {
      remediationId: row.remediation_id,
      productName: row.product_name,
      creationDate: row.creation_date,
      comment: row.comment?.slice(0, 1000) ?? null,
      commentTruncated: (row.comment?.length ?? 0) > 1000,
      actorId: row.remediated_by?.id ?? null,
      actorName: row.remediated_by?.display_name ?? null,
    };
  });
  const truncated = items.some((item) => item.commentTruncated);
  const warnings = truncated ? ["Long control comments were truncated."] : [];
  if (meta.nextCursor) warnings.push("Continue with nextCursor and the same CVE.");
  return {
    data: {
      organizationId,
      cveId,
      remediations: items,
      ...meta,
      totalItems: page.total,
      complete: offset === 0 && meta.nextCursor === null && !truncated,
    },
    warnings,
  };
}
