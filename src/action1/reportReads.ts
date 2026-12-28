import { z } from "zod";
import { Action1Error } from "../errors.js";
import type { Action1Api } from "./api.js";
import type { Action1Client } from "./client.js";
import { redactSecrets } from "../security/redact.js";
import {
  pageOffset,
  parseReadPage,
  projectPage,
  safeSegment,
  scoped as organizationScope,
  verifyOrganization,
} from "./readPage.js";

const id = safeSegment.refine((value) => /^[A-Za-z0-9][A-Za-z0-9_.:-]*$/.test(value));
const reportId = id.refine((value) => value.toLowerCase() !== "custom");
// Action1 supplies row IDs as URL segments, sometimes with two layers of
// escaping. Check both decoded forms, then retain the original wire spelling.
const reportRowId = z
  .string()
  .min(1)
  .max(1800)
  .regex(/^(?:[A-Za-z0-9_.:~+-]|%[\da-fA-F]{2})+$/)
  .refine((value) => {
    let decoded = value;
    try {
      for (let level = 0; level < 2 && decoded.includes("%"); level++)
        decoded = decodeURIComponent(decoded);
    } catch {
      return false;
    }
    return safeSegment.safeParse(decoded).success && redactSecrets(decoded) === decoded;
  }, "Expected an exact report row ID");
const paging = {
  organizationId: safeSegment.optional(),
  limit: z.number().int().min(1).max(100).default(25),
  cursor: z.string().max(100).optional(),
};
export const catalogInput = z.strictObject({
  ...paging,
  query: z.string().trim().min(1).max(128).optional(),
  categoryId: id.optional(),
});
export const statusInput = z.strictObject({ ...paging, reportId });
export const snapshotInput = statusInput.extend({
  liveOnly: z.boolean().default(false),
  includeDetails: z.boolean().default(false),
});
export const drilldownInput = statusInput.extend({
  liveOnly: z.boolean().default(false),
  parentRowId: reportRowId.describe(
    "Copy the summary rowId unchanged from action1_get_report_snapshot.",
  ),
});

function invalid(): never {
  throw new Action1Error("ACTION1_API_ERROR", "Inconsistent Action1 report evidence.");
}

const definition = z.object({
  type: z.literal("Report"),
  id: reportId,
  name: z.string().trim().min(1).max(256),
  builtin: z.enum(["yes", "no"]).nullish(),
  simple: z.enum(["yes", "no"]).nullish(),
  parent_category: z.string().nullish(),
});

export async function listReports(
  api: Action1Api,
  org: string,
  input: z.infer<typeof catalogInput>,
) {
  if (!(await api.listOrganizations()).some((o) => o.id === org))
    throw new Action1Error("ACTION1_PERMISSION_DENIED", "Organization is not visible.");
  // /reports/all supports subtree only. Bound the source and paginate locally.
  const path = "reports/all";
  const raw = await api.client.get(path, { subtree: "Yes" });
  if (!raw || typeof raw !== "object" || !("items" in raw) || !Array.isArray(raw.items)) invalid();
  const catalog = parseReadPage(api.client, path, raw, 0, 5001);
  if (catalog.nextOffset !== null || catalog.items.length > 5000) invalid();
  const seen = new Set<string>();
  const reports = [];
  for (const entry of catalog.items) {
    if (z.object({ type: z.string() }).parse(entry).type === "ReportCategory") continue;
    const row = definition.parse(entry);
    if (seen.has(row.id)) invalid();
    seen.add(row.id);
    const categoryId = id.safeParse(row.parent_category?.split("/").at(-1)).data ?? null;
    if (input.categoryId && categoryId !== input.categoryId) continue;
    if (input.query && !row.name.toLowerCase().includes(input.query.toLowerCase())) continue;
    reports.push({
      reportId: row.id,
      name: row.name,
      builtin: row.builtin,
      simple: row.simple,
      categoryId,
    });
  }
  const scope = ["reports", org, input.query, input.categoryId, reports.map((r) => r.reportId)];
  const offset = pageOffset(scope, input.cursor);
  const end = offset + input.limit;
  const { items, meta } = projectPage(
    {
      items: reports.slice(offset, end),
      total: reports.length,
      nextOffset: end < reports.length ? end : null,
    },
    offset,
    scope,
    (row) => row,
  );
  return {
    organizationId: org,
    scope: "enterprise",
    reports: items,
    totalItems: reports.length,
    complete: offset === 0 && meta.nextCursor === null,
    ...meta,
  };
}

function timestamp(value: unknown) {
  if (typeof value !== "string") return null;
  const utc = value.replace(/^(\d{4}-\d\d-\d\d)_(\d\d)-(\d\d)-(\d\d)$/, "$1T$2:$3:$4Z");
  return z.iso.datetime({ offset: true }).safeParse(utc).success ? utc : null;
}

function count(raw: unknown) {
  if (
    (typeof raw !== "string" && typeof raw !== "number") ||
    !/^\d+$/.test(String(raw)) ||
    !Number.isSafeInteger(Number(raw))
  )
    return null;
  return Number(raw);
}

function generation(page: Record<string, unknown>, listedErrors?: number | null) {
  const sent = count(page.total_sent_requests);
  const live = count(page.total_live_responses);
  const errors = count(page.total_errors);
  const counters = { sent, live, errors, lastRequery: timestamp(page.last_requery) };
  if (
    sent === null ||
    live === null ||
    errors === null ||
    live + errors > sent ||
    (listedErrors != null && listedErrors !== errors)
  )
    return { ...counters, state: "unknown", unresolvedEndpoints: null };
  const unresolvedEndpoints = sent - live - errors;
  const state = unresolvedEndpoints
    ? "pending"
    : !errors
      ? "complete"
      : !live
        ? "failed"
        : "partial";
  return { ...counters, state, unresolvedEndpoints };
}

function scoped(org: string, report: string, row: unknown, parent?: string) {
  const record = z.record(z.string(), z.unknown()).parse(row);
  verifyOrganization(organizationScope.parse(record), org);
  if (
    (record.report_id != null && record.report_id !== report) ||
    (parent && record.parent_row_id != null && record.parent_row_id !== parent)
  )
    invalid();
  return record;
}

function errorCategory(description: unknown) {
  if (typeof description !== "string") return "unknown";
  const text = description.slice(0, 4000);
  if (/permission|access denied|unauthorized/i.test(text)) return "permission";
  if (/timeout|timed out/i.test(text)) return "timeout";
  if (/offline|not connected/i.test(text)) return "offline";
  if (/script|failed|execution|error code/i.test(text)) return "execution";
  return "unknown";
}

export async function reportStatus(
  client: Action1Client,
  org: string,
  input: z.infer<typeof statusInput>,
) {
  const { reportId, cursor, limit } = input;
  const path = `reportdata/${encodeURIComponent(org)}/${encodeURIComponent(reportId)}`;
  const raw = await client.get(path + "/data", { from: 0, limit: 1 });
  for (const row of parseReadPage(client, path + "/data", raw, 0, 1).items)
    scoped(org, reportId, row);
  const data = scoped(org, reportId, raw);
  const scope = ["report-errors", org, reportId, generation(data)];
  const offset = pageOffset(scope, cursor);
  const errors =
    count(data.total_errors) === 0
      ? { items: [], total: 0, nextOffset: null }
      : parseReadPage(
          client,
          path + "/errors",
          scoped(org, reportId, await client.get(path + "/errors", { from: offset, limit })),
          offset,
          limit,
        );
  const seen = new Set<string>();
  const { items, meta } = projectPage(errors, offset, scope, (value) => {
    const row = scoped(org, reportId, value);
    const errorId = id.parse(row.id);
    if (seen.has(errorId)) invalid();
    seen.add(errorId);
    return {
      errorId,
      category: errorCategory(row.description),
      endpointId: id.nullish().parse(row.endpoint_id) ?? null,
      timestamp: timestamp(row.timestamp),
    };
  });
  const total = errors.total ?? (errors.nextOffset === null ? offset + errors.items.length : null);
  const summary = generation(data, total);
  if (
    summary.errors !== null &&
    errors.nextOffset !== null &&
    errors.nextOffset >= summary.errors
  ) {
    summary.state = "unknown";
    summary.unresolvedEndpoints = null;
  }
  return {
    organizationId: org,
    reportId,
    generation: summary,
    errors: items,
    totalItems: total,
    complete: offset === 0 && meta.nextCursor === null && summary.state === "complete",
    ...meta,
  };
}

// Report authors choose arbitrary labels and values. Only allow known status values and
// numeric counts. A column that looks like an identity is never proof of device identity.
const cellRules = new Map([
  ["Installation Status", /^(?:installed|not installed|unknown)$/i],
  ["Update Status", /^(?:up to date|outdated|update available|unknown)$/i],
  ["Service State", /^(?:running|stopped|paused|unknown)$/i],
  ["Service Status", /^(?:running|stopped|paused|unknown)$/i],
  ["Security Severity", /^(?:critical|important|moderate|low|unspecified)$/i],
  ["Reboot Required", /^(?:yes|no|unknown)$/i],
]);

function projectCells(value: unknown) {
  const source = z.record(z.string(), z.unknown()).parse(value);
  const fields: Record<string, string | number> = {};
  for (const [key, rule] of cellRules) {
    const cell = source[key];
    if (typeof cell === "string" && rule.test(cell)) fields[key] = cell;
  }
  for (const key of ["Count", "Endpoints", "Computers"]) {
    const number = count(source[key]);
    if (number !== null) fields[key] = number;
  }
  return fields;
}

export async function reportRows(
  client: Action1Client,
  org: string,
  input: z.infer<typeof snapshotInput> | z.infer<typeof drilldownInput>,
) {
  const { reportId, limit, cursor, liveOnly } = input;
  const parent = "parentRowId" in input ? reportRowId.parse(input.parentRowId) : undefined;
  const details = "includeDetails" in input && input.includeDetails;
  const path =
    `reportdata/${encodeURIComponent(org)}/${encodeURIComponent(reportId)}/data` +
    (parent ? `/${parent}/drilldown` : "");
  const scope = ["report-rows", org, reportId, parent, details, liveOnly];
  const offset = pageOffset(scope, cursor);
  const raw = await client.get(path, {
    from: offset,
    limit,
    ...(liveOnly ? { live_only: "yes" } : {}),
    ...(details ? { details: "yes" } : {}),
  });
  const data = scoped(org, reportId, raw, parent);
  const page = parseReadPage(client, path, data, offset, limit);
  const seen = new Set<string>();
  const { items, meta } = projectPage(page, offset, scope, (item) => {
    const row = scoped(org, reportId, item, parent);
    const rowId = reportRowId.parse(row.id);
    if (seen.has(rowId)) invalid();
    seen.add(rowId);
    const responseType = z.enum(["live", "cache"]).nullish().parse(row.response_type) ?? "unknown";
    if (liveOnly && responseType !== "live") return null;
    return {
      rowId,
      fields: projectCells(row.fields),
      responseType,
      lastRefresh: timestamp(row.last_refresh),
      hasDrilldown: typeof row.drilldown === "string" && row.drilldown.length > 0,
    };
  });
  const summary = generation(data);
  return {
    organizationId: org,
    reportId,
    parentRowId: parent,
    generation: summary,
    totalItems: liveOnly ? null : page.total,
    complete: offset === 0 && meta.nextCursor === null && summary.state === "complete" && !liveOnly,
    returned: {
      live: items.filter((r) => r.responseType === "live").length,
      cached: items.filter((r) => r.responseType === "cache").length,
      unknown: items.filter((r) => r.responseType === "unknown").length,
    },
    rows: items,
    ...meta,
  };
}
