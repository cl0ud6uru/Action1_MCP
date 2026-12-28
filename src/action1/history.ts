import { z } from "zod";
import { Action1Error } from "../errors.js";
import { identifier } from "../execution/policy.js";
import { sanitizeObject } from "../security/redact.js";
import { normalizeAutomationRun } from "../services/normalize.js";
import { parseDateInput } from "../services/time.js";
import type { AutomationRun } from "../types.js";
import type { Action1Client } from "./client.js";
import { action1Paths } from "./endpoints.js";
import {
  pageCursor,
  pageOffset,
  readWindow,
  safeSegment,
  scoped,
  verifyOrganization,
  type ReadWindow,
} from "./readPage.js";

type Query = Record<string, string | number | boolean>;
const exactId = identifier.pipe(safeSegment);
const instance = scoped.extend({
  schedule: z.string().max(2048).nullish(),
  automationId: exactId.nullish(),
  automation_id: exactId.nullish(),
  schedule_id: exactId.nullish(),
});

function invalid(): never {
  throw new Action1Error("ACTION1_API_ERROR", "Invalid automation history evidence.");
}

// A schedule link is evidence only. Extract one ID and never request the returned URL.
function scheduleId(client: Action1Client, org: string, reference: string) {
  if (/[?#\\\s]|(?:^|\/)(?:\.|%2e){1,2}\//i.test(reference)) invalid();
  let path = reference;
  if (!path.startsWith("/")) {
    const url = URL.parse(path);
    if (!url || url.username || url.password || !client.isSameApiOrigin(url)) invalid();
    path = url.pathname;
  }
  const match = /^\/(?:api\/[34]\.0\/|API\/)?automations\/schedules\/([^/]+)\/([^/]+)$/.exec(path);
  if (!match || decodeURIComponent(match[1]!) !== org) invalid();
  return exactId.parse(decodeURIComponent(match[2]!));
}

function historyRow(client: Action1Client, org: string, raw: unknown) {
  const row = instance.parse(raw);
  verifyOrganization(row, org);
  const ids = new Set(
    [row.automationId, row.automation_id, row.schedule_id].filter((id): id is string => !!id),
  );
  if (row.schedule) ids.add(scheduleId(client, org, row.schedule));
  if (ids.size > 1) invalid();
  const run = normalizeAutomationRun(raw, org);
  run.automationId = ids.values().next().value;
  if (run.runId) exactId.parse(run.runId);
  for (const target of run.targetDetails ?? []) {
    if (target.id) exactId.parse(target.id);
  }
  return sanitizeObject(run);
}

export async function listAutomationHistory(
  client: Action1Client,
  organizationId: string,
  query: Query,
  limit = 100,
  cursor?: string,
  filters = query,
) {
  const path = action1Paths.automationInstances(safeSegment.parse(organizationId));
  const scope = [path, filters];
  const offset = pageOffset(scope, cursor);
  const warnings = new Set<string>();
  if (query.endpointId !== undefined) exactId.parse(query.endpointId);
  let window: ReadWindow<AutomationRun>;
  try {
    window = await readWindow(
      client,
      path,
      { endpoint_id: query.endpointId },
      offset,
      limit,
      (raw) => historyRow(client, organizationId, raw),
    );
  } catch (error) {
    const code = error instanceof Action1Error ? error.code : "invalid_evidence";
    return {
      path,
      offset,
      runs: [] as AutomationRun[],
      available: false,
      complete: false,
      nextCursor: null,
      warnings: [
        `Automation history is unavailable (${code}). No conclusion about failures is possible.`,
      ],
    };
  }
  if (window.issue) warnings.add(window.issue);
  if (window.nextOffset !== null)
    warnings.add(
      "Automation history is partial. Continue with action1_get_automation_history for more evidence.",
    );
  const runs = window.items.filter((run) => {
    const matched = matchesAutomationFilter(run, query);
    if (matched === null)
      warnings.add(
        "An automation lacked evidence for the requested time window or filters. Excluded rows may match.",
      );
    if (matched && (!run.runId || !run.status))
      warnings.add("An automation lacks an instance ID or outcome status.");
    return matched === true;
  });
  return {
    path,
    offset,
    runs,
    available: true,
    complete: offset === 0 && !warnings.size,
    nextCursor: pageCursor(scope, window.nextOffset),
    warnings: [...warnings],
  };
}

function sameName(left: string, right: string) {
  const a = left.toLowerCase();
  const b = right.toLowerCase();
  // A short hostname can match an FQDN. Distinct qualified domains remain separate.
  return a === b || ((!a.includes(".") || !b.includes(".")) && a.split(".")[0] === b.split(".")[0]);
}

// A null result means the source cannot establish whether this run matches.
function matchesAutomationFilter(run: AutomationRun, query: Query): boolean | null {
  const time = run.startedAt.replace(/_(\d\d)-(\d\d)-(\d\d)$/, "T$1:$2:$3Z");
  const started = Date.parse(time);
  if (!Number.isFinite(started)) return null;
  if (query.startedAfter && started < parseDateInput(String(query.startedAfter)).getTime())
    return false;
  if (query.startedBefore && started >= parseDateInput(String(query.startedBefore)).getTime())
    return false;
  if (query.automationId && !run.automationId) return null;
  if (query.automationId && run.automationId !== query.automationId) return false;
  if (query.automationName && !run.automationName) return null;
  if (
    query.automationName &&
    !run.automationName?.toLowerCase().includes(String(query.automationName).toLowerCase())
  )
    return false;
  if (query.status && !run.status) return null;
  if (query.status && !run.status?.toLowerCase().includes(String(query.status).toLowerCase()))
    return false;
  if (!query.endpointName && !query.endpointId) return true;

  let unknown = !run.targetDetails?.length;
  for (const { id, name } of run.targetDetails ?? []) {
    if (query.endpointId && id && id !== query.endpointId) continue;
    if (query.endpointName && name && !sameName(name, String(query.endpointName))) continue;
    if ((!query.endpointId || id) && (!query.endpointName || name)) return true;
    unknown = true;
  }
  return unknown ? null : false;
}
