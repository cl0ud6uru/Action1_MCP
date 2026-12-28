import { z } from "zod";
import { Action1Error } from "../errors.js";
import { identifier } from "../execution/policy.js";
import type { Action1Client } from "./client.js";
import {
  pageOffset,
  projectPage,
  readPage,
  safeSegment,
  scoped,
  verifyOrganization,
} from "./readPage.js";

export const automationStatus = z.enum([
  "Pending",
  "Stopped",
  "Running",
  "Success",
  "Warning",
  "Error",
  "Failed",
  "Completed",
]);
const percentage = z
  .union([z.number(), z.string().regex(/^\d+(?:\.\d+)?$/)])
  .transform(Number)
  .pipe(z.number().min(0).max(100))
  .nullish();
const label = z.string().trim().min(1).max(512);
const time = z.string().max(64).nullish();
const schedule = z.object({
  id: identifier,
  name: label,
  last_run: time,
  next_run: time,
  last_instance: z.string().max(2048).nullish(),
});
const deployment = z.object({
  id: label,
  name: label,
  vendor: label.nullish(),
  version: label.nullish(),
  success_rate: percentage,
  deployment_count: z.number().int().nonnegative().nullish(),
  failure_count: z.number().int().nonnegative().nullish(),
  first_deployed_datetime: time,
  excluded: z.enum(["Yes", "No"]).nullish(),
});
const instance = z.object({
  id: identifier,
  name: label.nullish(),
  status: automationStatus.nullish(),
  start_time: time,
  end_time: time,
  percent_completed: percentage,
  error: z.null().optional(),
  ok: z.literal(true).optional(),
  success: z.literal(true).optional(),
});
const step = z.object({
  // Instance lifecycle events can have a status but no associated action.
  action_id: z.preprocess((value) => (value === "" ? null : value), identifier.nullish()),
  action_name: label.nullish(),
  time,
  status: automationStatus.nullish(),
  description: z.string().nullish(),
  exit_code: z
    .union([z.number(), z.string().regex(/^-?\d+$/)])
    .transform(Number)
    .pipe(z.number().int())
    .nullish(),
});
const result = step.extend({
  id: identifier,
  endpoint_name: label.nullish(),
  percent_completed: percentage,
});
const identities = scoped.extend({
  instance_id: identifier.nullish(),
  schedule_id: identifier.nullish(),
  endpoint_id: identifier.nullish(),
});

function invalid(): never {
  throw new Action1Error("ACTION1_API_ERROR", "Invalid or out-of-scope automation evidence.");
}

// References are evidence only. Extract a validated local ID and never request a returned URL.
function lastInstance(client: Action1Client, org: string, ref?: string | null) {
  if (!ref) return null;
  if (/[?#\\\s]|(?:^|\/)\.{1,2}\//.test(ref)) invalid();
  let path = ref;
  if (!ref.startsWith("/")) {
    const url = URL.parse(ref);
    if (!url || url.username || url.password || !client.isSameApiOrigin(url)) invalid();
    path = url.pathname;
  }
  const match =
    /^\/(?:api\/[34]\.0\/)?(?:API\/)?automations\/instances\/(?:([^/]+)\/)?([^/]+)$/.exec(path);
  if (!match || (match[1] && decodeURIComponent(match[1]) !== org)) invalid();
  return identifier.parse(decodeURIComponent(match[2]!));
}

const categories = [
  ["offline", /offline|disconnected|not connected|not responded/i],
  ["permission", /permission|access denied|unauthorized/i],
  ["timeout", /timeout|timed out/i],
  ["download", /download/i],
  ["install", /install|msi|package/i],
  ["script", /script|powershell/i],
  ["reboot", /reboot/i],
] as const;

// Descriptions can contain entire command lines or script output. Only classify a bounded prefix.
function outcome({ status, description }: z.infer<typeof step>) {
  const upstreamStatus = status ?? null;
  if (status === "Success") return { upstreamStatus, state: "success", failureCategory: null };
  const text = description?.slice(0, 4000) ?? "";
  const failureCategory =
    categories.find(([, pattern]) => pattern.test(text))?.[0] ??
    (status === "Stopped" ? "stopped" : null);
  let state = "unknown";
  if (failureCategory === "offline") state = "offline_deferred";
  else if (status === "Error" || status === "Failed" || status === "Stopped") state = "failure";
  else if (status === "Running" || status === "Pending") state = "pending";
  return { upstreamStatus, state, failureCategory };
}

function stepEvidence(row: z.infer<typeof step>) {
  return {
    ...outcome(row),
    actionId: row.action_id ?? null,
    actionName: row.action_name ?? null,
    time: row.time ?? null,
    exitCode: row.exit_code ?? null,
  };
}

type Page = { limit: number; cursor?: string | undefined };
export type AutomationLookup =
  | ({ kind: "schedules"; query?: string | undefined } & Page)
  | ({ kind: "statuses"; automationId: string } & Page)
  | { kind: "instance"; instanceId: string }
  | ({
      kind: "results";
      instanceId: string;
      status?: z.infer<typeof automationStatus> | undefined;
    } & Page)
  | ({ kind: "steps"; instanceId: string; endpointId: string } & Page);

export async function automationEvidence(
  client: Action1Client,
  organizationId: string,
  lookup: AutomationLookup,
) {
  const org = safeSegment.parse(identifier.parse(organizationId));
  const scheduleId = "automationId" in lookup ? identifier.parse(lookup.automationId) : undefined;
  const instanceId = "instanceId" in lookup ? identifier.parse(lookup.instanceId) : undefined;
  const endpointId = "endpointId" in lookup ? identifier.parse(lookup.endpointId) : undefined;
  const schedules = `automations/schedules/${org}`;
  const run = `automations/instances/${org}/${instanceId}`;
  const warnings = [
    "Recorded automation outcomes do not verify current patch or application state.",
  ];

  function verify(raw: unknown) {
    const row = identities.parse(raw);
    verifyOrganization(row, org);
    if (
      (row.instance_id && instanceId && row.instance_id !== instanceId) ||
      (row.schedule_id && scheduleId && row.schedule_id !== scheduleId) ||
      (row.endpoint_id && endpointId && row.endpoint_id !== endpointId)
    )
      invalid();
    return row;
  }
  if (lookup.kind === "instance") {
    const raw = await client.get(run);
    verify(raw);
    const row = instance.parse(raw);
    if (row.id !== instanceId) invalid();
    return {
      data: {
        organizationId: org,
        instanceId,
        name: row.name ?? null,
        ...outcome({ status: row.status }),
        startTime: row.start_time ?? null,
        endTime: row.end_time ?? null,
        percentCompleted: row.percent_completed ?? null,
        retrievedAt: new Date().toISOString(),
      },
      details: "Action1 automation instance status",
      warnings,
    };
  }
  const path =
    lookup.kind === "schedules"
      ? schedules
      : lookup.kind === "statuses"
        ? `${schedules}/${scheduleId}/deployment-statuses`
        : lookup.kind === "results"
          ? `${run}/endpoint-results`
          : `${run}/endpoint-results/${endpointId}/details`;
  const query = {
    filter: lookup.kind === "schedules" ? lookup.query : undefined,
    last_status: lookup.kind === "results" ? lookup.status : undefined,
  };
  const scope = [path, query];
  const offset = pageOffset(scope, lookup.cursor);
  const page = await readPage(client, path, query, offset, lookup.limit);
  const seen = new Set<string>();
  const { items, meta } = projectPage(page, offset, scope, (raw) => {
    const identity = verify(raw);
    switch (lookup.kind) {
      case "schedules": {
        const row = schedule.parse(raw);
        if (seen.has(row.id) || (identity.schedule_id && row.id !== identity.schedule_id))
          invalid();
        seen.add(row.id);
        return {
          automationId: row.id,
          name: row.name,
          lastRun: row.last_run ?? null,
          nextRun: row.next_run ?? null,
          lastInstanceId: lastInstance(client, org, row.last_instance),
        };
      }
      case "statuses": {
        const row = deployment.parse(raw);
        return {
          updateId: row.id,
          name: row.name,
          vendor: row.vendor ?? null,
          version: row.version ?? null,
          successRate: row.success_rate ?? null,
          deploymentCount: row.deployment_count ?? null,
          failureCount: row.failure_count ?? null,
          excluded: row.excluded ?? null,
          firstDeployedAt: row.first_deployed_datetime ?? null,
        };
      }
      case "results": {
        const row = result.parse(raw);
        if (seen.has(row.id) || (identity.endpoint_id && identity.endpoint_id !== row.id))
          invalid();
        seen.add(row.id);
        if (lookup.status && row.status !== lookup.status) return null;
        return {
          endpointId: row.id,
          endpointName: row.endpoint_name ?? null,
          ...stepEvidence(row),
          percentCompleted: row.percent_completed ?? null,
        };
      }
      case "steps": {
        const row = step.parse(raw);
        if (!row.status && !row.action_id && !row.action_name && row.exit_code == null) invalid();
        return stepEvidence(row);
      }
    }
  });
  if (meta.nextCursor) warnings.push("Continue with nextCursor and the same filters.");
  if (lookup.kind === "steps" || lookup.kind === "results")
    warnings.push("Failure categories are hints inferred from recorded messages.");
  return {
    data: {
      organizationId: org,
      automationId: scheduleId,
      instanceId,
      endpointId,
      [lookup.kind]: items,
      ...meta,
      totalItems: query.last_status ? null : page.total,
      complete: offset === 0 && meta.nextCursor === null,
    },
    details: "Action1 automation " + lookup.kind,
    warnings,
  };
}
