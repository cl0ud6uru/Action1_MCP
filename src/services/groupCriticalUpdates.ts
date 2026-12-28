import type { AutomationRun, Endpoint, MissingUpdate } from "../types.js";
import { sameEndpointName } from "./endpointName.js";
import { isStale } from "./time.js";

export type EndpointReportStatus =
  | "needs_approval"
  | "needs_normal_deployment"
  | "disconnected"
  | "failed_deployment"
  | "manual_troubleshooting_candidate";

export interface EndpointUpdateDetail {
  endpoint: Endpoint;
  criticalUpdates: MissingUpdate[];
  statuses: EndpointReportStatus[];
  failedUpdateRuns: AutomationRun[];
  unrelatedFailedRuns: AutomationRun[];
}

export interface CriticalUpdateAggregate {
  id: string;
  versionId?: string | undefined;
  name: string;
  version?: string | undefined;
  vendor?: string | undefined;
  approvalStatus?: string | undefined;
  affectedEndpointCount: number;
  affectedEndpoints: string[];
}

export function endpointMatchesGroup(endpoint: Endpoint, groupName: string): boolean {
  const normalizedGroupName = groupName.toLowerCase();
  return (endpoint.groups ?? []).some((group) => group.toLowerCase() === normalizedGroupName);
}

export function criticalMissingEndpoints(endpoints: Endpoint[]): Endpoint[] {
  return endpoints
    .filter((endpoint) => (endpoint.missingCriticalUpdates ?? 0) > 0)
    .sort(
      (a, b) =>
        (b.missingCriticalUpdates ?? 0) - (a.missingCriticalUpdates ?? 0) ||
        String(a.lastSeen ?? "").localeCompare(String(b.lastSeen ?? "")) ||
        a.name.localeCompare(b.name),
    );
}

export function criticalUpdatesOnly(updates: MissingUpdate[]): MissingUpdate[] {
  return updates.filter((update) => /critical/i.test(update.securitySeverity ?? ""));
}

export type MinSeverity = "Critical" | "Important" | "Unspecified" | "All";

const SEVERITY_RANK: Record<string, number> = {
  critical: 3,
  important: 2,
  unspecified: 1,
};

export function updatesMeetingSeverity(
  updates: MissingUpdate[],
  minSeverity: MinSeverity,
): MissingUpdate[] {
  if (minSeverity === "All") return updates;
  const threshold = SEVERITY_RANK[minSeverity.toLowerCase()] ?? 1;
  return updates.filter((u) => {
    const rank = SEVERITY_RANK[(u.securitySeverity ?? "").toLowerCase()];
    return rank !== undefined && rank >= threshold;
  });
}

export function aggregateCriticalUpdates(
  details: EndpointUpdateDetail[],
): CriticalUpdateAggregate[] {
  const aggregates = new Map<string, CriticalUpdateAggregate>();
  const seen = new Set<string>();

  for (const detail of details) {
    for (const update of detail.criticalUpdates) {
      const key = JSON.stringify([update.id, update.versionId, update.version]);
      const approval = update.organizationApprovalStatus ?? update.approvalStatus;
      const existing =
        aggregates.get(key) ??
        ({
          id: update.id,
          versionId: update.versionId,
          name: update.name,
          version: update.version,
          vendor: update.vendor,
          approvalStatus: approval,
          affectedEndpointCount: 0,
          affectedEndpoints: [],
        } satisfies CriticalUpdateAggregate);
      if (existing.approvalStatus !== approval) existing.approvalStatus = "Unknown";
      const occurrence = JSON.stringify([key, detail.endpoint.id]);
      if (seen.has(occurrence)) continue;
      seen.add(occurrence);
      existing.affectedEndpointCount += 1;
      existing.affectedEndpoints.push(detail.endpoint.name);
      aggregates.set(key, existing);
    }
  }

  return [...aggregates.values()].sort(
    (a, b) => b.affectedEndpointCount - a.affectedEndpointCount || a.name.localeCompare(b.name),
  );
}

export function classifyEndpoint(
  endpoint: Endpoint,
  criticalUpdates: MissingUpdate[],
  failedUpdateRuns: AutomationRun[],
  unrelatedFailedRuns: AutomationRun[],
  staleDays: number,
): EndpointReportStatus[] {
  const statuses = new Set<EndpointReportStatus>();
  const stale = isStale(endpoint.lastSeen, staleDays);
  if (isOffline(endpoint) || stale) {
    statuses.add("disconnected");
  }
  if (failedUpdateRuns.length) {
    statuses.add("failed_deployment");
    statuses.add("manual_troubleshooting_candidate");
  }
  if (statuses.has("disconnected")) {
    statuses.add("manual_troubleshooting_candidate");
  }
  if (
    criticalUpdates.some(
      (update) => (update.organizationApprovalStatus ?? update.approvalStatus) === "New",
    )
  ) {
    statuses.add("needs_approval");
  }
  if (
    stale === false &&
    criticalUpdates.length &&
    !statuses.has("manual_troubleshooting_candidate") &&
    !unrelatedFailedRuns.length
  ) {
    statuses.add("needs_normal_deployment");
  }
  return [...statuses];
}

export function failedUpdateRunsForEndpoint(
  endpoint: Endpoint,
  runs: AutomationRun[],
): AutomationRun[] {
  return runs.filter((run) => runTargetsEndpoint(run, endpoint) && isFailedPatchRun(run));
}

export function unrelatedFailedRunsForEndpoint(
  endpoint: Endpoint,
  runs: AutomationRun[],
): AutomationRun[] {
  return runs.filter(
    (run) => runTargetsEndpoint(run, endpoint) && isFailedRun(run) && !isFailedPatchRun(run),
  );
}

export function isFailedPatchRun(run: AutomationRun): boolean {
  return isFailedRun(run) && isPatchRelatedRun(run) && !isIgnoredMaintenanceRun(run);
}

function isFailedRun(run: AutomationRun): boolean {
  return /error|fail|failed/i.test(run.status ?? "");
}

function isPatchRelatedRun(run: AutomationRun): boolean {
  return /\b(deploy updates?|patch|windows update|feature update|software)\b/i.test(
    run.automationName ?? "",
  );
}

function isIgnoredMaintenanceRun(run: AutomationRun): boolean {
  return /\bgpupdate\b/i.test(run.automationName ?? "");
}

function runTargetsEndpoint(run: AutomationRun, endpoint: Endpoint): boolean {
  // Prefer paired identity evidence. A recycled hostname or a device mentioned in
  // the automation title cannot override an explicit target ID.
  if (run.targetDetails) {
    return run.targetDetails.some(({ id, name }) =>
      id ? id === endpoint.id : !!name && sameEndpointName(name, endpoint.name),
    );
  }
  return run.targetEndpoints.some(
    (target) => target === endpoint.id || sameEndpointName(target, endpoint.name),
  );
}

export function isOffline(endpoint: Endpoint): boolean {
  return /offline|disconnect|stale/i.test(endpoint.status ?? "");
}
