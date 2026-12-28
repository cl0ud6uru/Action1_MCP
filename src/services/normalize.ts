import { isIPv4 } from "node:net";
import { approvalEvidence, effectiveApproval } from "../action1/approval.js";
import { normalizeReadVersion } from "../action1/compatibility.js";
import { sanitizeObject } from "../security/redact.js";
import type {
  AuditTrailEvent,
  AutomationRun,
  Endpoint,
  MissingUpdate,
  Organization,
} from "../types.js";

function pickString(source: Record<string, unknown>, keys: string[]): string | undefined {
  for (const key of keys) {
    const value = source[key];
    if (typeof value === "string" && value.trim()) {
      return value;
    }
  }
  return undefined;
}

function pickFirstObject(source: Record<string, unknown>, keys: string[]): Record<string, unknown> {
  for (const key of keys) {
    const value = source[key];
    if (Array.isArray(value) && value[0] && typeof value[0] === "object") {
      return value[0] as Record<string, unknown>;
    }
  }
  return {};
}

function stringifyDetails(value: unknown): string | undefined {
  if (typeof value === "string") {
    return value;
  }
  if (value && typeof value === "object") {
    return JSON.stringify(sanitizeObject(value));
  }
  return undefined;
}

// Action1 nests severity counts as objects, e.g. missing_updates: {critical, other}
// and vulnerabilities: {critical, other} (live-validated field shapes).
function endpointCount(
  source: Record<string, unknown>,
  keys: string[],
  field: "missing_updates" | "vulnerabilities",
  key: "critical" | "other",
): number | undefined {
  const nested = source[field];
  const candidates = keys.map((name) => source[name]);
  if (nested && typeof nested === "object")
    candidates.push((nested as Record<string, unknown>)[key]);
  let count: number | undefined;
  for (const candidate of candidates) {
    if (candidate == null) continue;
    if (
      (typeof candidate !== "string" && typeof candidate !== "number") ||
      !/^\d+$/.test(String(candidate)) ||
      !Number.isSafeInteger(Number(candidate))
    )
      return undefined;
    if (count !== undefined && count !== Number(candidate)) return undefined;
    count = Number(candidate);
  }
  return count;
}

function normalizeRebootRequired(source: Record<string, unknown>): boolean | undefined {
  const value = source.reboot_required ?? source.rebootRequired;
  if (typeof value === "boolean") {
    return value;
  }
  if (typeof value === "string") {
    if (/^yes$/i.test(value)) return true;
    if (/^no$/i.test(value)) return false;
  }
  return undefined;
}

function normalizeGroups(source: Record<string, unknown>): string[] | undefined {
  // AD security groups can share a name with a native Action1 group.
  // Only native membership is evidence for group reports.
  const groups = new Set<string>();
  const memberships = source.group_membership;
  if (Array.isArray(memberships)) {
    for (const item of memberships) {
      if (typeof item === "string") {
        groups.add(item);
      } else if (item && typeof item === "object") {
        const name = (item as Record<string, unknown>).name;
        if (typeof name === "string") {
          groups.add(name);
        }
      }
    }
  }

  return groups.size ? [...groups].sort() : undefined;
}

export function normalizeOrganization(raw: unknown): Organization {
  const value = raw as Record<string, unknown>;
  return {
    id: pickString(value, ["id", "organization_id", "org_id"]) ?? "",
    name: pickString(value, ["name", "organization_name"]) ?? "",
    description: pickString(value, ["description"]),
  };
}

export function normalizeEndpoint(raw: unknown): Endpoint {
  const value = raw as Record<string, unknown>;
  const address = pickString(value, ["address"])?.trim();
  return {
    id: pickString(value, ["id", "endpoint_id", "device_id"]) ?? "",
    name: pickString(value, ["name", "endpoint_name", "device_name", "hostname"]) ?? "",
    status: pickString(value, ["status", "connection_status"]),
    ipAddress: address && isIPv4(address) && address !== "0.0.0.0" ? address : undefined,
    platform: pickString(value, ["platform"]),
    os: pickString(value, ["os", "OS", "operating_system"]),
    lastSeen: pickString(value, ["last_seen", "lastSeen", "last_checkin", "last_contact"]),
    user: pickString(value, ["user", "last_logged_on_user", "logged_on_user", "username"]),
    missingCriticalUpdates: endpointCount(
      value,
      ["missing_critical_updates", "missingCriticalUpdates"],
      "missing_updates",
      "critical",
    ),
    missingOtherUpdates: endpointCount(
      value,
      ["missing_other_updates", "missingOtherUpdates"],
      "missing_updates",
      "other",
    ),
    criticalVulnerabilities: endpointCount(
      value,
      ["critical_vulnerabilities", "criticalVulnerabilities"],
      "vulnerabilities",
      "critical",
    ),
    otherVulnerabilities: endpointCount(
      value,
      ["other_vulnerabilities", "otherVulnerabilities"],
      "vulnerabilities",
      "other",
    ),
    updateStatus: pickString(value, ["update_status", "updateStatus"]),
    vulnerabilityStatus: pickString(value, ["vulnerability_status", "vulnerabilityStatus"]),
    rebootRequired: normalizeRebootRequired(value),
    groups: normalizeGroups(value),
  };
}

export function normalizeAuditEvent(raw: unknown): AuditTrailEvent {
  const value = raw as Record<string, unknown>;
  return {
    timestamp: pickString(value, ["timestamp", "time", "created_at", "date"]) ?? "",
    user: pickString(value, ["user", "user_name", "username", "actor", "email"]),
    event: pickString(value, ["event", "event_type", "action", "operation"]),
    objectName: pickString(value, ["objectName", "object_name", "target", "name"]),
    objectId: pickString(value, ["objectId", "object_id", "target_id", "id"]),
    details:
      stringifyDetails(value.details) ??
      pickString(value, ["message", "description", "object_url"]),
  };
}

export function parseSecurityCves(raw: unknown): string[] | undefined {
  const values = typeof raw === "string" ? raw.split(",") : Array.isArray(raw) ? raw : undefined;
  if (!values) return undefined;
  const ids = new Set<string>();
  for (const value of values) {
    if (typeof value !== "string") return undefined;
    const id = value.trim().toUpperCase();
    if (!id) continue;
    if (!/^CVE-\d{4}-\d{4,}$/.test(id) || id.length > 128) return undefined;
    ids.add(id);
  }
  return [...ids];
}

export function normalizeMissingUpdate(raw: unknown, organizationId?: string): MissingUpdate {
  const value = raw as Record<string, unknown>;
  if (Array.isArray(value.versions) && value.versions.length > 1)
    throw new Error("Ambiguous missing update version");
  const version = normalizeReadVersion(
    pickFirstObject(value, ["versions"]),
    pickString(value, ["id"]),
    organizationId,
  );
  // The summary and widget use this field before the package default.
  // Ambiguous scope must never fall back to a global Approved status.
  let organizationApprovalValue: string | undefined;
  if (organizationId && version.scoped_approvals != null) {
    const approval = approvalEvidence.safeParse(version);
    organizationApprovalValue =
      (approval.success && effectiveApproval(organizationId, approval.data)) || "Unknown";
  }

  return {
    id: pickString(value, ["id"]) ?? "",
    name: pickString(value, ["name"]) ?? "",
    vendor: pickString(value, ["vendor"]),
    classification: pickString(value, ["classification"]),
    updateType: pickString(value, ["update_type"]) ?? pickString(version, ["update_type"]),
    kbNumber: pickString(value, ["kb_number"]),
    rebootNeeded: pickString(value, ["reboot_needed"]),
    optional: pickString(value, ["optional"]),
    recommended: pickString(value, ["recommended"]),
    packageStatus: pickString(value, ["status"]),
    version: pickString(version, ["version"]),
    versionId: pickString(version, ["id"]),
    securityCves: parseSecurityCves(version.security_CVE ?? version.security_cves),
    securitySeverity: pickString(version, ["security_severity"]),
    approvalStatus: pickString(version, ["approval_status"]),
    organizationApprovalStatus: organizationApprovalValue,
    releaseDate: pickString(version, ["release_date"]),
    updateSlaDeadline: pickString(version, ["update_sla_deadline"]),
    updateSlaStatus: pickString(version, ["update_sla_status"]),
    versionOutdated: pickString(version, ["version_outdated"]),
    successExitCodes: pickString(version, ["success_exit_codes"]),
    rebootExitCodes: pickString(version, ["reboot_exit_codes"]),
  };
}

export function normalizeAutomationRun(raw: unknown, organizationId?: string): AutomationRun {
  const value = raw as Record<string, unknown>;
  const targets =
    value.targetEndpoints ??
    value.targets ??
    value.endpoints ??
    value.endpoint_names ??
    value.endpointIds ??
    [];
  const targetDetails = Array.isArray(targets)
    ? targets.map((target) =>
        normalizeAutomationTarget(target, targets === value.endpointIds, organizationId),
      )
    : [];
  return {
    ...(typeof value.trigger === "string" && /^scheduled?$/i.test(value.trigger)
      ? { trigger: "scheduled" as const }
      : {}),
    automationName: pickString(value, [
      "automationName",
      "automation_name",
      "name",
      "schedule_name",
    ]),
    automationId: pickString(value, ["automationId", "automation_id", "schedule_id"]),
    runId: pickString(value, [
      "runId",
      "run_id",
      "session_id",
      "execution_id",
      "instance_id",
      "id",
    ]),
    status: pickString(value, ["status", "state"]),
    startedAt: pickString(value, ["startedAt", "started_at", "start_time", "created_at"]) ?? "",
    finishedAt: pickString(value, [
      "finishedAt",
      "finished_at",
      "finish_time",
      "end_time",
      "completed_at",
    ]),
    targetEndpoints: targetDetails.flatMap(({ id, name }) => name ?? id ?? []),
    targetDetails,
  };
}

function normalizeAutomationTarget(raw: unknown, idOnly: boolean, organizationId?: string) {
  const unknown = { id: null, name: null };
  if (typeof raw === "string" && raw.trim())
    return idOnly ? { id: raw, name: null } : { id: null, name: raw };
  if (!raw || typeof raw !== "object") return unknown;
  const value = raw as Record<string, unknown>;
  if (organizationId) {
    const outside = (id: unknown) =>
      typeof id !== "string" || id.toLowerCase() !== organizationId.toLowerCase();
    const scope = value.scope as Record<string, unknown> | undefined;
    if (
      (value.organization_id != null && outside(value.organization_id)) ||
      (scope?.organization_id != null && outside(scope.organization_id)) ||
      (value.organization_ids != null &&
        (!Array.isArray(value.organization_ids) || value.organization_ids.some(outside)))
    )
      return unknown;
  }
  // Group and wildcard targets are not evidence for any individual endpoint.
  if (value.type != null && value.type !== "Endpoint") return unknown;
  if (value.id != null && value.endpoint_id != null && value.id !== value.endpoint_id)
    return unknown;
  return {
    id: pickString(value, ["endpoint_id", "id"]) ?? null,
    name: pickString(value, ["name", "endpoint_name", "hostname"]) ?? null,
  };
}
