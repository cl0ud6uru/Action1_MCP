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

function pickNumber(source: Record<string, unknown>, keys: string[]): number | undefined {
  for (const key of keys) {
    const value = source[key];
    if (typeof value === "number") {
      return value;
    }
    if (typeof value === "string" && value.trim() && !Number.isNaN(Number(value))) {
      return Number(value);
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
    return JSON.stringify(value);
  }
  return undefined;
}

function pickMissingUpdateCount(
  source: Record<string, unknown>,
  key: "critical" | "other",
): number | undefined {
  const missingUpdates = source.missing_updates;
  if (!missingUpdates || typeof missingUpdates !== "object") {
    return undefined;
  }

  const value = (missingUpdates as Record<string, unknown>)[key];
  if (typeof value === "number") {
    return value;
  }
  if (typeof value === "string" && value.trim() && !Number.isNaN(Number(value))) {
    return Number(value);
  }
  return undefined;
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

  const adGroups = source.AD_security_groups;
  if (Array.isArray(adGroups)) {
    for (const item of adGroups) {
      if (typeof item === "string") {
        groups.add(item);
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
  return {
    id: pickString(value, ["id", "endpoint_id", "device_id"]) ?? "",
    name: pickString(value, ["name", "endpoint_name", "device_name", "hostname"]) ?? "",
    status: pickString(value, ["status", "connection_status"]),
    platform: pickString(value, ["platform"]),
    os: pickString(value, ["os", "OS", "operating_system"]),
    lastSeen: pickString(value, ["last_seen", "lastSeen", "last_checkin", "last_contact"]),
    user: pickString(value, ["user", "last_logged_on_user", "logged_on_user", "username"]),
    missingCriticalUpdates:
      pickNumber(value, ["missing_critical_updates", "missingCriticalUpdates"]) ??
      pickMissingUpdateCount(value, "critical"),
    missingOtherUpdates:
      pickNumber(value, ["missing_other_updates", "missingOtherUpdates"]) ??
      pickMissingUpdateCount(value, "other"),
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
    raw,
  };
}

export function normalizeMissingUpdate(raw: unknown, organizationId?: string): MissingUpdate {
  const value = raw as Record<string, unknown>;
  const version = pickFirstObject(value, ["versions"]);
  const scopedApprovals = version.scoped_approvals;
  const organizationApproval =
    Array.isArray(scopedApprovals) && organizationId
      ? scopedApprovals.find(
          (approval) =>
            approval &&
            typeof approval === "object" &&
            (approval as Record<string, unknown>).organization_id === organizationId,
        )
      : undefined;
  const organizationApprovalValue =
    organizationApproval && typeof organizationApproval === "object"
      ? pickString(organizationApproval as Record<string, unknown>, ["status"])
      : undefined;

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

export function normalizeAutomationRun(raw: unknown): AutomationRun {
  const value = raw as Record<string, unknown>;
  const targets =
    value.targetEndpoints ??
    value.targets ??
    value.endpoints ??
    value.endpoint_names ??
    value.endpointIds ??
    [];
  return {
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
    finishedAt: pickString(value, ["finishedAt", "finished_at", "finish_time", "completed_at"]),
    targetEndpoints: Array.isArray(targets) ? targets.map(normalizeAutomationTarget) : [],
    raw,
  };
}

function normalizeAutomationTarget(raw: unknown): string {
  if (typeof raw === "string") {
    return raw;
  }
  if (typeof raw === "number" || typeof raw === "boolean") {
    return String(raw);
  }
  if (raw && typeof raw === "object") {
    const value = raw as Record<string, unknown>;
    return (
      pickString(value, ["name", "endpoint_name", "hostname", "id", "endpoint_id"]) ??
      JSON.stringify(value)
    );
  }
  return "";
}
