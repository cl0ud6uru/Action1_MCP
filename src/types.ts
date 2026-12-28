export type ErrorCode =
  | "ACTION1_AUTH_FAILED"
  | "ACTION1_RATE_LIMITED"
  | "ACTION1_NOT_FOUND"
  | "ACTION1_PERMISSION_DENIED"
  | "ACTION1_API_ERROR"
  | "ACTION1_CONFIG_ERROR";

export type ToolEnvelope<T> =
  | {
      ok: true;
      data: T;
      evidence: Evidence[];
      warnings: string[];
    }
  | {
      ok: false;
      retryAfterSeconds?: number;
      error: {
        code: ErrorCode;
        message: string;
        retryable: boolean;
      };
    };

export interface Evidence {
  source: "automation_history" | "audit_trail" | "action1_api" | "derived";
  timestamp?: string | undefined;
  event?: string | undefined;
  details: string;
}

export interface Organization {
  id: string;
  name: string;
  description?: string | undefined;
}

export interface Endpoint {
  id: string;
  name: string;
  status?: string | undefined;
  ipAddress?: string | undefined;
  platform?: string | undefined;
  os?: string | undefined;
  lastSeen?: string | undefined;
  user?: string | undefined;
  missingCriticalUpdates?: number | undefined;
  missingOtherUpdates?: number | undefined;
  criticalVulnerabilities?: number | undefined;
  otherVulnerabilities?: number | undefined;
  updateStatus?: string | undefined;
  vulnerabilityStatus?: string | undefined;
  rebootRequired?: boolean | undefined;
  groups?: string[] | undefined;
}

export interface AuditTrailEvent {
  timestamp: string;
  user?: string | undefined;
  event?: string | undefined;
  objectName?: string | undefined;
  objectId?: string | undefined;
  details?: string | undefined;
  raw?: unknown | undefined;
}

export interface MissingUpdate {
  id: string;
  name: string;
  vendor?: string | undefined;
  classification?: string | undefined;
  updateType?: string | undefined;
  kbNumber?: string | undefined;
  rebootNeeded?: string | undefined;
  optional?: string | undefined;
  recommended?: string | undefined;
  packageStatus?: string | undefined;
  version?: string | undefined;
  versionId?: string | undefined;
  securityCves?: string[] | undefined;
  securitySeverity?: string | undefined;
  approvalStatus?: string | undefined;
  organizationApprovalStatus?: string | undefined;
  releaseDate?: string | undefined;
  updateSlaDeadline?: string | undefined;
  updateSlaStatus?: string | undefined;
  versionOutdated?: string | undefined;
  successExitCodes?: string | undefined;
  rebootExitCodes?: string | undefined;
}

export interface AutomationRun {
  trigger?: "scheduled";
  automationName?: string | undefined;
  automationId?: string | undefined;
  runId?: string | undefined;
  status?: string | undefined;
  startedAt: string;
  finishedAt?: string | undefined;
  targetEndpoints: string[];
  targetDetails?: { id: string | null; name: string | null }[];
  raw?: unknown | undefined;
}
