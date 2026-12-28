import { Action1Error } from "../errors.js";

export class ExecutionRejection extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly details?: Record<string, unknown>,
  ) {
    super(message);
  }
}

export function rejectionCode(error: unknown): string {
  if (error instanceof ExecutionRejection) return error.code;
  const message = error instanceof Error ? error.message : "";
  if (/reserved/i.test(message)) return "endpoint_reserved";
  if (/expired/i.test(message)) return "plan_expired";
  if (/inventory|truncat|ambiguous|duplicate update/i.test(message)) return "inventory_incomplete";
  if (/definition|policy changed|profile changed/i.test(message)) return "definition_changed";
  if (/unresolved|overlap|still active|resolution/i.test(message)) return "execution_unresolved";
  return "request_rejected";
}

// Journals and status tools must never contain provider response bodies, script
// contents, arbitrary error codes, or exception text supplied by a dependency.
const preflightMessages = {
  patch_deadline: "The remaining time before the patch deadline is insufficient for this step.",
  patch_revoked: "This patch step is no longer authorized for dispatch.",
  patch_scope_changed: "The captured endpoint scope or selected package evidence changed.",
  patch_profile_unavailable: "The approved patch profile is unavailable.",
  patch_scripts_review_required: "The patch scripts require administrator review.",
  policy_changed: "Execution policy changed or the action is no longer approved.",
  definition_changed:
    "The reviewed definition or patch profile changed. Administrator review is required.",
  approval_expired: "Approval expired before submission.",
  endpoint_scope_mismatch:
    "Endpoint identity or current group membership no longer matches the approved scope.",
  endpoint_protected: "A global exclusion protects the endpoint.",
  endpoint_offline: "The endpoint is disconnected.",
  endpoint_reserved: "The endpoint is reserved by other work.",
  reboot_required: "The endpoint requires a separate authorized reboot.",
  reboot_ineligible: "Reboot eligibility could not be confirmed on a connected workstation.",
  inventory_conflict: "The missing-update summary disagrees with the detailed inventory.",
  inventory_incomplete: "The requested inventory is incomplete or ambiguous.",
  update_eligibility_changed:
    "A selected update is missing, changed, or no longer eligible. Refresh inventory before replanning.",
  execution_unresolved: "Another execution or reboot reservation prevents dispatch.",
  ACTION1_AUTH_FAILED: "Action1 authentication failed.",
  ACTION1_RATE_LIMITED: "Action1 rate-limited a required read.",
  ACTION1_NOT_FOUND: "Action1 could not find a required resource.",
  ACTION1_PERMISSION_DENIED: "Action1 denied access to a required resource.",
  ACTION1_API_ERROR: "A required Action1 API request failed.",
  ACTION1_CONFIG_ERROR: "The Action1 configuration could not be validated.",
  ACTION1_TIMEOUT: "A required Action1 read timed out.",
  request_rejected: "The required check could not be completed. Review before requesting new work.",
};

export interface PreflightFailure {
  stage: "preparation" | "policy" | "definition" | "targets" | "reboot" | "patch" | "dispatch";
  code: keyof typeof preflightMessages;
  message: string;
  httpStatus?: number;
  providerRetryable?: boolean;
}

export function preflightFailure(
  error: unknown,
  stage: PreflightFailure["stage"] = "preparation",
): PreflightFailure {
  const candidate =
    error instanceof Action1Error
      ? error.code
      : error instanceof Error && error.name === "TimeoutError"
        ? "ACTION1_TIMEOUT"
        : rejectionCode(error);
  const code =
    typeof candidate === "string" && Object.hasOwn(preflightMessages, candidate)
      ? (candidate as PreflightFailure["code"])
      : "request_rejected";
  const failure: PreflightFailure = { stage, code, message: preflightMessages[code] };
  if (error instanceof Action1Error) {
    const status = error.status;
    if (status !== undefined && Number.isInteger(status) && status >= 100 && status <= 599)
      failure.httpStatus = status;
    // Describes only the upstream read. Blocked runs never automatically retry.
    failure.providerRetryable = error.retryable === true;
  }
  return failure;
}
