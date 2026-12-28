import type { ErrorCode } from "./types.js";
import { redactSecrets } from "./security/redact.js";

export class Action1Error extends Error {
  constructor(
    public readonly code: ErrorCode,
    message: string,
    public readonly retryable = false,
    public readonly status?: number,
    public readonly retryAfterSeconds?: number,
  ) {
    super(redactSecrets(message));
    this.name = "Action1Error";
  }
}

export function toAction1Error(error: unknown): Action1Error {
  if (error instanceof Action1Error) {
    return error;
  }

  if (error instanceof Error) {
    return new Action1Error("ACTION1_API_ERROR", redactSecrets(error.message), false);
  }

  return new Action1Error("ACTION1_API_ERROR", "Unexpected Action1 API error", false);
}
