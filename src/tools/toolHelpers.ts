import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { Action1Error, toAction1Error } from "../errors.js";
import type { Evidence, ToolEnvelope } from "../types.js";

export function ok<T>(
  data: T,
  evidence: Evidence[] = [],
  warnings: string[] = [],
): ToolEnvelope<T> {
  return { ok: true, data, evidence, warnings };
}

export function fail(error: unknown): ToolEnvelope<never> {
  const action1Error =
    error instanceof Action1Error
      ? error
      : toAction1Error(error instanceof Error ? error : new Error(String(error)));
  return {
    ok: false,
    error: {
      code: action1Error.code,
      message: action1Error.message,
      retryable: action1Error.retryable,
    },
  };
}

export function asToolResult(payload: unknown): CallToolResult {
  return {
    content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
  };
}
