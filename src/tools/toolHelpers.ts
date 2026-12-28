import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { Action1Error, toAction1Error } from "../errors.js";
import { action1ToolOutputSchema } from "../mcp/contract.js";
import type { Logger } from "../logger.js";
import { sanitizeObject } from "../security/redact.js";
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
    ...(action1Error.retryAfterSeconds !== undefined
      ? { retryAfterSeconds: action1Error.retryAfterSeconds }
      : {}),
    error: {
      code: action1Error.code,
      message: action1Error.message,
      retryable: action1Error.retryable,
    },
  };
}

export interface ToolResultOptions {
  /** Full machine-readable payload for an MCP App/widget. */
  structured?: boolean;
  /** Smaller payload intended for the model-facing text channel. */
  modelPayload?: unknown;
  /** Preserve the historical pretty-printed, full text response temporarily. */
  legacyFullText?: boolean;
}

export function asToolResult(
  payload: unknown,
  options: boolean | ToolResultOptions = false,
): CallToolResult {
  const normalized = typeof options === "boolean" ? { structured: options } : options;
  const textPayload = normalized.legacyFullText ? payload : (normalized.modelPayload ?? payload);
  const content: CallToolResult["content"] = [
    {
      type: "text",
      text: normalized.legacyFullText
        ? JSON.stringify(textPayload, null, 2)
        : JSON.stringify(textPayload),
    },
  ];
  if (normalized.structured && payload !== null && typeof payload === "object") {
    return { content, structuredContent: payload as Record<string, unknown> };
  }
  return { content };
}

export const readOnlyTool = {
  outputSchema: action1ToolOutputSchema,
  annotations: {
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: true,
  },
};

// Do not echo upstream bodies, validation inputs or error messages. Evidence
// readers must also select their public fields before using this wrapper.
export async function readEvidence(
  name: string,
  logger: Logger,
  read: () => Promise<{ data: unknown; warnings: string[]; details: string }>,
): Promise<CallToolResult> {
  try {
    const { data, warnings, details } = await read();
    const result = sanitizeObject(ok(data, [{ source: "action1_api", details }], warnings));
    logger.info("mcp_tool_call", { name, ok: true, warningCount: warnings.length });
    return asToolResult(result, true);
  } catch (error) {
    const api = error instanceof Action1Error ? error : undefined;
    const code = api?.code ?? "ACTION1_API_ERROR";
    logger.warn("mcp_tool_call", { name, ok: false, code });
    const message =
      code === "ACTION1_CONFIG_ERROR"
        ? "Check the organization ID and filters. Restart without a cursor if it expired."
        : "Action1 evidence was unavailable or inconsistent.";
    return {
      ...asToolResult(
        {
          ...fail(new Action1Error(code, message, api?.retryable ?? false)),
          retryAfterSeconds: api?.retryAfterSeconds,
        },
        true,
      ),
      isError: true,
    };
  }
}
