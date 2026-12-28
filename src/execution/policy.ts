import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { z } from "zod";

export const identifier = z
  .string()
  .min(1)
  .max(200)
  .regex(/^[A-Za-z0-9_.-]+$/)
  .refine((v) => v.toLowerCase() !== "all" && v !== "." && v !== "..");
const parameterName = z
  .string()
  .regex(/^[A-Za-z][A-Za-z0-9_]{0,63}$/)
  .refine((v) => !/secret|token|password|authorization|credential|api_?key/i.test(v));
export const exactGroupName = z
  .string()
  .min(1)
  .max(200)
  .refine(
    (v) =>
      v === v.trim() &&
      !/[*?]/.test(v) &&
      [...v].every((c) => c.charCodeAt(0) >= 32 && c.charCodeAt(0) !== 127) &&
      v.toLowerCase() !== "all",
    "Use an exact Action1 group name, without wildcards",
  );
export const targetExclusionSchema = z
  .object({
    organizationId: identifier,
    endpointIds: z.array(identifier).max(500).default([]),
    groupNames: z.array(exactGroupName).max(100).default([]),
  })
  .strict()
  .refine(
    (value) => value.endpointIds.length > 0 || value.groupNames.length > 0,
    "A global target exclusion must contain an endpoint or group",
  );
export const entrySchema = z
  .object({
    id: identifier,
    name: z.string().min(1).max(200),
    kind: z.enum(["script", "automation"]),
    sourceId: identifier,
    organizationId: identifier,
    definitionHash: z.string().regex(/^[a-f0-9]{64}$/),
    allowedEndpointIds: z.array(identifier).max(500).default([]),
    allowedGroupNames: z.array(exactGroupName).max(100).default([]),
    maxEndpoints: z.number().int().min(1).max(50).default(5),
    executionWindowMinutes: z.number().int().min(1).max(1440).default(30),
    parameters: z.record(parameterName, z.array(z.string().max(500)).min(1).max(50)).default({}),
  })
  .strict()
  .refine(
    (v) => v.allowedEndpointIds.length > 0 || v.allowedGroupNames.length > 0,
    "At least one endpoint or Action1 group must be allowed",
  )
  .refine(
    (v) => v.kind === "script" || Object.keys(v.parameters).length === 0,
    "Automation parameters are fixed in the reviewed definition",
  );
export const policySchema = z
  .object({
    version: z.literal(1),
    enabled: z.boolean().default(false),
    // One Action1 reboot instance still targets exactly one endpoint. This is
    // the organization-wide number of independently tracked instances allowed
    // to remain unsettled at once.
    rebootConcurrency: z.number().int().min(1).max(10).default(3),
    globalTargetExclusions: z.array(targetExclusionSchema).max(100).default([]),
    actions: z.array(entrySchema).max(100),
  })
  .strict()
  .refine(
    (v) => new Set(v.actions.map((a) => a.id)).size === v.actions.length,
    "Duplicate action IDs",
  )
  .refine(
    (v) =>
      new Set(v.globalTargetExclusions.map((entry) => entry.organizationId)).size ===
      v.globalTargetExclusions.length,
    "Use one global target exclusion entry per organization",
  );
export type ApprovedAction = z.infer<typeof entrySchema>;

/**
 * In-memory authorization for a patch profile that owns its update-selection
 * rules. Synthesised from the profile, with no Action1 source and no pinned
 * hash, because the MCP composes the deployment payload itself from live
 * missing-update evidence. It can never appear in a policy document, since
 * policySchema only accepts entrySchema; that keeps it unreachable from the
 * standalone execution tool.
 */
export interface NativeAuthorization extends Pick<
  ApprovedAction,
  | "id"
  | "name"
  | "organizationId"
  | "allowedEndpointIds"
  | "allowedGroupNames"
  | "maxEndpoints"
  | "executionWindowMinutes"
> {
  kind: "native_updates";
}
export type DispatchEntry = ApprovedAction | NativeAuthorization;
export function isSourced(entry: DispatchEntry): entry is ApprovedAction {
  return entry.kind === "script" || entry.kind === "automation";
}
export type Policy = z.infer<typeof policySchema>;
export function readPolicy(path: string): Policy {
  return policySchema.parse(JSON.parse(readFileSync(path, "utf8")));
}
export function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value !== null && typeof value === "object") {
    return `{${Object.entries(value)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, v]) => `${JSON.stringify(k)}:${canonical(v)}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}
export function fingerprint(value: unknown): string {
  return createHash("sha256").update(canonical(value)).digest("hex");
}
