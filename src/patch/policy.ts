import { readFileSync } from "node:fs";
import { z } from "zod";
import { exactGroupName, identifier, type NativeAuthorization } from "../execution/policy.js";

export const initialGlobalUpdateExclusions: {
  excludeNames: string[];
  excludePackageIds: string[];
} = {
  excludeNames: ["*VMware*Tools*", "*PDF*XChange*"],
  excludePackageIds: [],
};
export const browserNames = { chrome: "Google Chrome", edge: "Microsoft Edge" } as const;
export type Browser = keyof typeof browserNames;
export const securitySeverities = [
  "Critical",
  "Important",
  "Moderate",
  "Low",
  "Unspecified",
] as const;
export const updateTypes = [
  "Security Updates",
  "Critical - Non-Security",
  "Definition Updates",
  "Feature Updates",
  "Regular Updates",
  "Service Packs",
  "Tools",
  "Update Rollups",
  "Drivers",
  "Upgrades",
  "Unknown",
] as const;
export const updateSources = ["Windows - Mandatory", "Windows - Optional", "Applications"] as const;
export type SecuritySeverity = (typeof securitySeverities)[number];
export type UpdateType = (typeof updateTypes)[number];
export type UpdateSource = (typeof updateSources)[number];
const securitySeveritySchema = z.enum(securitySeverities);
const updateTypeSchema = z.enum(updateTypes);
const updateSourceSchema = z.enum(updateSources);
// Action1 built-in package IDs can contain spaces, commas and parentheses. They
// are JSON object keys in deploy-update payloads, never URL path components.
export const packageIdentifier = z
  .string()
  .min(1)
  .max(500)
  .refine(
    (value) =>
      value === value.trim() &&
      !/[*?]/.test(value) &&
      [...value].every((character) => {
        const code = character.charCodeAt(0);
        return code >= 32 && code !== 127;
      }) &&
      !["all", ".", ".."].includes(value.toLowerCase()),
    "Use an exact Action1 package ID without wildcards",
  );
// Update-selection rules owned by the profile. These replace the values that
// were previously read out of a saved Action1 automation's deploy_update step,
// so nothing in the Action1 console is silently load-bearing for the MCP.
export const updateSelectionSchema = z
  .object({
    excludeNames: z
      .array(
        z
          .string()
          .min(1)
          .max(200)
          .refine(
            (v) =>
              v === v.trim() &&
              !/\?/.test(v) &&
              [...v].every((c) => c.charCodeAt(0) >= 32 && c.charCodeAt(0) !== 127),
            "Use an update name, optionally with * wildcards",
          ),
      )
      .max(100)
      .default([]),
    excludePackageIds: z.array(packageIdentifier).max(1000).default([]),
    // Undefined means every value is eligible. An explicit empty array safely
    // selects nothing. These names and values mirror Action1's deploy-update
    // OpenAPI contract, but are evaluated against fresh endpoint evidence.
    includeSecuritySeverities: z
      .array(securitySeveritySchema)
      .max(securitySeverities.length)
      .optional(),
    includeUpdateTypes: z.array(updateTypeSchema).max(updateTypes.length).optional(),
    includeUpdateSources: z.array(updateSourceSchema).max(updateSources.length).optional(),
    // Mirrors the automation setting of the same meaning: when true, only
    // updates already approved in the Action1 catalog may be installed.
    requireCatalogApproval: z.boolean(),
    installDelayDays: z.number().int().min(0).max(365).default(0),
  })
  .strict();
export type UpdateSelection = z.infer<typeof updateSelectionSchema>;
export const globalUpdateExclusionsSchema = updateSelectionSchema
  .pick({ excludeNames: true, excludePackageIds: true })
  .default(() => structuredClone(initialGlobalUpdateExclusions));
export const profileSchema = z
  .object({
    id: identifier,
    name: z.string().min(1).max(200),
    mode: z.enum(["all", "critical"]),
    organizationId: identifier,
    allowedGroupNames: z.array(exactGroupName).min(1).max(100),
    // Legacy: a profile that still reads its selection rules from a saved Action1
    // automation. Kept valid so existing immutable revisions stay rollbackable.
    nativeActionId: identifier.optional(),
    updateSelection: updateSelectionSchema.optional(),
    nativePackagesOnly: z.literal(true).optional(),
    chromeActionId: identifier.optional(),
    edgeActionId: identifier.optional(),
    rebootActionId: identifier.optional(),
    diagnosticActionId: identifier.optional(),
    // These attestations bind to the profile AND the allowlisted definition hashes.
    scriptsReviewedNoRebootOrExcludedProducts: z.boolean().default(false),
    browserProcessClosureApproved: z.boolean().default(false),
    // Explicit approval for the reviewed Chrome script to install the latest
    // vendor release independently of catalog approval. Other routes retain it.
    chromeLatestScriptApproved: z.boolean().default(false),
    maxEndpoints: z.number().int().min(1).max(500).default(5),
    executionWindowMinutes: z.number().int().min(1).max(1440).default(30),
    // Leave absent in existing policies so their stored fingerprints stay valid.
    dispatchWindowMinutes: z.number().int().min(1).max(1440).optional(),
    retryTransientDownloads: z.boolean().optional(),
  })
  .strict()
  .refine(
    (v) =>
      v.nativePackagesOnly
        ? !!v.updateSelection &&
          !v.chromeActionId &&
          !v.edgeActionId &&
          !v.diagnosticActionId &&
          !v.chromeLatestScriptApproved
        : !!v.chromeActionId && !!v.edgeActionId,
    "Native-only profiles require profile-owned rules and no script roles. Other profiles require both browser actions.",
  )
  .refine(
    (v) => !!v.nativeActionId !== !!v.updateSelection,
    "Set exactly one of updateSelection (profile-owned rules) or nativeActionId (legacy automation template)",
  )
  .refine((v) => !v.updateSelection || identifier.safeParse(nativeAuthorizationId(v)).success, {
    path: ["id"],
    message: "Profile ID is too long for its native authorization ID",
  });
export const patchPolicySchema = z
  .object({
    version: z.literal(1),
    enabled: z.boolean().default(false),
    campaigns: z
      .object({
        enabled: z.boolean().default(false),
        maxEndpoints: z.number().int().min(1).max(100).default(100),
        waveSize: z.number().int().min(1).max(100).optional(),
        windowMinutes: z.number().int().min(1).max(720).default(720),
      })
      .strict()
      .default({ enabled: false, maxEndpoints: 100, windowMinutes: 720 }),
    globalUpdateExclusions: globalUpdateExclusionsSchema,
    profiles: z.array(profileSchema).max(100),
  })
  .strict()
  .refine(
    (p) => new Set(p.profiles.map((v) => v.id)).size === p.profiles.length,
    "Duplicate profile IDs",
  );
export type PatchProfile = z.infer<typeof profileSchema>;
export type PatchPolicy = z.infer<typeof patchPolicySchema>;
export function campaignWaveSize(
  profile: PatchProfile,
  campaigns: PatchPolicy["campaigns"],
): number {
  return Math.min(
    profile.maxEndpoints,
    campaigns.maxEndpoints,
    campaigns.waveSize ?? campaigns.maxEndpoints,
  );
}
export function readPatchPolicy(path: string): PatchPolicy {
  return patchPolicySchema.parse(JSON.parse(readFileSync(path, "utf8")));
}

export function browserProduct(name: string): Browser | undefined {
  if (/\bgoogle\s+chrome\b/i.test(name)) return "chrome";
  if (/\bmicrosoft\s+edge\b/i.test(name) && !/webview|update service/i.test(name)) return "edge";
  return undefined;
}

// The tenant's inspected MatchingFilters action. Unknown selectors fail closed.
// Jobs compile these filters to fixed packages; this is never dispatched broadly.
export const matchingUpdateSchema = z
  .object({
    scope: z.literal("MatchingFilters"),
    display_summary: z.string().optional(),
    require_update_approval: z.enum(["yes", "no"]),
    automatic_approve_updates: z.literal("no"),
    automatic_install_delay_days: z.number().int().min(0).max(365),
    excluded_updates: z.array(packageIdentifier).max(1000),
    reboot_options: z.object({ auto_reboot: z.literal("no") }).strict(),
    filters: z
      .array(
        z.discriminatedUnion("name", [
          z
            .object({
              name: z.literal("update_names"),
              values: z.array(z.string().min(1).max(200)).min(1).max(100),
              operator: z.enum(["include", "exclude"]),
            })
            .strict(),
          z
            .object({
              name: z.literal("update_security_severities"),
              values: z.array(securitySeveritySchema).min(1).max(securitySeverities.length),
              operator: z.enum(["include", "exclude"]),
            })
            .strict(),
          z
            .object({
              name: z.literal("update_types"),
              values: z.array(updateTypeSchema).min(1).max(updateTypes.length),
              operator: z.enum(["include", "exclude"]),
            })
            .strict(),
          z
            .object({
              name: z.literal("update_sources"),
              values: z.array(updateSourceSchema).min(1).max(updateSources.length),
              operator: z.enum(["include", "exclude"]),
            })
            .strict(),
        ]),
      )
      .min(1)
      .max(20),
  })
  .strict();
export type MatchingUpdate = z.infer<typeof matchingUpdateSchema>;
export function wildcardMatch(name: string, pattern: string): boolean {
  // Only * has special meaning. Consume literal fragments left to right so
  // repeated wildcards never create a backtracking regular expression.
  const value = name.toLowerCase();
  const parts = pattern.toLowerCase().split("*");
  const prefix = parts[0]!;
  if (parts.length === 1) return value === prefix;
  const suffix = parts.at(-1)!;
  if (!value.startsWith(prefix) || !value.endsWith(suffix)) return false;
  let offset = prefix.length;
  for (const part of parts.slice(1, -1)) {
    const index = value.indexOf(part, offset);
    if (index < 0) return false;
    offset = index + part.length;
  }
  return offset <= value.length - suffix.length;
}

/**
 * The source-less authorization for a profile that owns its update-selection
 * rules. Scope, cap and window come from the profile itself; there is no Action1
 * object to pin, because the patch engine composes the deployment payload from
 * live missing-update evidence. Returns undefined for a legacy template profile,
 * which is still authorized by its approved automation entry.
 */
export function nativeAuthorizationId(profile: { id: string }): string {
  return `profile.${profile.id}.native`;
}
export function nativeAuthorization(profile: PatchProfile): NativeAuthorization | undefined {
  if (!profile.updateSelection) return undefined;
  return {
    kind: "native_updates",
    // Must satisfy `identifier`, since it travels through the execution tool's
    // input schema like any other action ID.
    id: nativeAuthorizationId(profile),
    name: `${profile.name}: Action1 catalog updates`,
    organizationId: profile.organizationId,
    allowedGroupNames: profile.allowedGroupNames,
    allowedEndpointIds: [],
    maxEndpoints: profile.maxEndpoints,
    executionWindowMinutes: profile.executionWindowMinutes,
  };
}
