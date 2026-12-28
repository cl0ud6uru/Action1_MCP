// Pure linkage logic shared by the admin UI. Deliberately DOM-free so it can be
// unit tested without a browser harness; admin/main.ts stays rendering only.

export type ActionKind = "script" | "automation";

export interface PolicyEntry {
  id: string;
  name: string;
  kind: ActionKind;
  sourceId: string;
  organizationId: string;
  definitionHash: string;
  allowedEndpointIds: string[];
  allowedGroupNames: string[];
  maxEndpoints: number;
  executionWindowMinutes: number;
  parameters: Record<string, string[]>;
  [key: string]: unknown;
}

export interface Policy {
  version: 1;
  enabled: boolean;
  rebootConcurrency: number;
  globalTargetExclusions: Array<{
    organizationId: string;
    endpointIds: string[];
    groupNames: string[];
  }>;
  actions: PolicyEntry[];
  [key: string]: unknown;
}

export interface UpdateSelection {
  excludeNames: string[];
  excludePackageIds: string[];
  includeSecuritySeverities?: string[];
  includeUpdateTypes?: string[];
  includeUpdateSources?: string[];
  requireCatalogApproval: boolean;
  installDelayDays: number;
}

// Current Action1 DeployUpdateMatchingFilters enum values. The server validates
// the same literals and evaluates them against fresh endpoint update evidence.
export const SECURITY_SEVERITIES = [
  "Critical",
  "Important",
  "Moderate",
  "Low",
  "Unspecified",
] as const;
export const UPDATE_TYPES = [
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
export const UPDATE_SOURCES = [
  "Windows - Mandatory",
  "Windows - Optional",
  "Applications",
] as const;

export interface PatchProfile {
  id: string;
  name: string;
  mode: "all" | "critical";
  organizationId: string;
  allowedGroupNames: string[];
  /** Profile-owned update-selection rules. Absent on legacy template profiles. */
  updateSelection?: UpdateSelection;
  /** Legacy: rules read from a saved Action1 automation instead. */
  nativeActionId?: string;
  nativePackagesOnly?: true;
  chromeActionId?: string;
  edgeActionId?: string;
  rebootActionId?: string;
  diagnosticActionId?: string;
  scriptsReviewedNoRebootOrExcludedProducts: boolean;
  browserProcessClosureApproved: boolean;
  chromeLatestScriptApproved?: boolean;
  maxEndpoints: number;
  executionWindowMinutes: number;
  dispatchWindowMinutes?: number;
  retryTransientDownloads?: boolean;
  [key: string]: unknown;
}

export interface PatchPolicy {
  version: 1;
  enabled: boolean;
  campaigns: { enabled: boolean; maxEndpoints: number; waveSize?: number; windowMinutes: number };
  globalUpdateExclusions: Pick<UpdateSelection, "excludeNames" | "excludePackageIds">;
  profiles: PatchProfile[];
  [key: string]: unknown;
}

/** Keeps a newer UI renderable while an older server response is still in flight. */
export function applyExclusionCompatibilityDefaults(
  executionPolicy: Policy,
  patchPolicy: PatchPolicy,
): void {
  executionPolicy.globalTargetExclusions ??= [];
  patchPolicy.globalUpdateExclusions ??= { excludeNames: [], excludePackageIds: [] };
}

export interface ActionHealth {
  actionId: string;
  resolved: boolean;
  hashMatches: boolean;
  sourceName?: string;
  error?: string;
  // Populated by /admin/api/policy-health; absent until a check has been run.
  templates?: string[];
  scriptParameterCount?: number;
}

/** Bounds mirrored from the server Zod schemas so inputs constrain before save. */
export const LIMITS = {
  // src/execution/policy.ts
  actionMaxEndpoints: { min: 1, max: 50 },
  actionWindowMinutes: { min: 1, max: 1440 },
  // src/patch/policy.ts
  profileMaxEndpoints: { min: 1, max: 500 },
  profileWindowMinutes: { min: 1, max: 1440 },
  campaignMaxEndpoints: { min: 1, max: 100 },
  campaignWaveSize: { min: 1, max: 100 },
  campaignWindowMinutes: { min: 1, max: 720 },
  rebootConcurrency: { min: 1, max: 10 },
} as const;

export type RoleField =
  | "nativeActionId"
  | "chromeActionId"
  | "edgeActionId"
  | "rebootActionId"
  | "diagnosticActionId";

export interface PatchRole {
  field: RoleField;
  label: string;
  required: boolean;
  help: string;
  /** Short statement of what an action must be to fill this role. */
  needs: string;
}

// "Action1 catalog updates" is the administrator-facing name for the native path.
// The stored field names (nativeActionId, patch-native) are unchanged.
export const PATCH_ROLES: readonly PatchRole[] = [
  {
    field: "nativeActionId",
    label: "Action1 catalog updates (legacy)",
    required: true,
    help: "Legacy. This profile reads its update-selection rules from the linked Action1 automation rather than owning them. The automation is never run: only its deploy-update filters are read. Switch the profile to its own rules to remove the hidden dependency.",
    needs: "an Action1 automation containing one update-deployment step",
  },
  {
    field: "chromeActionId",
    label: "Google Chrome install",
    required: true,
    help: "A separately reviewed script that installs Google Chrome. Chrome is handled outside the Action1 catalog path because the install can close a running browser.",
    needs: "an Action1 script that takes no parameters",
  },
  {
    field: "edgeActionId",
    label: "Microsoft Edge install",
    required: true,
    help: "A separately reviewed script that installs Microsoft Edge, for the same reason as Chrome.",
    needs: "an Action1 script that takes no parameters",
  },
  {
    field: "rebootActionId",
    label: "Reboot",
    required: false,
    help: "Optional. Used to reboot an endpoint after updates that require it. The approved action must have a maximum of 1 endpoint so reboots stay one at a time.",
    needs: "an approved action limited to 1 endpoint",
  },
  {
    field: "diagnosticActionId",
    label: "Diagnostic",
    required: false,
    help: "Optional, read-only inspection used to confirm update state on an endpoint.",
    needs: "an Action1 script that takes no parameters",
  },
] as const;

/**
 * Roles a profile actually uses. A profile that owns its update-selection rules
 * has no Action1 automation behind the catalog-update path, so that role is gone.
 */
export function rolesFor(profile: PatchProfile): readonly PatchRole[] {
  if (profile.nativePackagesOnly)
    return PATCH_ROLES.filter((role) => role.field === "rebootActionId");
  return profile.updateSelection
    ? PATCH_ROLES.filter((role) => role.field !== "nativeActionId")
    : PATCH_ROLES;
}

export function modeLabel(mode: PatchProfile["mode"], selection?: UpdateSelection): string {
  if (
    selection?.includeSecuritySeverities !== undefined ||
    selection?.includeUpdateTypes !== undefined ||
    selection?.includeUpdateSources !== undefined
  )
    return "Custom update filters";
  return mode === "critical" ? "Critical updates only" : "All updates";
}

/**
 * Approvals for an Action1 resource. Matched on resource type, organization and
 * source ID — never on display-name text, which administrators can freely edit.
 */
export function approvalsFor(
  actions: readonly PolicyEntry[],
  kind: ActionKind,
  sourceId: string,
  organizationId: string,
): PolicyEntry[] {
  return actions.filter(
    (entry) =>
      entry.kind === kind && entry.sourceId === sourceId && entry.organizationId === organizationId,
  );
}

export function scopeSummary(entry: PolicyEntry): string {
  const parts: string[] = [];
  parts.push(plural(entry.allowedGroupNames.length, "group", "groups"));
  if (entry.allowedEndpointIds.length)
    parts.push(plural(entry.allowedEndpointIds.length, "endpoint", "endpoints"));
  parts.push(`max ${entry.maxEndpoints}`);
  parts.push(`${entry.executionWindowMinutes} min`);
  return parts.join(" · ");
}

export function profileTimingSummary(profile: PatchProfile): string {
  const dispatch = profile.dispatchWindowMinutes ?? profile.executionWindowMinutes;
  const timing = `${dispatch} min to dispatch · up to ${profile.executionWindowMinutes} min per install`;
  return profile.retryTransientDownloads ? `${timing} · 1 delayed Windows download retry` : timing;
}

function plural(count: number, one: string, many: string): string {
  return `${count} ${count === 1 ? one : many}`;
}

export function slugifyActionId(name: string, kind: ActionKind, sourceId: string): string {
  return (
    name
      .toLowerCase()
      .replace(/[^a-z0-9_.-]+/g, "-")
      .replace(/^-|-$/g, "")
      .slice(0, 160) || `${kind}-${sourceId}`
  );
}

/**
 * A slug collision is an identifier problem, not evidence that the resource is
 * already approved; suffix it so a deliberate second approval is never blocked.
 */
export function uniqueActionId(base: string, existingIds: readonly string[]): string {
  const taken = new Set(existingIds);
  if (!taken.has(base)) return base;
  for (let suffix = 2; suffix < 1000; suffix++) {
    const candidate = `${base.slice(0, 160 - String(suffix).length - 1)}-${suffix}`;
    if (!taken.has(candidate)) return candidate;
  }
  throw new Error("Unable to generate a unique action ID");
}

export interface RoleFit {
  eligible: boolean;
  /** Short reason an action cannot fill the role, for the option label. */
  reason?: string;
  /** True when the verdict depends on definition data no health check has fetched yet. */
  unverified?: boolean;
}

/**
 * Whether an approved action can fill a patch-profile role. Every rule here
 * mirrors a check src/patch/service.ts makes when it builds a patch job, so the
 * picker cannot offer a choice that would fail at dispatch time.
 */
export function roleFit(
  field: RoleField,
  action: PolicyEntry,
  profile: PatchProfile,
  health?: ActionHealth,
): RoleFit {
  if (action.organizationId !== profile.organizationId)
    return { eligible: false, reason: "different organization" };
  // service.ts rejects any action carrying policy parameters, for every role.
  if (Object.keys(action.parameters).length)
    return { eligible: false, reason: "has policy parameters" };
  const scriptOnly = (): RoleFit => {
    if (action.kind !== "script") return { eligible: false, reason: "an automation, not a script" };
    if (health?.scriptParameterCount === undefined) return { eligible: true, unverified: true };
    if (health.scriptParameterCount > 0)
      return { eligible: false, reason: "script takes parameters" };
    return { eligible: true };
  };
  switch (field) {
    case "nativeActionId": {
      // A script always resolves to one run_script step, so it can never carry
      // the deploy_update template this role reads its selection rules from.
      if (action.kind !== "automation")
        return { eligible: false, reason: "a script, not an automation" };
      if (!health?.templates) return { eligible: true, unverified: true };
      const deployments = health.templates.filter((template) => template === "deploy_update");
      if (deployments.length !== 1)
        return {
          eligible: false,
          reason:
            deployments.length === 0
              ? "no update-deployment step"
              : `${deployments.length} update-deployment steps`,
        };
      return { eligible: true };
    }
    case "chromeActionId":
    case "edgeActionId":
    case "diagnosticActionId":
      return scriptOnly();
    case "rebootActionId":
      if (action.kind !== "automation")
        return { eligible: false, reason: "a script, not a reboot automation" };
      if (action.maxEndpoints !== 1)
        return { eligible: false, reason: `allows ${action.maxEndpoints} endpoints, not 1` };
      if (!health?.templates) return { eligible: true, unverified: true };
      return health.templates.length === 1 && health.templates[0] === "reboot"
        ? { eligible: true }
        : { eligible: false, reason: "definition is not exactly one reboot step" };
  }
}

export interface RoleCandidate {
  action: PolicyEntry;
  fit: RoleFit;
}

/** Same-organization actions for a role, eligible ones first. */
export function roleCandidates(
  field: RoleField,
  actions: readonly PolicyEntry[],
  profile: PatchProfile,
  health: Record<string, ActionHealth>,
): RoleCandidate[] {
  return actions
    .filter((action) => action.organizationId === profile.organizationId)
    .map((action) => ({ action, fit: roleFit(field, action, profile, health[action.id]) }))
    .sort((a, b) => Number(b.fit.eligible) - Number(a.fit.eligible));
}

export interface ProfileReference {
  profileId: string;
  profileName: string;
  field: RoleField;
  roleLabel: string;
}

/** Which patch profiles use this approved action, and in which role. */
export function profilesReferencing(
  profiles: readonly PatchProfile[],
  actionId: string,
): ProfileReference[] {
  const references: ProfileReference[] = [];
  for (const profile of profiles)
    for (const role of rolesFor(profile))
      if (profile[role.field] === actionId)
        references.push({
          profileId: profile.id,
          profileName: profile.name,
          field: role.field,
          roleLabel: role.label,
        });
  return references;
}

export interface ScopeWarning {
  field?: RoleField;
  message: string;
  // "warning" means the profile will not do what it looks like it does;
  // "note" is a correct-but-worth-knowing consequence of the configuration.
  severity: "warning" | "note";
}

/**
 * Explain how profile scope and approval scope intersect. A patch job is limited
 * to the requested group, the group must be in the profile's list, AND every
 * target endpoint must also be permitted by each referenced action's allowlist.
 */
export function profileScopeWarnings(
  profile: PatchProfile,
  actions: readonly PolicyEntry[],
  health: Record<string, ActionHealth> = {},
): ScopeWarning[] {
  const byId = new Map(actions.map((action) => [action.id, action]));
  const warnings: ScopeWarning[] = [];
  if (profile.allowedGroupNames.length === 0)
    warnings.push({
      message: "This profile allows no groups, so no patch job can run.",
      severity: "warning",
    });
  for (const role of rolesFor(profile)) {
    const actionId = profile[role.field];
    if (typeof actionId !== "string" || !actionId) {
      if (role.required)
        warnings.push({
          field: role.field,
          message: `${role.label} has no approved action yet.`,
          severity: "warning",
        });
      continue;
    }
    const action = byId.get(actionId);
    if (!action) {
      warnings.push({
        field: role.field,
        message: `${role.label} points at "${actionId}", which is not an approved action.`,
        severity: "warning",
      });
      continue;
    }
    const fit = roleFit(role.field, action, profile, health[action.id]);
    if (!fit.eligible) {
      warnings.push({
        field: role.field,
        message: `${role.label} cannot use "${action.name}" — ${fit.reason}. Needs ${role.needs}.`,
        severity: "warning",
      });
      // Comparing scope against an action in another organization says nothing.
      if (fit.reason === "different organization") continue;
    }
    const uncovered = profile.allowedGroupNames.filter(
      (group) => !action.allowedGroupNames.includes(group),
    );
    if (uncovered.length)
      warnings.push({
        field: role.field,
        message: `${role.label} does not allow ${uncovered.join(", ")}. Endpoints in ${uncovered.length === 1 ? "that group" : "those groups"} are skipped unless they are listed individually on the approved action.`,
        severity: "warning",
      });
    // The reboot role is deliberately one endpoint at a time, so comparing it
    // against the profile limit would warn about every correct configuration.
    if (role.field !== "rebootActionId" && profile.maxEndpoints > action.maxEndpoints)
      warnings.push({
        field: role.field,
        message: `${role.label} caps runs at ${plural(action.maxEndpoints, "endpoint", "endpoints")}, below this profile's ${profile.maxEndpoints}. The lower limit applies.`,
        severity: "note",
      });
  }
  return warnings;
}

export type ReadinessTone = "good" | "warning" | "bad";

export interface Readiness {
  tone: ReadinessTone;
  label: string;
  detail: string;
}

/**
 * Derived status for one approved action. There is no per-action enabled flag in
 * the execution policy, so this reports whether the action *could* run right now:
 * red for a problem with the action itself, amber for something still unknown or
 * switched off policy-wide, green for ready.
 */
export function actionReadiness(
  action: PolicyEntry,
  policyEnabled: boolean,
  health?: ActionHealth,
  runtimeExecutionEnabled = true,
): Readiness {
  if (!action.allowedGroupNames.length && !action.allowedEndpointIds.length)
    return {
      tone: "bad",
      label: "No scope",
      detail: "Add a group or an endpoint. The policy cannot be saved until you do.",
    };
  if (health && !health.resolved)
    return {
      tone: "bad",
      label: "Definition missing",
      detail: health.error ?? "Action1 did not return this definition.",
    };
  if (health && !health.hashMatches)
    return {
      tone: "bad",
      label: "Definition changed",
      detail: "The Action1 definition no longer matches the reviewed hash. Re-review it.",
    };
  if (!runtimeExecutionEnabled)
    return {
      tone: "warning",
      label: "Execution runtime off",
      detail: "The deployment master switch is off; restart after enabling it externally.",
    };
  // Policy-wide, not a fault in this action, so amber rather than red.
  if (!policyEnabled)
    return {
      tone: "warning",
      label: "Execution policy off",
      detail: "This action is ready, but the execution policy is disabled.",
    };
  if (!health)
    return {
      tone: "warning",
      label: "Not checked",
      detail: "Run Check Action1 definitions to confirm it still resolves and matches.",
    };
  return {
    tone: "good",
    label: "Ready",
    detail: "Scope set, and the definition resolves and matches the reviewed hash.",
  };
}

/**
 * Derived status for one patch profile. Red when something would stop a patch job
 * from running or make it fail, amber when the patch policy is off or something is
 * still unverified, green when every role and the scope line up.
 */
export function profileReadiness(
  profile: PatchProfile,
  actions: readonly PolicyEntry[],
  patchEnabled: boolean,
  health: Record<string, ActionHealth> = {},
  runtimeExecutionEnabled = true,
): Readiness {
  const findings = profileScopeWarnings(profile, actions, health);
  const problems = findings.filter((finding) => finding.severity === "warning");
  if (problems.length)
    return {
      tone: "bad",
      label: problems.length === 1 ? "1 problem" : `${problems.length} problems`,
      detail: problems[0]!.message,
    };
  if (!runtimeExecutionEnabled)
    return {
      tone: "warning",
      label: "Execution runtime off",
      detail: "The profile is configured, but the deployment master switch is off.",
    };
  if (!patchEnabled)
    return {
      tone: "warning",
      label: "Patch policy off",
      detail: "This profile is complete, but the patch policy is disabled.",
    };
  const unverified = rolesFor(profile).filter((role) => {
    const selected = profile[role.field];
    if (typeof selected !== "string" || !selected) return false;
    const action = actions.find((candidate) => candidate.id === selected);
    return action ? roleFit(role.field, action, profile, health[action.id]).unverified : false;
  });
  if (unverified.length)
    return {
      tone: "warning",
      label: "Not checked",
      detail: `Run Check Action1 definitions to confirm ${unverified.map((role) => role.label).join(", ")}.`,
    };
  return {
    tone: "good",
    label: "Ready",
    detail: `Every role is filled and ${profile.allowedGroupNames.length === 1 ? "the allowed group is" : "all allowed groups are"} covered by the approvals they use.`,
  };
}

export function healthLabel(health: ActionHealth | undefined): {
  text: string;
  tone: "good" | "warning" | "bad" | "neutral";
} {
  if (!health) return { text: "Not checked", tone: "neutral" };
  if (!health.resolved) return { text: health.error ?? "Does not resolve", tone: "bad" };
  if (!health.hashMatches) return { text: "Changed in Action1", tone: "warning" };
  return { text: "Matches Action1", tone: "good" };
}
