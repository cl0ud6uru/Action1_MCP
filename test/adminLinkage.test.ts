import { describe, expect, it } from "vitest";
import {
  actionReadiness,
  applyExclusionCompatibilityDefaults,
  approvalsFor,
  healthLabel,
  modeLabel,
  profileReadiness,
  profileScopeWarnings,
  profileTimingSummary,
  profilesReferencing,
  roleCandidates,
  roleFit,
  rolesFor,
  scopeSummary,
  slugifyActionId,
  uniqueActionId,
  type ActionHealth,
  type PatchPolicy,
  type PatchProfile,
  type Policy,
  type PolicyEntry,
} from "../admin/linkage.js";

function action(overrides: Partial<PolicyEntry> = {}): PolicyEntry {
  return {
    id: "patch-native",
    name: "Patch jobs: native",
    kind: "automation",
    sourceId: "demo-update-automation",
    organizationId: "org-1",
    definitionHash: "a".repeat(64),
    allowedEndpointIds: [],
    allowedGroupNames: ["Workstations"],
    maxEndpoints: 5,
    executionWindowMinutes: 30,
    parameters: {},
    ...overrides,
  };
}

function profile(overrides: Partial<PatchProfile> = {}): PatchProfile {
  return {
    id: "patch-all",
    name: "All updates",
    mode: "all",
    organizationId: "org-1",
    allowedGroupNames: ["Workstations"],
    nativeActionId: "patch-native",
    chromeActionId: "patch-chrome",
    edgeActionId: "patch-edge",
    scriptsReviewedNoRebootOrExcludedProducts: true,
    browserProcessClosureApproved: true,
    maxEndpoints: 5,
    executionWindowMinutes: 30,
    ...overrides,
  };
}

const browsers = [
  action({ id: "patch-chrome", name: "Patch jobs: chrome", kind: "script", sourceId: "s-chrome" }),
  action({ id: "patch-edge", name: "Patch jobs: edge", kind: "script", sourceId: "s-edge" }),
];

describe("approval matching", () => {
  it("matches on resource type, organization and source ID rather than display name", () => {
    const actions = [
      action(),
      action({ id: "renamed", name: "Something completely different" }),
      action({ id: "other-org", organizationId: "org-2" }),
      action({ id: "as-script", kind: "script" }),
    ];
    const matched = approvalsFor(actions, "automation", "demo-update-automation", "org-1");
    expect(matched.map((entry) => entry.id)).toEqual(["patch-native", "renamed"]);
    expect(approvalsFor(actions, "automation", "unknown-source", "org-1")).toEqual([]);
  });

  it("summarises scope without hiding an empty allowlist", () => {
    expect(scopeSummary(action())).toBe("1 group · max 5 · 30 min");
    expect(scopeSummary(action({ allowedGroupNames: [], allowedEndpointIds: ["e1", "e2"] }))).toBe(
      "0 groups · 2 endpoints · max 5 · 30 min",
    );
  });
});

describe("action identifiers", () => {
  it("slugifies a display name and falls back when nothing survives", () => {
    expect(slugifyActionId("Manual: Deploy All Updates", "automation", "src")).toBe(
      "manual-deploy-all-updates",
    );
    expect(slugifyActionId("!!!", "automation", "src")).toBe("automation-src");
  });

  it("suffixes a colliding slug instead of refusing the approval", () => {
    expect(uniqueActionId("chrome", [])).toBe("chrome");
    expect(uniqueActionId("chrome", ["chrome"])).toBe("chrome-2");
    expect(uniqueActionId("chrome", ["chrome", "chrome-2", "chrome-3"])).toBe("chrome-4");
    expect(uniqueActionId("a".repeat(160), ["a".repeat(160)])).toHaveLength(160);
  });
});

describe("profile references", () => {
  it("shows inherited and explicit dispatch windows without changing the profile", () => {
    const inherited = profile({ executionWindowMinutes: 45 });
    expect(profileTimingSummary(inherited)).toBe("45 min to dispatch · up to 45 min per install");
    expect(inherited).not.toHaveProperty("dispatchWindowMinutes");
    expect(profileTimingSummary({ ...inherited, dispatchWindowMinutes: 90 })).toBe(
      "90 min to dispatch · up to 45 min per install",
    );
  });

  it("shows the delayed download retry only for profiles that opt in", () => {
    const existing = profile();
    expect(profileTimingSummary(existing)).not.toContain("retry");
    expect(existing).not.toHaveProperty("retryTransientDownloads");
    expect(profileTimingSummary(profile({ retryTransientDownloads: false }))).not.toContain(
      "retry",
    );
    expect(profileTimingSummary(profile({ retryTransientDownloads: true }))).toContain(
      "1 delayed Windows download retry",
    );
  });

  it("only requires a native action for legacy profiles when saving patch settings", () => {
    const owned = profile({
      updateSelection: {
        excludeNames: [],
        excludePackageIds: [],
        requireCatalogApproval: false,
        installDelayDays: 0,
      },
    });
    delete owned.nativeActionId;
    expect(rolesFor(owned).some((role) => role.field === "nativeActionId")).toBe(false);
    expect(rolesFor(profile()).some((role) => role.field === "nativeActionId")).toBe(true);
  });

  it("accepts native-only timing changes without script roles and still checks optional reboots", () => {
    const routine = profile({
      nativePackagesOnly: true,
      updateSelection: {
        excludeNames: [],
        excludePackageIds: [],
        requireCatalogApproval: false,
        installDelayDays: 0,
      },
      dispatchWindowMinutes: 30,
      executionWindowMinutes: 60,
    });
    delete routine.nativeActionId;
    delete routine.chromeActionId;
    delete routine.edgeActionId;
    expect(rolesFor(routine)).toMatchObject([{ field: "rebootActionId", required: false }]);
    expect(profileScopeWarnings(routine, [])).toEqual([]);
    expect(profileScopeWarnings({ ...routine, rebootActionId: "missing" }, [])).toMatchObject([
      { field: "rebootActionId", severity: "warning" },
    ]);
  });

  it("reports every role a profile uses an action in", () => {
    const profiles = [
      profile(),
      profile({ id: "patch-critical", name: "Critical", mode: "critical" }),
      profile({ id: "reuse", nativeActionId: "patch-chrome", chromeActionId: "patch-chrome" }),
    ];
    expect(profilesReferencing(profiles, "patch-native").map((r) => r.profileId)).toEqual([
      "patch-all",
      "patch-critical",
    ]);
    expect(profilesReferencing(profiles, "patch-chrome")).toHaveLength(4);
    expect(profilesReferencing(profiles, "unused")).toEqual([]);
  });

  it("labels modes in plain language", () => {
    expect(modeLabel("all")).toBe("All updates");
    expect(modeLabel("critical")).toBe("Critical updates only");
  });
});

describe("effective scope warnings", () => {
  const actions = [action(), ...browsers];

  it("stays quiet when profile scope is fully covered by every approval", () => {
    expect(profileScopeWarnings(profile(), actions)).toEqual([]);
  });

  it("flags a profile group that no approval allows", () => {
    const warnings = profileScopeWarnings(
      profile({ allowedGroupNames: ["Workstations", "Servers"] }),
      actions,
    );
    expect(warnings).toHaveLength(3);
    expect(warnings.every((warning) => warning.severity === "warning")).toBe(true);
    expect(warnings[0]!.message).toContain("does not allow Servers");
    expect(warnings[0]!.field).toBe("nativeActionId");
  });

  it("flags missing, unknown and cross-organization roles", () => {
    expect(profileScopeWarnings(profile({ nativeActionId: "" }), actions)[0]!.message).toContain(
      "Action1 catalog updates (legacy) has no approved action",
    );
    expect(
      profileScopeWarnings(profile({ chromeActionId: "ghost" }), actions)[0]!.message,
    ).toContain('points at "ghost"');
    expect(
      profileScopeWarnings(profile({ organizationId: "org-2", allowedGroupNames: ["G"] }), actions)
        .map((warning) => warning.message)
        .join(" "),
    ).toContain("different organization");
  });

  it("rejects an action that cannot serve the role it is assigned to", () => {
    // Mirrors src/patch/service.ts: browser installs must be parameter-free
    // scripts, and catalog updates must be an automation with a deploy step.
    const warnings = profileScopeWarnings(
      profile({ chromeActionId: "patch-native", nativeActionId: "patch-chrome" }),
      actions,
    );
    const messages = warnings.map((warning) => warning.message);
    expect(messages).toContain(
      'Action1 catalog updates (legacy) cannot use "Patch jobs: chrome" — a script, not an automation. Needs an Action1 automation containing one update-deployment step.',
    );
    expect(messages).toContain(
      'Google Chrome install cannot use "Patch jobs: native" — an automation, not a script. Needs an Action1 script that takes no parameters.',
    );
  });

  it("requires the reboot action to target a single endpoint", () => {
    const withReboot = [...actions, action({ id: "reboot", name: "Reboot", maxEndpoints: 3 })];
    const warnings = profileScopeWarnings(profile({ rebootActionId: "reboot" }), withReboot);
    expect(warnings[0]!.message).toBe(
      'Reboot cannot use "Reboot" — allows 3 endpoints, not 1. Needs an approved action limited to 1 endpoint.',
    );
    const fixed = [...actions, action({ id: "reboot", name: "Reboot", maxEndpoints: 1 })];
    expect(profileScopeWarnings(profile({ rebootActionId: "reboot" }), fixed)).toEqual([]);
  });

  it("reports the lower endpoint limit as a note, not a warning", () => {
    // A correct profile routinely sits above a tighter per-action cap; surfacing
    // that as a warning would bury the coverage gaps that actually need fixing.
    const findings = profileScopeWarnings(profile({ maxEndpoints: 50 }), actions);
    expect(findings.every((finding) => finding.severity === "note")).toBe(true);
    expect(findings[0]!.message).toContain("caps runs at 5 endpoints, below this profile's 50");
  });

  it("flags a profile that allows no groups at all", () => {
    expect(profileScopeWarnings(profile({ allowedGroupNames: [] }), actions)[0]!.message).toContain(
      "allows no groups",
    );
  });
});

describe("definition health labels", () => {
  it("distinguishes unchecked, matching, changed and unresolvable actions", () => {
    expect(healthLabel(undefined)).toEqual({ text: "Not checked", tone: "neutral" });
    expect(healthLabel({ actionId: "a", resolved: true, hashMatches: true })).toEqual({
      text: "Matches Action1",
      tone: "good",
    });
    expect(healthLabel({ actionId: "a", resolved: true, hashMatches: false }).tone).toBe("warning");
    expect(
      healthLabel({ actionId: "a", resolved: false, hashMatches: false, error: "Not found" }),
    ).toEqual({ text: "Not found", tone: "bad" });
  });
});

describe("role eligibility", () => {
  const native = action();
  const chrome = action({
    id: "patch-chrome",
    name: "Patch jobs: chrome",
    kind: "script",
    sourceId: "s-chrome",
  });
  const all = [native, chrome, action({ id: "reboot", name: "Reboot", maxEndpoints: 4 })];

  it("accepts only an automation for the catalog-updates role", () => {
    expect(roleFit("nativeActionId", native, profile()).eligible).toBe(true);
    expect(roleFit("nativeActionId", chrome, profile())).toEqual({
      eligible: false,
      reason: "a script, not an automation",
    });
  });

  it("accepts only a script for the browser and diagnostic roles", () => {
    for (const field of ["chromeActionId", "edgeActionId", "diagnosticActionId"] as const) {
      expect(roleFit(field, chrome, profile()).eligible).toBe(true);
      expect(roleFit(field, native, profile()).reason).toBe("an automation, not a script");
    }
  });

  it("rejects an action carrying policy parameters for any role", () => {
    const parameterised = action({ parameters: { Service: ["Spooler"] } });
    expect(roleFit("nativeActionId", parameterised, profile()).reason).toBe(
      "has policy parameters",
    );
  });

  it("uses health data to confirm the deploy step and script parameters", () => {
    // Without a health check the verdict is provisional, not a hard no.
    expect(roleFit("nativeActionId", native, profile())).toEqual({
      eligible: true,
      unverified: true,
    });
    const base = { actionId: native.id, resolved: true, hashMatches: true };
    expect(
      roleFit("nativeActionId", native, profile(), { ...base, templates: ["run_script"] }).reason,
    ).toBe("no update-deployment step");
    expect(
      roleFit("nativeActionId", native, profile(), {
        ...base,
        templates: ["deploy_update", "deploy_update"],
      }).reason,
    ).toBe("2 update-deployment steps");
    expect(
      roleFit("nativeActionId", native, profile(), {
        ...base,
        templates: ["run_script", "deploy_update"],
      }),
    ).toEqual({ eligible: true });
    expect(
      roleFit("chromeActionId", chrome, profile(), {
        actionId: chrome.id,
        resolved: true,
        hashMatches: true,
        scriptParameterCount: 2,
      }).reason,
    ).toBe("script takes parameters");
  });

  it("requires the reboot role to resolve to exactly one reboot step", () => {
    const reboot = action({ id: "reboot", name: "Reboot", maxEndpoints: 1 });
    const base = { actionId: reboot.id, resolved: true, hashMatches: true };
    expect(roleFit("rebootActionId", reboot, profile())).toEqual({
      eligible: true,
      unverified: true,
    });
    expect(
      roleFit("rebootActionId", reboot, profile(), { ...base, templates: ["run_script"] }),
    ).toMatchObject({ eligible: false, reason: "definition is not exactly one reboot step" });
    expect(
      roleFit("rebootActionId", reboot, profile(), { ...base, templates: ["reboot"] }),
    ).toEqual({ eligible: true });
  });

  it("lists same-organization candidates with eligible ones first", () => {
    const candidates = roleCandidates("chromeActionId", all, profile(), {});
    expect(candidates[0]!.action.id).toBe("patch-chrome");
    expect(candidates.map((candidate) => candidate.fit.eligible)).toEqual([true, false, false]);
    expect(roleCandidates("chromeActionId", all, profile({ organizationId: "org-9" }), {})).toEqual(
      [],
    );
  });
});

describe("action readiness", () => {
  const ok = { actionId: "patch-native", resolved: true, hashMatches: true };

  it("is red when the action itself cannot run", () => {
    expect(
      actionReadiness(action({ allowedGroupNames: [], allowedEndpointIds: [] }), true, ok).label,
    ).toBe("No scope");
    expect(
      actionReadiness(action(), true, { ...ok, resolved: false, error: "Deleted" }),
    ).toMatchObject({ tone: "bad", label: "Definition missing", detail: "Deleted" });
    expect(actionReadiness(action(), true, { ...ok, hashMatches: false }).label).toBe(
      "Definition changed",
    );
  });

  it("is amber when the state is unknown or switched off policy-wide", () => {
    expect(actionReadiness(action(), true, undefined)).toMatchObject({
      tone: "warning",
      label: "Not checked",
    });
    // A disabled policy is not a fault in this action, so it must not read as red.
    expect(actionReadiness(action(), false, ok)).toMatchObject({
      tone: "warning",
      label: "Execution policy off",
    });
    expect(actionReadiness(action(), true, ok, false)).toMatchObject({
      tone: "warning",
      label: "Execution runtime off",
    });
  });

  it("is green only when scope, policy and definition all line up", () => {
    expect(actionReadiness(action(), true, ok)).toMatchObject({ tone: "good", label: "Ready" });
  });

  it("reports a missing scope ahead of a disabled policy", () => {
    // The scope problem blocks the save outright; the policy switch does not.
    expect(actionReadiness(action({ allowedGroupNames: [] }), false, ok).label).toBe("No scope");
  });
});

describe("profile readiness", () => {
  const complete = [
    action(),
    action({ id: "patch-chrome", name: "Chrome", kind: "script", sourceId: "s-chrome" }),
    action({ id: "patch-edge", name: "Edge", kind: "script", sourceId: "s-edge" }),
  ];
  const verified: Record<string, ActionHealth> = Object.fromEntries(
    complete.map((entry) => [
      entry.id,
      {
        actionId: entry.id,
        resolved: true,
        hashMatches: true,
        templates: entry.kind === "automation" ? ["deploy_update"] : ["run_script"],
        scriptParameterCount: 0,
      },
    ]),
  );

  it("is red and names the first problem", () => {
    const readiness = profileReadiness(profile({ nativeActionId: "" }), complete, true, verified);
    expect(readiness.tone).toBe("bad");
    expect(readiness.detail).toContain(
      "Action1 catalog updates (legacy) has no approved action yet",
    );
  });

  it("counts multiple problems", () => {
    expect(
      profileReadiness(profile({ nativeActionId: "", allowedGroupNames: [] }), complete, true)
        .label,
    ).toBe("2 problems");
  });

  it("is amber when the patch policy is off or a role is unverified", () => {
    expect(profileReadiness(profile(), complete, false, verified)).toMatchObject({
      tone: "warning",
      label: "Patch policy off",
    });
    expect(profileReadiness(profile(), complete, true, {})).toMatchObject({
      tone: "warning",
      label: "Not checked",
    });
  });

  it("is green when every role and the scope line up", () => {
    expect(profileReadiness(profile(), complete, true, verified)).toMatchObject({
      tone: "good",
      label: "Ready",
    });
  });
});

describe("exclusion response compatibility", () => {
  it("supplies empty collections when an older server response omits new fields", () => {
    const executionPolicy = {
      version: 1,
      enabled: false,
      rebootConcurrency: 3,
      actions: [],
    } as unknown as Policy;
    const patchPolicy = {
      version: 1,
      enabled: false,
      campaigns: { enabled: false, maxEndpoints: 100, windowMinutes: 720 },
      profiles: [profile()],
    } as unknown as PatchPolicy;
    applyExclusionCompatibilityDefaults(executionPolicy, patchPolicy);
    expect(patchPolicy.campaigns).not.toHaveProperty("waveSize");
    expect(patchPolicy.profiles[0]).not.toHaveProperty("retryTransientDownloads");
    expect(executionPolicy.globalTargetExclusions).toEqual([]);
    expect(patchPolicy.globalUpdateExclusions).toEqual({
      excludeNames: [],
      excludePackageIds: [],
    });
  });
});
