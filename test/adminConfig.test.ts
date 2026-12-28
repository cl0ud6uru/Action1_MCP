import { afterEach, describe, expect, it } from "vitest";
import {
  chmodSync,
  cpSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import {
  AdminConfigStore,
  adminSettingsSchema,
  validateManagedConfiguration,
} from "../src/admin/config.js";
import { fingerprint, policySchema, type Policy } from "../src/execution/policy.js";
import { patchPolicySchema, type PatchPolicy } from "../src/patch/policy.js";

const directories: string[] = [];

afterEach(() => {
  for (const directory of directories.splice(0))
    rmSync(directory, { recursive: true, force: true });
});

function directory(): string {
  const value = mkdtempSync(join(tmpdir(), "action1-admin-config-"));
  directories.push(value);
  return value;
}

function policy(actionOverrides: Partial<Policy["actions"][number]> = {}): Policy {
  return policySchema.parse({
    version: 1,
    enabled: false,
    actions: [
      {
        id: "script-action",
        name: "Reviewed script",
        kind: "script",
        sourceId: "script-1",
        organizationId: "org-1",
        definitionHash: "a".repeat(64),
        allowedGroupNames: ["Workstations"],
        ...actionOverrides,
      },
    ],
  });
}

function patch(actionId = "script-action", organizationId = "org-1"): PatchPolicy {
  return patchPolicySchema.parse({
    version: 1,
    enabled: false,
    profiles: [
      {
        id: "profile-1",
        name: "Workstation patching",
        mode: "critical",
        organizationId,
        allowedGroupNames: ["Workstations"],
        nativeActionId: actionId,
        chromeActionId: actionId,
        edgeActionId: actionId,
        scriptsReviewedNoRebootOrExcludedProducts: true,
        browserProcessClosureApproved: true,
      },
    ],
  });
}

const settings = () =>
  adminSettingsSchema.parse({
    version: 1,
    defaultOrganizationId: "org-1",
    maxRpm: 25,
    logLevel: "info",
    longRateLimitRetry: false,
    approvalMode: "human",
  });

describe("AdminConfigStore", () => {
  it("imports existing policies as revision one and applies private file modes", () => {
    const root = directory();
    const sourceExecution = join(root, "execution-policy.json");
    const sourcePatch = join(root, "patch-policy.json");
    const execution = policy();
    const patchPolicy = patch();
    writeFileSync(sourceExecution, JSON.stringify(execution));
    writeFileSync(sourcePatch, JSON.stringify(patchPolicy));
    const beforeExecution = readFileSync(sourceExecution, "utf8");
    const store = new AdminConfigStore(root, {
      settings: settings(),
      executionPolicyPath: sourceExecution,
      patchPolicyPath: sourcePatch,
    });

    try {
      expect(store.current()).toMatchObject({
        revision: 1,
        actor: "system-import",
        executionPolicy: execution,
      });
      expect(store.current().patchPolicy).toEqual(patchPolicy);
      expect(readFileSync(sourceExecution, "utf8")).toBe(beforeExecution);
      expect(statSync(root).mode & 0o777).toBe(0o700);
      expect(statSync(join(root, "revisions", "1")).mode & 0o777).toBe(0o700);
      expect(statSync(join(root, "revisions", "1", "settings.json")).mode & 0o777).toBe(0o600);
      expect(statSync(join(root, "CURRENT")).mode & 0o777).toBe(0o600);
    } finally {
      store.close();
    }
  });

  it("uses schema defaults when no source policies are supplied", () => {
    const root = directory();
    const store = new AdminConfigStore(root, {
      settings: { version: 1 } as ReturnType<typeof settings>,
    });
    try {
      expect(store.current().settings).toEqual({
        version: 1,
        defaultOrganizationId: "",
        maxRpm: 25,
        logLevel: "info",
        longRateLimitRetry: false,
        approvalMode: "human",
      });
      expect(store.current().executionPolicy).toEqual({
        version: 1,
        enabled: false,
        rebootConcurrency: 3,
        globalTargetExclusions: [],
        actions: [],
      });
      expect(store.current().patchPolicy).toEqual({
        version: 1,
        enabled: false,
        campaigns: { enabled: false, maxEndpoints: 100, windowMinutes: 720 },
        globalUpdateExclusions: {
          excludeNames: ["*VMware*Tools*", "*PDF*XChange*"],
          excludePackageIds: [],
        },
        profiles: [],
      });
    } finally {
      store.close();
    }
  });

  it("records the addition and rollback of a previously absent campaign wave size", () => {
    const store = new AdminConfigStore(directory(), { settings: settings() });
    try {
      const first = store.current();
      const candidate = structuredClone(first);
      candidate.patchPolicy.campaigns.enabled = true;
      candidate.patchPolicy.campaigns.waveSize = 25;
      const second = store.save(candidate, "admin", first.revision);
      const paths = ["/patchPolicy/campaigns/enabled", "/patchPolicy/campaigns/waveSize"];
      expect(second.patchPolicy).toEqual(candidate.patchPolicy);
      expect(store.revisions()[0]!.changedPaths).toEqual(paths);
      const restored = store.rollback(first.revision, "admin", second.revision);
      expect(restored.patchPolicy).toEqual(first.patchPolicy);
      expect(store.revisions()[0]!.changedPaths).toEqual(paths);
    } finally {
      store.close();
    }
  });

  it("records revisions, changed paths, supports rollback, and rejects stale saves", () => {
    const root = directory();
    const store = new AdminConfigStore(root, { settings: settings() });
    try {
      const first = store.current();
      const changedSettings = { ...first.settings, logLevel: "debug" as const };
      const second = store.save(
        { settings: changedSettings, executionPolicy: policy(), patchPolicy: patch() },
        "admin",
        first.revision,
      );
      expect(second.revision).toBe(2);
      expect(store.revisions()[0]).toMatchObject({
        revision: 2,
        actor: "admin",
        previousFingerprint: fingerprint({
          settings: first.settings,
          executionPolicy: first.executionPolicy,
          patchPolicy: first.patchPolicy,
        }),
      });
      expect(store.revisions()[0]!.changedPaths).toContain("/settings/logLevel");
      expect(() =>
        store.save(
          { settings: settings(), executionPolicy: policy(), patchPolicy: patch() },
          "late",
          1,
        ),
      ).toThrow("Configuration changed");
      const rolledBack = store.rollback(1, "admin", second.revision);
      expect(rolledBack.revision).toBe(3);
      expect(rolledBack.settings).toEqual(first.settings);
      expect(store.revisions()).toHaveLength(3);
    } finally {
      store.close();
    }
  });

  it("fails closed on missing or cross-organization patch action references", () => {
    expect(() =>
      validateManagedConfiguration(policy(), patch("missing-action"), settings()),
    ).toThrow("references missing action");
    expect(() =>
      validateManagedConfiguration(policy(), patch("script-action", "org-2"), settings()),
    ).toThrow("different organizations");
  });

  it("requires the reboot role to reference a single-endpoint automation", () => {
    const execution = policy({ maxEndpoints: 1 });
    const patchPolicy = patch();
    patchPolicy.profiles[0]!.rebootActionId = "script-action";
    expect(() => validateManagedConfiguration(execution, patchPolicy, settings())).toThrow(
      "reboot action must be a parameter-free automation limited to one endpoint",
    );
    execution.actions[0]!.kind = "automation";
    expect(() => validateManagedConfiguration(execution, patchPolicy, settings())).not.toThrow();
  });

  it("removes profile exclusions already inherited from the global policy", () => {
    const patchPolicy = patch();
    patchPolicy.globalUpdateExclusions = {
      excludeNames: ["*VMware*Tools*", "*PDF*XChange*"],
      excludePackageIds: ["global-package"],
    };
    patchPolicy.profiles[0]!.updateSelection = {
      excludeNames: ["*VMware Tools*", "*Keep Profile Only*"],
      excludePackageIds: ["global-package", "profile-package"],
      requireCatalogApproval: false,
      installDelayDays: 0,
    };
    delete patchPolicy.profiles[0]!.nativeActionId;
    const validated = validateManagedConfiguration(policy(), patchPolicy, settings());
    expect(validated.patchPolicy.profiles[0]!.updateSelection).toMatchObject({
      excludeNames: ["*Keep Profile Only*"],
      excludePackageIds: ["profile-package"],
    });
  });

  it("keeps broader profile exclusions and distinct names when a global rule is narrower", () => {
    const input = patch();
    input.globalUpdateExclusions.excludeNames = ["VMware Tools", "A-B", "更新"];
    const profile = input.profiles[0]!;
    delete profile.nativeActionId;
    const exclusions = ["*VMware*Tools*", "AB", "別の更新"];
    profile.updateSelection = {
      excludeNames: exclusions,
      excludePackageIds: [],
      requireCatalogApproval: false,
      installDelayDays: 0,
    };
    const result = validateManagedConfiguration(policy(), input, settings());
    expect(result.patchPolicy.profiles[0]!.updateSelection?.excludeNames).toEqual(exclusions);
  });

  it("rejects an altered revision on read or rollback even if it still passes schema validation", () => {
    const root = directory();
    const store = new AdminConfigStore(root, { settings: settings() });
    try {
      const first = store.current();
      store.save(first, "admin", first.revision);
      writeFileSync(
        join(root, "revisions", "1", "settings.json"),
        JSON.stringify({ ...first.settings, approvalMode: "agent" }),
      );
      expect(() => store.revision(1)).toThrow("fingerprint mismatch");
      expect(() => store.rollback(1, "admin", 2)).toThrow("fingerprint mismatch");
      expect(store.current()).toMatchObject({ revision: 2, settings: { approvalMode: "human" } });
    } finally {
      store.close();
    }
  });

  it("validates metadata before switching CURRENT and preserves pre-default fingerprints", () => {
    const root = directory();
    const store = new AdminConfigStore(root, { settings: settings() });
    try {
      const first = store.current();
      expect(() => store.save(first, "", 1)).toThrow();
      expect(store.current().revision).toBe(1);
      expect(readdirSync(join(root, "revisions"))).toEqual(["1"]);
      const legacy = { version: 1 };
      const metadataPath = join(root, "revisions", "1", "metadata.json");
      const previous = fingerprint({
        settings: legacy,
        executionPolicy: first.executionPolicy,
        patchPolicy: first.patchPolicy,
      });
      writeFileSync(join(root, "revisions", "1", "settings.json"), JSON.stringify(legacy));
      writeFileSync(
        metadataPath,
        JSON.stringify({
          ...JSON.parse(readFileSync(metadataPath, "utf8")),
          fingerprint: previous,
        }),
      );
      const current = store.current();
      expect(current.settings.maxRpm).toBe(25);
      store.save(current, "admin", 1);
      expect(store.revisions()[0]!.previousFingerprint).toBe(previous);
    } finally {
      store.close();
    }
  });

  it("repairs restored file permissions and skips a complete orphan revision", () => {
    const root = directory();
    let store = new AdminConfigStore(root, { settings: settings() });
    store.close();
    chmodSync(join(root, "CURRENT"), 0o644);
    chmodSync(join(root, "revisions", "1", "settings.json"), 0o644);
    cpSync(join(root, "revisions", "1"), join(root, "revisions", "2"), { recursive: true });
    const orphanMetadataPath = join(root, "revisions", "2", "metadata.json");
    const orphanMetadata = JSON.parse(readFileSync(orphanMetadataPath, "utf8")) as {
      revision: number;
    };
    orphanMetadata.revision = 2;
    writeFileSync(orphanMetadataPath, JSON.stringify(orphanMetadata), { mode: 0o600 });
    store = new AdminConfigStore(root, { settings: settings() });
    try {
      expect(statSync(join(root, "CURRENT")).mode & 0o777).toBe(0o600);
      expect(statSync(join(root, "revisions", "1", "settings.json")).mode & 0o777).toBe(0o600);
      const current = store.current();
      const saved = store.save(
        { ...current, settings: { ...current.settings, logLevel: "debug" } },
        "admin",
        current.revision,
      );
      expect(saved.revision).toBe(3);
      expect(store.current().revision).toBe(3);
    } finally {
      store.close();
    }
  });
});
