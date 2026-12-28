import { randomUUID } from "node:crypto";
import {
  chmodSync,
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  readdirSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import {
  fingerprint,
  identifier,
  policySchema,
  readPolicy,
  type Policy,
} from "../execution/policy.js";
import {
  nativeAuthorizationId,
  patchPolicySchema,
  readPatchPolicy,
  wildcardMatch,
  type PatchPolicy,
} from "../patch/policy.js";

export const adminSettingsSchema = z
  .object({
    version: z.literal(1),
    defaultOrganizationId: z.union([z.literal(""), identifier]).default(""),
    maxRpm: z.number().int().min(1).max(29).default(25),
    logLevel: z.enum(["debug", "info", "warn", "error"]).default("info"),
    longRateLimitRetry: z.boolean().default(false),
    approvalMode: z.enum(["human", "agent"]).default("human"),
  })
  .strict();
export type AdminSettings = z.infer<typeof adminSettingsSchema>;

export interface ManagedConfiguration {
  revision: number;
  updatedAt: string;
  actor: string;
  settings: AdminSettings;
  executionPolicy: Policy;
  patchPolicy: PatchPolicy;
}

export interface RevisionSummary {
  revision: number;
  updatedAt: string;
  actor: string;
  fingerprint: string;
  previousFingerprint?: string | undefined;
  changedPaths: string[];
  approvalMode?: "human" | "agent" | undefined;
}

const metadataSchema = z
  .object({
    revision: z.number().int().positive(),
    updatedAt: z.string().datetime(),
    actor: z.string().min(1).max(100),
    fingerprint: z.string().regex(/^[a-f0-9]{64}$/),
    previousFingerprint: z
      .string()
      .regex(/^[a-f0-9]{64}$/)
      .optional(),
    changedPaths: z.array(z.string()).max(1000),
  })
  .strict();

function parseJson(path: string): unknown {
  return JSON.parse(readFileSync(path, "utf8"));
}

function syncDirectory(path: string): void {
  const fd = openSync(path, "r");
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

function writePrivate(path: string, value: string): void {
  const fd = openSync(path, "wx", 0o600);
  try {
    writeFileSync(fd, value);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

function changedPaths(before: unknown, after: unknown, prefix = ""): string[] {
  // New and removed optional keys have no JSON value on one side of the diff.
  if (before === undefined || after === undefined) return before === after ? [] : [prefix || "/"];
  if (fingerprint(before) === fingerprint(after)) return [];
  if (
    !before ||
    !after ||
    typeof before !== "object" ||
    typeof after !== "object" ||
    Array.isArray(before) ||
    Array.isArray(after)
  )
    return [prefix || "/"];
  const a = before as Record<string, unknown>;
  const b = after as Record<string, unknown>;
  return [...new Set([...Object.keys(a), ...Object.keys(b)])]
    .sort()
    .flatMap((key) => changedPaths(a[key], b[key], `${prefix}/${key}`));
}

export class ConfigurationConflict extends Error {}
export class InvalidPolicyReference extends Error {}

export function validateManagedConfiguration(
  executionPolicy: unknown,
  patchPolicy: unknown,
  settings: unknown,
): Pick<ManagedConfiguration, "executionPolicy" | "patchPolicy" | "settings"> {
  const execution = policySchema.parse(executionPolicy);
  const patch = patchPolicySchema.parse(patchPolicy);
  // A narrower global pattern must never erase a broader local exclusion.
  // Only collapse equivalent legacy spellings covered by the global wildcard.
  const product = (value: string) => value.toLowerCase().replace(/[\s*]/g, "");
  const inheritedPackageIds = new Set(patch.globalUpdateExclusions.excludePackageIds);
  for (const profile of patch.profiles) {
    if (!profile.updateSelection) continue;
    profile.updateSelection.excludeNames = profile.updateSelection.excludeNames.filter(
      (value) =>
        !patch.globalUpdateExclusions.excludeNames.some(
          (pattern) => product(pattern) === product(value) && wildcardMatch(value, pattern),
        ),
    );
    profile.updateSelection.excludePackageIds = profile.updateSelection.excludePackageIds.filter(
      (value) => !inheritedPackageIds.has(value),
    );
  }
  const parsedSettings = adminSettingsSchema.parse(settings);
  const actions = new Map(execution.actions.map((action) => [action.id, action]));
  for (const profile of patch.profiles) {
    if (profile.updateSelection && actions.has(nativeAuthorizationId(profile)))
      throw new InvalidPolicyReference(
        `Patch profile ${profile.id} authorization ID collides with an approved action`,
      );
    for (const id of [
      profile.nativeActionId,
      profile.chromeActionId,
      profile.edgeActionId,
      profile.rebootActionId,
      profile.diagnosticActionId,
    ].filter((value): value is string => !!value)) {
      const action = actions.get(id);
      if (!action)
        throw new InvalidPolicyReference(
          `Patch profile ${profile.id} references missing action ${id}`,
        );
      if (action.organizationId !== profile.organizationId)
        throw new InvalidPolicyReference(
          `Patch profile ${profile.id} and action ${id} use different organizations`,
        );
    }
    if (profile.rebootActionId) {
      const reboot = actions.get(profile.rebootActionId)!;
      if (
        reboot.kind !== "automation" ||
        reboot.maxEndpoints !== 1 ||
        Object.keys(reboot.parameters).length
      )
        throw new InvalidPolicyReference(
          `Patch profile ${profile.id} reboot action must be a parameter-free automation limited to one endpoint`,
        );
    }
  }
  return { executionPolicy: execution, patchPolicy: patch, settings: parsedSettings };
}

export class AdminConfigStore {
  private readonly revisionsDirectory: string;
  private readonly currentPointer: string;
  private readonly lockPath: string;
  private closed = false;
  private readonly cleanup = (): void => {
    if (!this.closed && existsSync(this.lockPath)) unlinkSync(this.lockPath);
  };

  constructor(
    private readonly directory: string,
    initial: {
      settings: AdminSettings;
      executionPolicyPath?: string;
      patchPolicyPath?: string;
    },
  ) {
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    chmodSync(directory, 0o700);
    this.revisionsDirectory = join(directory, "revisions");
    mkdirSync(this.revisionsDirectory, { recursive: true, mode: 0o700 });
    chmodSync(this.revisionsDirectory, 0o700);
    this.currentPointer = join(directory, "CURRENT");
    this.lockPath = join(directory, "admin.lock");
    writePrivate(this.lockPath, String(process.pid));
    process.once("exit", this.cleanup);
    try {
      if (!existsSync(this.currentPointer)) {
        const executionPolicy = initial.executionPolicyPath
          ? readPolicy(initial.executionPolicyPath)
          : policySchema.parse({ version: 1, enabled: false, actions: [] });
        const patchPolicy = initial.patchPolicyPath
          ? readPatchPolicy(initial.patchPolicyPath)
          : patchPolicySchema.parse({ version: 1, enabled: false, profiles: [] });
        this.commit(
          validateManagedConfiguration(executionPolicy, patchPolicy, initial.settings),
          "system-import",
          0,
        );
      }
      this.current();
      this.repairPermissions();
    } catch (error) {
      this.close();
      throw error;
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    process.off("exit", this.cleanup);
    if (existsSync(this.lockPath)) unlinkSync(this.lockPath);
  }

  current(): ManagedConfiguration {
    const revision = Number(readFileSync(this.currentPointer, "utf8"));
    if (!Number.isSafeInteger(revision) || revision < 1) throw new Error("Invalid admin revision");
    return this.readRevision(revision);
  }

  revisions(): RevisionSummary[] {
    return readdirSync(this.revisionsDirectory)
      .filter((name) => /^\d+$/.test(name))
      .map(Number)
      .sort((a, b) => b - a)
      .map((revision) => {
        const metadata = metadataSchema.parse(
          parseJson(join(this.revisionsDirectory, String(revision), "metadata.json")),
        );
        if (metadata.revision !== revision) throw new Error("Admin revision metadata mismatch");
        return {
          ...metadata,
          approvalMode: this.readRevision(revision).settings.approvalMode,
        };
      });
  }

  revision(revision: number): ManagedConfiguration {
    return this.readRevision(revision);
  }

  save(
    value: Pick<ManagedConfiguration, "settings" | "executionPolicy" | "patchPolicy">,
    actor: string,
    expectedRevision: number,
  ): ManagedConfiguration {
    return this.commit(
      validateManagedConfiguration(value.executionPolicy, value.patchPolicy, value.settings),
      actor,
      expectedRevision,
    );
  }

  rollback(revision: number, actor: string, expectedRevision: number): ManagedConfiguration {
    const target = this.readRevision(revision);
    return this.save(target, actor, expectedRevision);
  }

  private readRevision(revision: number): ManagedConfiguration {
    const path = join(this.revisionsDirectory, String(revision));
    const metadata = metadataSchema.parse(parseJson(join(path, "metadata.json")));
    if (metadata.revision !== revision) throw new Error("Admin revision metadata mismatch");
    // Check the stored snapshot before newer schema defaults are applied.
    const executionPolicy = parseJson(join(path, "execution-policy.json"));
    const patchPolicy = parseJson(join(path, "patch-policy.json"));
    const settings = parseJson(join(path, "settings.json"));
    if (fingerprint({ executionPolicy, patchPolicy, settings }) !== metadata.fingerprint)
      throw new Error("Admin revision fingerprint mismatch");
    const parsed = validateManagedConfiguration(executionPolicy, patchPolicy, settings);
    return { ...parsed, revision, updatedAt: metadata.updatedAt, actor: metadata.actor };
  }

  private repairPermissions(): void {
    chmodSync(this.currentPointer, 0o600);
    for (const name of readdirSync(this.revisionsDirectory).filter((entry) =>
      /^\d+$/.test(entry),
    )) {
      const directory = join(this.revisionsDirectory, name);
      chmodSync(directory, 0o700);
      for (const file of [
        "settings.json",
        "execution-policy.json",
        "patch-policy.json",
        "metadata.json",
      ])
        chmodSync(join(directory, file), 0o600);
    }
  }

  private commit(
    value: Pick<ManagedConfiguration, "settings" | "executionPolicy" | "patchPolicy">,
    actor: string,
    expectedRevision: number,
  ): ManagedConfiguration {
    const previous = existsSync(this.currentPointer) ? this.current() : undefined;
    if ((previous?.revision ?? 0) !== expectedRevision)
      throw new ConfigurationConflict("Configuration changed; refresh before saving");
    // A crash after installing a complete revision but before swapping CURRENT
    // leaves an immutable, unauthoritative audit record. Skip over it rather
    // than permanently blocking the next valid save.
    const highestRevision = readdirSync(this.revisionsDirectory)
      .filter((name) => /^\d+$/.test(name))
      .map(Number)
      .reduce((highest, candidate) => Math.max(highest, candidate), 0);
    const revision = Math.max(expectedRevision, highestRevision) + 1;
    const destination = join(this.revisionsDirectory, String(revision));
    if (existsSync(destination)) throw new Error("Configuration revision already exists");
    const payload = {
      settings: value.settings,
      executionPolicy: value.executionPolicy,
      patchPolicy: value.patchPolicy,
    };
    const currentFingerprint = fingerprint(payload);
    const beforePayload = previous
      ? {
          settings: previous.settings,
          executionPolicy: previous.executionPolicy,
          patchPolicy: previous.patchPolicy,
        }
      : undefined;
    const metadata = metadataSchema.parse({
      revision,
      updatedAt: new Date().toISOString(),
      actor,
      fingerprint: currentFingerprint,
      ...(previous
        ? {
            previousFingerprint: metadataSchema.parse(
              parseJson(join(this.revisionsDirectory, String(previous.revision), "metadata.json")),
            ).fingerprint,
          }
        : {}),
      changedPaths: beforePayload ? changedPaths(beforePayload, payload) : ["/"],
    });
    // Only stage a revision once its payload and audit metadata both validate.
    const temporary = join(this.revisionsDirectory, `.${revision}.${randomUUID()}.tmp`);
    mkdirSync(temporary, { mode: 0o700 });
    writePrivate(join(temporary, "settings.json"), JSON.stringify(value.settings, null, 2));
    writePrivate(
      join(temporary, "execution-policy.json"),
      JSON.stringify(value.executionPolicy, null, 2),
    );
    writePrivate(join(temporary, "patch-policy.json"), JSON.stringify(value.patchPolicy, null, 2));
    writePrivate(join(temporary, "metadata.json"), JSON.stringify(metadata, null, 2));
    syncDirectory(temporary);
    renameSync(temporary, destination);
    syncDirectory(this.revisionsDirectory);
    const pointer = join(this.directory, `.CURRENT.${randomUUID()}.tmp`);
    writePrivate(pointer, String(revision));
    renameSync(pointer, this.currentPointer);
    syncDirectory(this.directory);
    return this.readRevision(revision);
  }
}
