import { randomUUID } from "node:crypto";
import { z } from "zod";
import type { Action1Client } from "../action1/client.js";
import {
  fingerprint,
  exactGroupName,
  identifier,
  isSourced,
  type ApprovedAction,
  type DispatchEntry,
  type NativeAuthorization,
  type Policy,
} from "../execution/policy.js";
import {
  ExecutionRejection,
  preflightFailure,
  rejectionCode,
  type PreflightFailure,
} from "../execution/rejections.js";
import { snapshot } from "../execution/snapshot.js";
import type { ExecutionService, PatchRunContext, Run } from "../execution/service.js";
import type { RunStore } from "../execution/store.js";
import { sanitizeObject } from "../security/redact.js";
import {
  endpointIdDescription,
  endpointIdsDescription,
  exactGroupDescription,
  patchWindowDescription,
  requestIdDescription,
} from "../mcp/contract.js";
import {
  campaignWaveSize,
  matchingUpdateSchema,
  packageIdentifier,
  nativeAuthorization,
  type PatchPolicy,
  type PatchProfile,
  type MatchingUpdate,
  type UpdateSelection,
} from "./policy.js";
import {
  browserVerified,
  effectiveSeverities,
  exclusion,
  selectionFor,
  groupInventory,
  inventory,
  isWorkstation,
  nativeFailureHint,
  nativeGroups,
  outputText,
  time,
  type Inventory,
  type Update,
} from "./evidence.js";

import { resolveNativeScope, nativePackageEvidence, checkPlanScope } from "./nativeScope.js";
import { isInstallerBusyFailure, isRetryableWindowsDownloadFailure } from "./retry.js";
import { packageSelectionDescription } from "../mcp/contract.js";

export const planPatchSchema = z
  .object({
    profileId: identifier,
    groupName: exactGroupName.describe(exactGroupDescription).optional(),
    // Optional narrowing supports a pilot; it can never widen the captured group.
    endpointIds: z
      .array(identifier.describe(endpointIdDescription))
      .min(1)
      .max(500)
      .describe(endpointIdsDescription)
      .optional(),
    packageIds: z
      .array(packageIdentifier)
      .min(1)
      .max(100)
      .refine((ids) => new Set(ids).size === ids.length, "Package IDs must be unique")
      .describe(packageSelectionDescription)
      .optional(),
    requestId: z.string().uuid().describe(requestIdDescription),
  })
  .strict();
type PlanInput = z.infer<typeof planPatchSchema>;
export const planCampaignSchema = planPatchSchema
  .extend({
    // Reboots are disruptive and must be explicitly opted into for each
    // immutable campaign plan. The policy/profile only define availability.
    allowReboots: z
      .boolean()
      .default(false)
      .describe(
        "Explicit immutable permission for this campaign to dispatch reviewed one-endpoint reboot actions; defaults to false",
      ),
  })
  .strict();
type CampaignPlanInput = z.infer<typeof planCampaignSchema>;
export type EndpointState =
  | "residual_failed"
  | "inventory_conflict"
  | "prerequisite_missing"
  | "reboot_unconfirmed"
  | "excluded_only"
  | "unknown_execution"
  | "no_updates_selected"
  | "queued"
  | "running"
  | "verified_current"
  | "pending_reboot"
  | "offline"
  | "failed"
  | "excluded"
  | "awaiting_fresh_inventory";
export interface PatchStep {
  id: string;
  endpointId: string;
  actionId: string;
  kind: "native" | "chrome" | "edge" | "diagnostic" | "reboot";
  updates: Update[];
  actions: Record<string, unknown>[];
  requestId: string;
  runId?: string;
  /** Full, fixed Action1 window for installations planned under the new timing policy. */
  executionWindowMinutes?: number;
  preflightFailure?: PreflightFailure;
  state:
    | "queued"
    | "preparing"
    | "waiting_approval"
    | "submitted"
    | "unknown"
    | "succeeded"
    | "failed"
    | "cancelled";
  attempt: number;
  completedAt?: string;
  output?: string;
  error?: string;
  terminalConfirmed?: boolean;
  retryable?: boolean;
  retryAt?: string;
  retryReason?: "installer_busy" | "windows_download";
  deferredForReboot?: boolean;
  detailsComplete?: boolean;
  disconnectedObserved?: boolean;
  rebootVerifiedAt?: string;
  postReboot?: boolean;
}
export interface PatchJob {
  id: string;
  requestId: string;
  requestHash: string;
  requester: string;
  input: PlanInput | CampaignPlanInput;
  profile: PatchProfile;
  policyHash: string;
  actionHashes: Record<string, string>;
  /** Absent on durable jobs written before profiles owned their rules. */
  selection?: UpdateSelection;
  /** Legacy jobs that derived their rules from a reviewed automation template. */
  template?: MatchingUpdate;
  createdAt: string;
  expiresAt: string;
  startedAt?: string;
  deadline?: string;
  verificationUntil?: string;
  state:
    | "planning"
    | "planned"
    | "running"
    | "completed"
    | "completed_with_residuals"
    | "expired"
    | "stopped"
    | "deadline"
    | "blocked";
  settledAt?: string;
  planningErrorCode?: string;
  campaign?: {
    waveSize: number;
    wave: number;
    pass: number;
    skippedEndpointIds: string[];
    policyHash: string;
    windowMinutes: number;
    allowReboots: boolean;
  };
  targets: {
    id: string;
    name: string;
    state: EndpointState;
    baseline: Inventory;
    verification?: Inventory;
    scanObserved?: boolean;
    /** Verification supplied by a separately dispatched allowlisted reboot. */
    rebootVerifiedAt?: string;
    note?: string;
  }[];
  excluded: { endpointId: string; update: Update; reason: string }[];
  nativeScope?: Awaited<ReturnType<typeof resolveNativeScope>>;
  selectionProblems?: string[];
  protectedEndpointIds?: string[];
  steps: PatchStep[];
  events: { at: string; message: string }[];
}
const unsettled = (s: PatchStep) =>
  ["preparing", "waiting_approval", "submitted", "unknown"].includes(s.state);

function reservedIds(job: PatchJob, execution: ExecutionService): Set<string> {
  const ids = new Set(job.steps.filter(unsettled).map((step) => step.endpointId));
  if (job.state === "running") {
    for (const step of job.steps) if (step.state === "queued") ids.add(step.endpointId);
    for (const target of job.targets)
      if (job.campaign || target.state === "pending_reboot") ids.add(target.id);
  } else {
    // Stopping dispatch does not finish a remote reboot. The execution worker
    // continues reconnect verification even after this job stops polling.
    for (const step of job.steps) {
      if (step.kind !== "reboot" || step.state !== "succeeded" || step.rebootVerifiedAt) continue;
      const run = execution.findByRequestId(step.requestId);
      if (!run || execution.occupiesRebootSlot(run)) ids.add(step.endpointId);
    }
  }
  return ids;
}

function hasPackageWork(job: PatchJob, endpointId: string): boolean {
  return job.steps.some((step) => step.endpointId === endpointId && step.updates.length > 0);
}

function hasRebootWork(job: PatchJob, endpointId: string): boolean {
  return job.steps.some(
    (step) =>
      step.endpointId === endpointId &&
      step.updates.length > 0 &&
      (step.deferredForReboot || (step.state === "succeeded" && step.terminalConfirmed)),
  );
}

function rebootFlag(row?: Record<string, unknown>): boolean {
  return row?.reboot_required === true || row?.reboot_required === "Yes";
}

function canReboot(
  job: PatchJob,
  target: PatchJob["targets"][number],
  row?: Record<string, unknown>,
): boolean {
  return !!(
    job.campaign?.allowReboots &&
    job.profile.rebootActionId &&
    target.state === "pending_reboot" &&
    !target.rebootVerifiedAt &&
    row?.status === "Connected" &&
    isWorkstation(row) &&
    rebootFlag(row) &&
    hasRebootWork(job, target.id) &&
    !job.steps.some(
      (s) =>
        s.endpointId === target.id && (s.kind === "reboot" || s.state === "queued" || unsettled(s)),
    )
  );
}

// A positive message is advisory. Only the structured flag can trigger a campaign reboot.
function reportsReboot(step: PatchStep): boolean {
  return /(?:^|[\r\n])[ \t]*(?:reboot required|pending reboot detected)(?:[.!]|[ \t]*$|[ \t]*:[ \t]*(?:yes|true)\b)/im.test(
    step.output ?? "",
  );
}

const verificationGraceMs = 30 * 60_000;
const downloadRetryDelayMs = 5 * 60_000;
const monitoring = (job: PatchJob) =>
  job.state === "running" ||
  job.steps.some((step) => unsettled(step) && step.state !== "unknown") ||
  !!job.verificationUntil;

function installationWindow(job: PatchJob, entry: DispatchEntry): number {
  // Campaigns use the authorized action window and have a separate hard deadline.
  return job.campaign
    ? entry.executionWindowMinutes
    : Math.min(job.profile.executionWindowMinutes, entry.executionWindowMinutes);
}

function dispatchWindow(job: PatchJob): number {
  return (
    job.campaign?.windowMinutes ??
    job.profile.dispatchWindowMinutes ??
    job.profile.executionWindowMinutes
  );
}

function hasDispatchTime(job: PatchJob, step: PatchStep, now: number): boolean {
  // An independent install only needs to start before the dispatch cutoff.
  // Hard deadlines still require the whole reserved window, at least one minute.
  if (!job.campaign && step.executionWindowMinutes !== undefined) return now < time(job.deadline);
  const requiredMinutes = step.executionWindowMinutes ?? 1;
  return now + requiredMinutes * 60_000 <= time(job.deadline);
}

function beginDeadlineVerification(job: PatchJob, now: number): void {
  if (
    job.state !== "deadline" ||
    job.campaign ||
    job.verificationUntil ||
    job.steps.some(unsettled) ||
    !job.steps.some((step) => step.executionWindowMinutes && step.state === "succeeded")
  )
    return;
  job.settledAt ??= new Date(now).toISOString();
  job.verificationUntil = new Date(time(job.settledAt) + verificationGraceMs).toISOString();
}

export class PatchService {
  private jobs = new Map<string, PatchJob>();
  private chain: Promise<unknown> = Promise.resolve();
  private timer: ReturnType<typeof setInterval> | undefined;
  private ticking: Promise<void> | undefined;
  private lastDispatchJobId?: string;
  private planning = new Map<string, Promise<void>>();
  private closing = false;
  constructor(
    private readonly client: Action1Client,
    private readonly execution: ExecutionService,
    private readonly policy: () => PatchPolicy,
    private readonly executionPolicy: () => Policy,
    private readonly store: Pick<RunStore<PatchJob>, "all" | "save">,
    private readonly now: () => number = Date.now,
  ) {
    for (const job of store.all()) this.jobs.set(job.id, job);
    execution.setPatchHooks({
      actions: (context, entry) => this.actions(context, entry),
      nativeAuthorization: (context, actionId) => this.nativeAuthorizationFor(context, actionId),
      validate: (run, rows) => this.validate(run, rows),
      guard: (run) => this.guard(run),
      pendingReboot: (entry, id) =>
        [...this.jobs.values()].some(
          (j) =>
            j.profile.organizationId === entry.organizationId &&
            j.profile.rebootActionId === entry.id &&
            j.targets.some(
              (t) =>
                t.id === id &&
                t.state === "pending_reboot" &&
                (t.verification ?? t.baseline).reboot,
            ) &&
            !j.steps.some((s) => s.endpointId === id && s.rebootVerifiedAt),
        ),
      rebootVerified: (entry, id, verifiedAt) => this.recordStandaloneReboot(entry, id, verifiedAt),
      validateStandalone: (entry, ids) => this.validateStandalone(entry, ids),
      standaloneGuard: (entry, ids) => this.standaloneGuard(entry, ids),
    });
  }
  allJobs(): PatchJob[] {
    return structuredClone([...this.jobs.values()]);
  }
  startWorker(): void {
    if (this.timer) return;
    for (const job of this.jobs.values())
      if (job.state === "planning" && job.campaign) this.scheduleCampaignPlanning(job.id);
    this.timer = setInterval(() => {
      void this.tick().catch(() => undefined);
    }, 15000);
    this.timer.unref();
  }
  async close(): Promise<void> {
    this.closing = true;
    if (this.timer) clearInterval(this.timer);
    await this.ticking;
    await this.chain;
    // Campaign planning is read-only. Do not hold shutdown or journal locks
    // while a long Action1 inventory read drains; closing prevents its commit.
  }
  private serial<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.chain.then(fn);
    this.chain = next.catch(() => undefined);
    return next;
  }
  private scheduleCampaignPlanning(id: string): void {
    if (this.closing || this.planning.has(id)) return;
    const task = this.completeCampaignPlanning(id).finally(() => this.planning.delete(id));
    this.planning.set(id, task);
    void task.catch(() => undefined);
  }
  private async completeCampaignPlanning(id: string): Promise<void> {
    const current = this.jobs.get(id);
    if (!current?.campaign || current.state !== "planning") return;
    try {
      await this.buildPlan(structuredClone(current.input), current.requester, true, current);
    } catch (error) {
      const live = this.jobs.get(id);
      if (!live || live.state !== "planning" || this.closing) return;
      live.state = "blocked";
      live.planningErrorCode = rejectionCode(error);
      this.event(
        live,
        "Campaign planning failed; inspect policy, scope, definitions, or inventory before creating a new request",
      );
    }
  }
  private save(job: PatchJob): void {
    try {
      this.store.save(job);
      this.jobs.set(job.id, job);
    } catch {
      this.closing = true;
      if (this.timer) clearInterval(this.timer);
      throw new Error("Patch journal unavailable; worker halted");
    }
  }
  private async validateStandalone(entry: ApprovedAction, ids: string[]): Promise<void> {
    if (
      !this.policy().profiles.some(
        (p) => p.organizationId === entry.organizationId && p.rebootActionId === entry.id,
      )
    )
      return;
    if (ids.length !== 1) throw new Error("Reboots require exactly one endpoint");
    const rows = await groupInventory(this.client, entry.organizationId);
    const row = rows.find((r) => r.id === ids[0]);
    const durable = [...this.jobs.values()].some(
      (j) =>
        j.profile.organizationId === entry.organizationId &&
        j.profile.rebootActionId === entry.id &&
        j.targets.some(
          (t) =>
            t.id === ids[0] &&
            t.state === "pending_reboot" &&
            (t.verification ?? t.baseline).reboot,
        ),
    );
    if (
      !row ||
      !isWorkstation(row) ||
      row.status !== "Connected" ||
      !(row.reboot_required === true || row.reboot_required === "Yes" || durable)
    )
      throw new Error(
        "Reboot requires a connected workstation and current or durable pending-reboot evidence",
      );
  }
  private standaloneGuard(entry: ApprovedAction, ids: string[]): void {
    for (const job of this.jobs.values()) {
      if (job.profile.organizationId !== entry.organizationId) continue;
      const reserved = reservedIds(job, this.execution);
      const blocked = ids.some((id) => {
        if (!reserved.has(id)) return false;
        const target = job.targets.find((candidate) => candidate.id === id);
        const approvedPendingReboot =
          entry.id === job.profile.rebootActionId &&
          target?.state === "pending_reboot" &&
          !job.steps.some(
            (step) => step.endpointId === id && (step.state === "queued" || unsettled(step)),
          );
        return !approvedPendingReboot;
      });
      if (blocked)
        throw new Error("Endpoint reserved by patch job; resolve it through an approved workflow");
    }
  }
  private event(job: PatchJob, message: string): void {
    job.events.push({ at: new Date(this.now()).toISOString(), message });
    job.events = job.events.slice(-200);
    this.save(job);
  }
  private recordStandaloneReboot(
    entry: Pick<DispatchEntry, "id" | "organizationId">,
    endpointId: string,
    verifiedAt: string,
  ): void {
    for (const job of this.jobs.values()) {
      if (
        job.profile.organizationId !== entry.organizationId ||
        job.profile.rebootActionId !== entry.id
      )
        continue;
      const target = job.targets.find((candidate) => candidate.id === endpointId);
      if (!target || target.state !== "pending_reboot") continue;
      target.rebootVerifiedAt = verifiedAt;
      target.state = "awaiting_fresh_inventory";
      target.note = "Standalone reboot verified; awaiting refreshed patch inventory";
      this.event(job, `Verified standalone reboot for ${target.name}; refreshing inventory`);
    }
  }
  private profile(id: string): PatchProfile {
    const policy = this.policy();
    const profile = policy.profiles.find((p) => p.id === id);
    if (!policy.enabled || !profile)
      throw new ExecutionRejection("patch_profile_unavailable", "Patch profile unavailable", {
        profileId: id,
      });
    if (!profile.nativePackagesOnly && !profile.scriptsReviewedNoRebootOrExcludedProducts)
      throw new ExecutionRejection(
        "patch_scripts_review_required",
        "Patch scripts require administrator review",
        {
          profileId: id,
          field: "scriptsReviewedNoRebootOrExcludedProducts",
        },
      );
    return profile;
  }
  /** Selection rules in force for a job, including ones restored from disk. */
  private selection(job: PatchJob): UpdateSelection {
    return job.selection ?? selectionFor(job.profile, job.template);
  }

  private exclusion(job: PatchJob, update: Update): string | undefined {
    const selection = this.selection(job);
    const reason = exclusion(
      update,
      job.profile,
      selection,
      this.now(),
      this.policy().globalUpdateExclusions,
    );
    if (reason) return reason;
    // Keep unrelated campaign work eligible when a latest-version script cannot
    // honor catalog approval. Ordinary jobs retain the explicit planning rejection.
    if (
      job.campaign &&
      !job.nativeScope &&
      update.browser &&
      selection.requireCatalogApproval &&
      !(update.browser === "chrome" && job.profile.chromeLatestScriptApproved)
    )
      return "Browser script cannot enforce an approved version";
    return undefined;
  }

  /** For roles that must always resolve to a hash-pinned Action1 object. */
  private sourcedEntry(id: string, profile: PatchProfile): ApprovedAction {
    const entry = this.entry(id, profile);
    if (!isSourced(entry)) throw new Error("Action unavailable in this organization");
    return entry;
  }

  private entry(id: string, profile: PatchProfile): DispatchEntry {
    const native = nativeAuthorization(profile);
    if (native && id === native.id) {
      const policy = this.executionPolicy();
      if (!policy.enabled) throw new Error("Action unavailable in this organization");
      // An approved action must never be shadowed by a synthesised authorization.
      if (policy.actions.some((a) => a.id === native.id))
        throw new Error("Approved action ID collides with this profile's authorization");
      return native;
    }
    const policy = this.executionPolicy();
    const entry = policy.actions.find((a) => a.id === id);
    if (!policy.enabled || !entry || entry.organizationId !== profile.organizationId)
      throw new Error("Action unavailable in this organization");
    return entry;
  }
  private entryHash(entry: DispatchEntry): string {
    const globalTargetExclusions =
      this.executionPolicy().globalTargetExclusions.find(
        (candidate) => candidate.organizationId === entry.organizationId,
      ) ?? null;
    return fingerprint({ entry, globalTargetExclusions });
  }

  /** Resolves a source-less native authorization for the execution service. */
  private nativeAuthorizationFor(
    context: PatchRunContext,
    actionId: string,
  ): NativeAuthorization | undefined {
    const job = this.jobs.get(context.jobId);
    if (!job) return undefined;
    const native = nativeAuthorization(job.profile);
    return native && native.id === actionId ? native : undefined;
  }
  private get(id: string, requester?: string): PatchJob {
    const job = this.jobs.get(id);
    if (!job || (requester && job.requester !== requester)) throw new Error("Patch job not found");
    return job;
  }
  private nextAction(
    job: PatchJob,
  ): { tool: string; arguments: Record<string, unknown>; instruction: string } | undefined {
    if (job.state === "planned" && !job.steps.length) return undefined;
    const unknown = job.steps.find((step) => step.state === "unknown" && step.runId);
    if (unknown && !monitoring(job))
      return {
        tool: "action1_get_approved_run",
        arguments: { runId: unknown.runId, endpointId: unknown.endpointId },
        instruction:
          "Reconcile the unresolved execution with Action1. Do not submit replacement work.",
      };
    if (job.campaign) {
      if (job.state === "planned")
        return {
          tool: "action1_start_patch_campaign",
          arguments: { campaignId: job.id },
          instruction: "Start only after reviewing captured scope, exclusions, and user impact.",
        };
      if (job.state === "planning" || monitoring(job))
        return {
          tool: "action1_get_patch_campaign",
          arguments: { campaignId: job.id, includeEvidence: false },
          instruction:
            "Poll this durable campaign ID; do not repeat the planning or start mutation.",
        };
      if (job.state === "blocked")
        return {
          tool: "action1_get_patch_campaign",
          arguments: { campaignId: job.id, includeEvidence: true },
          instruction:
            "Inspect the blocked durable record. Do not create replacement work until the reported cause is resolved.",
        };
      return undefined;
    }
    if (job.state === "planned")
      return {
        tool: "action1_start_patch_job",
        arguments: { jobId: job.id },
        instruction: "Start only after reviewing exact targets, selected updates, and user impact.",
      };
    if (monitoring(job))
      return {
        tool: "action1_get_patch_job",
        arguments: { jobId: job.id, includeEvidence: false },
        instruction: "Poll this durable job ID; do not repeat the start mutation.",
      };
    if (job.state === "blocked")
      return {
        tool: "action1_get_patch_job",
        arguments: { jobId: job.id, includeEvidence: true },
        instruction:
          "Inspect the blocked durable record. Do not create replacement work until the reported cause is resolved.",
      };
    return undefined;
  }
  list(): unknown {
    const policy = this.policy();
    return {
      enabled: policy.enabled,
      profiles: policy.enabled ? policy.profiles : [],
      campaigns: policy.campaigns,
      windowPolicy: patchWindowDescription,
      globalUpdateExclusions: policy.globalUpdateExclusions,
      rebootPolicy:
        "Ordinary jobs never reboot. Campaigns default to no reboots and require allowReboots=true in the immutable plan before the separate allowlisted reboot action can be used.",
    };
  }
  listSummary(): unknown {
    const policy = this.policy();
    return sanitizeObject({
      enabled: policy.enabled,
      windowPolicy: patchWindowDescription,
      profiles: policy.enabled
        ? policy.profiles.map((profile) => ({
            id: profile.id,
            name: profile.name,
            mode: profile.mode,
            includeSecuritySeverities: effectiveSeverities(profile),
            retryTransientDownloads: profile.retryTransientDownloads === true,
            campaignWaveSize: campaignWaveSize(profile, policy.campaigns),
            nativePackagesOnly: profile.nativePackagesOnly === true,
            organizationId: profile.organizationId,
            allowedGroupNames: profile.allowedGroupNames,
            maxEndpoints: profile.maxEndpoints,
            executionWindowMinutes: profile.executionWindowMinutes,
            dispatchWindowMinutes: profile.dispatchWindowMinutes ?? profile.executionWindowMinutes,
            rebootAvailable: profile.rebootActionId !== undefined,
            scriptsReviewedNoRebootOrExcludedProducts:
              profile.scriptsReviewedNoRebootOrExcludedProducts,
            browserProcessClosureApproved: profile.browserProcessClosureApproved,
            catalogApprovalRequired:
              profile.chromeLatestScriptApproved === true
                ? false
                : profile.updateSelection?.requireCatalogApproval,
            nativeCatalogApprovalRequired: profile.updateSelection?.requireCatalogApproval,
            chromeLatestScriptApproved: profile.chromeLatestScriptApproved === true,
            chromeDeployment:
              profile.chromeLatestScriptApproved === true
                ? "reviewed_script_latest"
                : "reviewed_script_catalog_gate",
            automaticCatalogApproval: false,
          }))
        : [],
      campaigns: policy.campaigns,
      globalUpdateExclusions:
        policy.globalUpdateExclusions.excludeNames.length +
        policy.globalUpdateExclusions.excludePackageIds.length,
      rebootPolicy:
        "Ordinary jobs never reboot. Campaigns default to no reboots and require allowReboots=true in the immutable plan before the separate allowlisted reboot action can be used.",
      evidenceAvailable: true,
      nextActions: [
        {
          tool: "action1_search_endpoints",
          arguments: { responseMode: "summary" },
          instruction:
            "Refresh exact group membership and copy endpoint id fields before narrowing a plan.",
        },
        {
          tool: "action1_plan_patch_campaign",
          instruction: "Prefer one durable campaign for a full allowed group.",
        },
      ],
    });
  }
  private findRequest(requestId: string, requester?: string): PatchJob | undefined {
    // Older journals hashed the original UUID spelling. Keep that spelling on
    // replay and prefer exact matches if legacy records differ only in case.
    const key = requestId.toLowerCase();
    const matches = [...this.jobs.values()].filter(
      (job) =>
        job.requestId.toLowerCase() === key &&
        (requester === undefined || job.requester === requester),
    );
    const exact = matches.find((job) => job.requestId === requestId);
    if (!exact && matches.length > 1)
      throw new ExecutionRejection("request_id_conflict", "Ambiguous legacy request ID");
    return exact ?? matches[0];
  }
  byRequestId(requestId: string, requester: string): unknown {
    const job = this.findRequest(requestId, requester);
    if (!job) throw new Error("Patch plan not found");
    return job.campaign ? this.campaignView(job.id, requester) : this.summary(job.id, requester);
  }

  private nativePreview(job: PatchJob) {
    if (!job.nativeScope) return {};
    return {
      nativeGroups: job.nativeScope.groups.map(({ id, name }) => ({ id, name })),
      packageSelection: job.input.packageIds ?? "allEligible",
      approvalMode: this.execution.approvalMode,
      catalogApprovalRequired: this.selection(job).requireCatalogApproval,
      automaticCatalogApproval: false,
      allowReboots: job.campaign?.allowReboots === true,
      selectionProblems: job.selectionProblems ?? [],
    };
  }
  view(id: string, requester: string): unknown {
    const job = this.get(id, requester);
    return sanitizeObject({
      ...job,
      catalogApprovalRequired:
        job.profile.chromeLatestScriptApproved === true
          ? false
          : job.selection?.requireCatalogApproval,
      nativeCatalogApprovalRequired: job.selection?.requireCatalogApproval,
      chromeLatestScriptApproved: job.profile.chromeLatestScriptApproved === true,
      ...this.nativePreview(job),
      ...(job.nativeScope ? nativePackageEvidence(job) : {}),
      dispatchWindowMinutes: dispatchWindow(job),
      monitoring: monitoring(job),
      steps: job.steps.map((s) => ({
        ...s,
        actions: undefined,
        run: s.runId ? this.execution.view(s.runId, requester) : undefined,
      })),
      notice: job.nativeScope
        ? "One native instance per selected endpoint/package. Inspect packageResults and endpoint verification. Submitted work can continue after a stop."
        : "Stopping prevents future dispatch; submitted work may continue. Browser scripts close applications and may fetch a newer release than the inventory target. Unknown outcomes retain endpoint reservations. Success requires fresh inventory and browser version evidence.",
      ...(job.state === "planned" && !job.steps.length
        ? { planMessage: "No packages selected. Nothing queued." }
        : {}),
      nextAction: this.nextAction(job),
    });
  }
  summary(id: string, requester: string): unknown {
    const job = this.get(id, requester);
    const targetCounts: Record<string, number> = {};
    const stepCounts: Record<string, number> = {};
    for (const target of job.targets)
      targetCounts[target.state] = (targetCounts[target.state] ?? 0) + 1;
    for (const step of job.steps) stepCounts[step.state] = (stepCounts[step.state] ?? 0) + 1;
    const relevantSteps = job.steps.filter(
      (step) => !["succeeded", "cancelled"].includes(step.state) || step.error !== undefined,
    );
    return sanitizeObject({
      id: job.id,
      requestId: job.requestId,
      ...this.nativePreview(job),
      approvalRuns: job.steps
        .filter((s) => s.state === "waiting_approval" && s.runId)
        .map((s) => this.execution.view(s.runId!, requester)),
      state: job.state,
      groupName: job.input.groupName,
      profileId: job.profile.id,
      catalogApprovalRequired:
        job.profile.chromeLatestScriptApproved === true
          ? false
          : job.selection?.requireCatalogApproval,
      nativeCatalogApprovalRequired: job.selection?.requireCatalogApproval,
      chromeLatestScriptApproved: job.profile.chromeLatestScriptApproved === true,
      chromeDeployment:
        job.profile.chromeLatestScriptApproved === true
          ? "reviewed_script_latest"
          : "reviewed_script_catalog_gate",
      createdAt: job.createdAt,
      expiresAt: job.expiresAt,
      startedAt: job.startedAt,
      deadline: job.deadline,
      dispatchWindowMinutes: dispatchWindow(job),
      monitoring: monitoring(job),
      verificationUntil: job.verificationUntil,
      settledAt: job.settledAt,
      targets: {
        total: job.targets.length,
        counts: targetCounts,
        preview: job.targets.slice(0, 10).map((target) => {
          const latest = target.verification ?? target.baseline;
          return {
            id: target.id,
            name: target.name,
            state: target.state,
            inventorySource: target.verification ? "verification" : "baseline",
            inventoryCheckedAt: latest.checkedAt,
            missingUpdates: latest.updates.length,
            rebootRequired: latest.reboot,
          };
        }),
        modelRowsTruncated: job.targets.length > 10,
      },
      excludedUpdates: job.excluded.length,
      steps: {
        total: job.steps.length,
        counts: stepCounts,
        activeOrProblematic: relevantSteps.slice(0, 25).map((step) => ({
          id: step.id,
          endpointId: step.endpointId,
          endpointName: job.targets.find((target) => target.id === step.endpointId)?.name,
          actionId: step.actionId,
          kind: step.kind,
          updateCount: step.updates.length,
          state: step.state,
          attempt: step.attempt,
          retryAt: step.retryAt,
          retryReason: step.retryReason,
          runId: step.runId,
          executionWindowMinutes: step.executionWindowMinutes,
          preflightFailure: step.preflightFailure,
          error: step.error,
        })),
        modelRowsTruncated: relevantSteps.length > 25,
      },
      recentEvents: job.events.slice(-10),
      recommendedPollAfterSeconds: monitoring(job) ? 300 : undefined,
      evidenceAvailable: true,
      notice:
        "Use includeEvidence=true for target baselines, package metadata, complete events and execution evidence.",
      ...(job.state === "planned" && !job.steps.length
        ? { planMessage: "No packages selected. Nothing queued." }
        : {}),
      nextAction: this.nextAction(job),
    });
  }
  campaignView(id: string, requester: string, evidence = false): unknown {
    const job = this.get(id, requester);
    if (!job.campaign) throw new Error("Campaign not found");
    if (evidence) return this.view(id, requester);
    const counts: Record<string, number> = {};
    for (const target of job.targets) counts[target.state] = (counts[target.state] ?? 0) + 1;
    const blocked = job.steps.filter((step) => step.preflightFailure);
    const retries = job.steps.filter((step) => step.state === "queued" && step.attempt === 1);
    return sanitizeObject({
      id,
      ...this.nativePreview(job),
      state: job.state,
      groupName: job.input.groupName,
      createdAt: job.createdAt,
      expiresAt: job.expiresAt,
      deadline: job.deadline,
      monitoring: monitoring(job),
      endpoints: job.targets.length,
      counts,
      excludedUpdates: job.excluded.length,
      queuedRetryCount: retries.length,
      queuedRetries: retries
        .slice(0, 10)
        .map(({ endpointId, retryReason, retryAt }) => ({ endpointId, retryReason, retryAt })),
      preflightFailureCount: blocked.length,
      preflightFailures: blocked.slice(0, 10).map((step) => ({
        endpointId: step.endpointId,
        runId: step.runId,
        ...step.preflightFailure,
      })),
      wave: job.targets.length ? job.campaign.wave + 1 : 0,
      waves: Math.ceil(job.targets.length / job.campaign.waveSize),
      pass: job.campaign.pass,
      waveSize: job.campaign.waveSize,
      allowReboots: job.campaign.allowReboots === true,
      catalogApprovalRequired:
        job.profile.chromeLatestScriptApproved === true
          ? false
          : job.selection?.requireCatalogApproval,
      nativeCatalogApprovalRequired: job.selection?.requireCatalogApproval,
      chromeLatestScriptApproved: job.profile.chromeLatestScriptApproved === true,
      skippedEndpointIds: job.campaign.skippedEndpointIds,
      skippedEndpointPolicy:
        "Endpoints disconnected at planning are permanently skipped and never added later",
      recommendedPollAfterSeconds:
        job.state === "planning" ? 60 : monitoring(job) ? 600 : undefined,
      planningErrorCode: job.planningErrorCode,
      ...(job.state === "planned" && !job.steps.length
        ? { planMessage: "No packages selected. Nothing queued." }
        : {}),
      nextAction: this.nextAction(job),
      approvalRuns: job.steps
        .filter((s) => s.state === "waiting_approval")
        .map((s) => this.execution.view(s.runId!, requester)),
      notice:
        job.campaign.allowReboots === true
          ? "Reboots were explicitly enabled for this campaign. Exact one-endpoint reboot actions may be dispatched when evidence requires them; prompts apply to interactive users and unattended machines may reboot immediately."
          : "Reboots are disabled for this campaign. Reboot-required endpoints remain pending_reboot and receive no reboot action.",
    });
  }
  planCampaign(raw: CampaignPlanInput, requester: string): Promise<unknown> {
    return this.serial(async () => {
      if (this.closing) throw new Error("Patch service is stopping");
      const input = planCampaignSchema.parse(raw);
      input.packageIds?.sort();
      if (input.endpointIds) input.endpointIds.sort();
      const prior = this.findRequest(input.requestId);
      if (prior) input.requestId = prior.requestId;
      const requestHash = fingerprint({ input, requester, campaign: true });
      if (prior) {
        if (prior.requestHash !== requestHash)
          throw new ExecutionRejection(
            "request_id_conflict",
            "Request ID reused with different input",
          );
        if (!prior.campaign) throw new Error("Request ID belongs to a patch job");
        return this.campaignView(prior.id, requester);
      }
      const profile = this.profile(input.profileId);
      checkPlanScope(profile, input);
      if (input.allowReboots && !profile.rebootActionId)
        throw new Error("Campaign reboots requested but no reviewed reboot action is configured");
      const createdAt = new Date(this.now()).toISOString();
      const job: PatchJob = {
        id: randomUUID(),
        requestId: input.requestId,
        requestHash,
        requester,
        input,
        profile: structuredClone(profile),
        policyHash: fingerprint({
          profile,
          globalUpdateExclusions: this.policy().globalUpdateExclusions,
        }),
        actionHashes: {},
        ...(profile.updateSelection ? { selection: structuredClone(profile.updateSelection) } : {}),
        createdAt,
        expiresAt: new Date(this.now() + 60 * 60000).toISOString(),
        state: "planning",
        campaign: {
          waveSize: campaignWaveSize(profile, this.policy().campaigns),
          wave: 0,
          pass: 0,
          skippedEndpointIds: [],
          policyHash: fingerprint({ ...this.policy().campaigns, enabled: undefined }),
          windowMinutes: this.policy().campaigns.windowMinutes,
          allowReboots: input.allowReboots,
        },
        targets: [],
        excluded: [],
        steps: [],
        events: [],
      };
      this.event(job, "Campaign planning queued; no endpoint actions submitted");
      this.scheduleCampaignPlanning(job.id);
      return this.campaignView(job.id, requester);
    });
  }
  async startCampaign(id: string, requester: string): Promise<unknown> {
    const campaign = this.get(id, requester);
    if (!campaign.campaign) throw new Error("Campaign not found");
    if (campaign.state === "planning") throw new Error("Campaign planning is not complete");
    if (campaign.state === "blocked") throw new Error("Campaign planning failed; inspect status");
    await this.start(id, requester);
    return this.campaignView(id, requester);
  }
  stopCampaign(id: string, requester: string): unknown {
    if (!this.get(id, requester).campaign) throw new Error("Campaign not found");
    this.stop(id, requester);
    return this.campaignView(id, requester);
  }
  plan(raw: PlanInput, requester: string): Promise<unknown> {
    return this.serial(() => this.buildPlan(raw, requester));
  }
  private async buildPlan(
    raw: PlanInput | CampaignPlanInput,
    requester: string,
    campaign = false,
    existing?: PatchJob,
  ): Promise<unknown> {
    if (this.closing) throw new Error("Patch service is stopping");
    const input = campaign ? planCampaignSchema.parse(raw) : planPatchSchema.parse(raw);
    const allowReboots = campaign && "allowReboots" in input && input.allowReboots === true;
    input.packageIds?.sort();
    if (input.endpointIds) input.endpointIds.sort();
    const prior = this.findRequest(input.requestId);
    if (prior) input.requestId = prior.requestId;
    const hash = fingerprint({ input, requester, ...(campaign ? { campaign } : {}) });
    if (prior && prior.id !== existing?.id) {
      if (prior.requestHash !== hash)
        throw new ExecutionRejection(
          "request_id_conflict",
          "Request ID reused with different input",
        );
      return this.view(prior.id, requester);
    }
    const profile = this.profile(input.profileId);
    checkPlanScope(profile, input);
    const native = nativeAuthorization(profile);
    const nativeId = native ? native.id : profile.nativeActionId!;
    const reviewReboot = allowReboots || (!campaign && !profile.nativePackagesOnly);
    const entries = [
      ...(native ? [] : [nativeId]),
      profile.chromeActionId,
      profile.edgeActionId,
      ...(profile.rebootActionId && reviewReboot ? [profile.rebootActionId] : []),
      ...(profile.diagnosticActionId ? [profile.diagnosticActionId] : []),
    ];
    const definitions = new Map<string, Record<string, unknown>[]>();
    const actionHashes: Record<string, string> = {};
    for (const id of new Set(entries)) {
      if (!id) continue;
      const entry = this.entry(id, profile);
      if (!isSourced(entry)) continue;
      const def = await snapshot(this.client, entry);
      if (def.definitionHash !== entry.definitionHash || Object.keys(entry.parameters).length)
        throw new ExecutionRejection(
          "definition_changed",
          "Definition needs review or has unsupported parameters",
          { actionId: id, profileId: profile.id },
        );
      actionHashes[id] = this.entryHash(entry);
      definitions.set(id, def.actions);
    }
    if (profile.rebootActionId && reviewReboot) {
      const reboot = this.sourcedEntry(profile.rebootActionId, profile);
      const rebootActions = definitions.get(profile.rebootActionId)!;
      if (
        reboot.kind !== "automation" ||
        reboot.maxEndpoints !== 1 ||
        rebootActions.length !== 1 ||
        rebootActions[0]!.template_id !== "reboot"
      )
        throw new Error("Reboot role requires exactly one reviewed single-endpoint reboot step");
    }
    // A legacy profile still reads its selection rules from the reviewed
    // automation; a profile-owned one carries them directly.
    let template: MatchingUpdate | undefined;
    if (!native) {
      const steps = definitions.get(nativeId)!.filter((a) => a.template_id === "deploy_update");
      if (steps.length !== 1) throw new Error("Exactly one deploy-update template required");
      template = matchingUpdateSchema.parse(steps[0]!.params);
    } else {
      actionHashes[nativeId] = this.entryHash(native);
    }
    const selection = selectionFor(profile, template);
    // These are dedicated job actions, not a saved automation's preparatory scripts.
    const rows = await groupInventory(this.client, profile.organizationId);
    const nativeScope = profile.nativePackagesOnly
      ? await resolveNativeScope(this.client, profile, input.groupName, rows, input.endpointIds)
      : undefined;
    let targets = input.groupName
      ? rows.filter((r) => nativeGroups(r).includes(input.groupName!))
      : rows;
    if (input.endpointIds) {
      if (new Set(input.endpointIds).size !== input.endpointIds.length)
        throw new ExecutionRejection("duplicate_endpoint_ids", "Pilot endpoint IDs must be unique");
      const invalidEndpointIds = input.endpointIds.filter(
        (id) => !targets.some((row) => row.id === id),
      );
      if (invalidEndpointIds.length)
        throw new ExecutionRejection(
          "endpoint_scope_mismatch",
          "Pilot targets must use exact Action1 endpoint IDs from the exact group",
          { invalidEndpointIds },
        );
      targets = targets.filter((r) => input.endpointIds!.includes(String(r.id)));
    }
    const targetExclusions = this.executionPolicy().globalTargetExclusions.find(
      (candidate) => candidate.organizationId === profile.organizationId,
    );
    if (input.groupName && targetExclusions?.groupNames.includes(input.groupName))
      throw new Error("Requested group is protected by a global exclusion");
    const protectedEndpointIds = targets
      .filter(
        (row) =>
          targetExclusions?.endpointIds.includes(String(row.id)) ||
          nativeGroups(row).some((group) => targetExclusions?.groupNames.includes(group)),
      )
      .map((row) => String(row.id));
    if (input.endpointIds?.some((id) => protectedEndpointIds.includes(id)))
      throw new ExecutionRejection(
        "endpoint_protected",
        "Pilot contains an endpoint protected by a global exclusion",
        {
          protectedEndpointIds: input.endpointIds.filter((id) => protectedEndpointIds.includes(id)),
        },
      );
    targets = targets.filter((row) => !protectedEndpointIds.includes(String(row.id)));
    if (!targets.length && protectedEndpointIds.length)
      throw new Error("All requested endpoints are protected by global exclusions");
    const skippedEndpointIds = campaign
      ? targets.filter((r) => r.status !== "Connected").map((r) => String(r.id))
      : [];
    if (campaign) targets = targets.filter((r) => r.status === "Connected");
    if (
      (!targets.length && !(nativeScope && skippedEndpointIds.length)) ||
      targets.length > (campaign ? this.policy().campaigns.maxEndpoints : profile.maxEndpoints)
    )
      throw new ExecutionRejection(
        "patch_target_limit",
        "Group empty or exceeds overall job limit",
        {
          endpointCount: targets.length,
          maxEndpoints: campaign ? this.policy().campaigns.maxEndpoints : profile.maxEndpoints,
        },
      );
    const createdAt = existing?.createdAt ?? new Date(this.now()).toISOString();
    const job: PatchJob = {
      id: existing?.id ?? randomUUID(),
      requestId: input.requestId,
      requestHash: hash,
      requester,
      input,
      profile: structuredClone(profile),
      policyHash: fingerprint({
        profile,
        globalUpdateExclusions: this.policy().globalUpdateExclusions,
      }),
      actionHashes,
      ...(nativeScope ? { nativeScope } : {}),
      selection,
      ...(template ? { template } : {}),
      createdAt,
      expiresAt: new Date(this.now() + 15 * 60000).toISOString(),
      state: "planned",
      targets: [],
      excluded: [],
      ...(protectedEndpointIds.length ? { protectedEndpointIds } : {}),
      steps: [],
      events: existing?.events ?? [],
      ...(campaign
        ? {
            campaign: {
              waveSize: campaignWaveSize(profile, this.policy().campaigns),
              wave: 0,
              pass: 0,
              skippedEndpointIds,
              policyHash: fingerprint({ ...this.policy().campaigns, enabled: undefined }),
              windowMinutes: this.policy().campaigns.windowMinutes,
              allowReboots,
            },
          }
        : {}),
    };
    for (const row of targets) {
      const inv = await inventory(
        this.client,
        profile.organizationId,
        row,
        this.now(),
        profile.nativePackagesOnly,
      );
      const eligible: Update[] = [];
      for (const update of inv.updates) {
        const reason =
          (input.packageIds && !input.packageIds.includes(update.id)
            ? "Outside requested packages"
            : undefined) ??
          (nativeScope && !inv.connected ? "Offline at preview" : undefined) ??
          this.exclusion(job, update);
        if (reason) job.excluded.push({ endpointId: inv.id, update, reason });
        else eligible.push(update);
      }
      job.targets.push({
        id: inv.id,
        name: inv.name,
        baseline: inv,
        state: !inv.connected ? "offline" : eligible.length ? "queued" : "no_updates_selected",
      });
      if (inv.inventoryConflict) {
        job.targets.at(-1)!.state = "inventory_conflict";
        continue;
      }
      if (nativeScope) {
        if (eligible.length > 100) throw new Error("Endpoint exceeds package batch limit");
        for (const update of eligible) {
          job.steps.push({
            id: randomUUID(),
            endpointId: inv.id,
            actionId: nativeId,
            executionWindowMinutes: profile.executionWindowMinutes,
            kind: "native",
            updates: [update],
            requestId: randomUUID(),
            state: "queued",
            attempt: 0,
            actions: [
              {
                template_id: "deploy_update",
                name: "Deploy approved package selection",
                params: {
                  scope: "Specified",
                  display_summary: "One fixed package version",
                  packages: [{ [update.id]: update.version }],
                  reboot_options: { auto_reboot: "no" },
                },
              },
            ],
          });
        }
        continue;
      }
      for (const kind of ["native", "chrome", "edge"] as const) {
        const updates = eligible.filter((u) =>
          kind === "native" ? !u.browser : u.browser === kind,
        );
        if (!updates.length) continue;
        const actionId =
          kind === "native"
            ? nativeId
            : kind === "chrome"
              ? profile.chromeActionId!
              : profile.edgeActionId!;
        const entry = this.entry(actionId, profile);
        if (
          !entry.allowedEndpointIds.includes(inv.id) &&
          !inv.groups.some((g) => entry.allowedGroupNames.includes(g))
        )
          throw new ExecutionRejection(
            "patch_action_scope_mismatch",
            "Target outside action scope",
            {
              actionId,
              endpointId: inv.id,
              profileId: profile.id,
            },
          );
        if (kind !== "native" && !profile.browserProcessClosureApproved)
          throw new ExecutionRejection(
            "browser_closure_review_required",
            "Browser process closure requires administrator review",
            {
              profileId: profile.id,
              actionId,
              endpointId: inv.id,
            },
          );
        if (
          kind !== "native" &&
          selection.requireCatalogApproval &&
          !(kind === "chrome" && profile.chromeLatestScriptApproved === true)
        )
          throw new ExecutionRejection(
            "browser_catalog_approval_incompatible",
            "Latest-fetching browser scripts cannot enforce approved-version-only deployment",
            {
              profileId: profile.id,
              actionId,
              endpointId: inv.id,
            },
          );
        const actions =
          kind === "native"
            ? [
                {
                  name: "Deploy selected updates (global and profile exclusions applied)",
                  template_id: "deploy_update",
                  params: {
                    scope: "Specified",
                    packages: updates.map((u) => ({ [u.id]: u.version })),
                    reboot_options: { auto_reboot: "no" },
                    require_update_approval: selection.requireCatalogApproval ? "yes" : "no",
                    automatic_approve_updates: "no",
                  },
                },
              ]
            : definitions.get(actionId)!;
        if (updates.length > 100) throw new Error("Endpoint exceeds package batch limit");
        if (
          kind !== "native" &&
          (entry.kind !== "script" ||
            actions.length !== 1 ||
            actions[0]!.template_id !== "run_script" ||
            ((actions[0]!.params as Record<string, unknown>).run_script_params as unknown[]).length)
        )
          throw new Error("Browser action must be a reviewed parameterless library script");
        job.steps.push({
          id: randomUUID(),
          endpointId: inv.id,
          actionId,
          executionWindowMinutes: installationWindow(job, entry),
          kind,
          updates,
          actions,
          requestId: randomUUID(),
          state: "queued",
          attempt: 0,
        });
      }
    }
    if (nativeScope) {
      const problems: string[] = [];
      if (selection.requireCatalogApproval)
        problems.push(
          "The documented Specified action cannot enforce catalog approval at installation",
        );
      for (const id of input.packageIds ?? []) {
        if (!job.targets.some((t) => t.baseline.updates.some((u) => u.id === id)))
          problems.push(`Requested package is absent from captured inventory: ${id}`);
        if (job.excluded.some((e) => e.update.id === id && e.reason !== "Offline at preview"))
          problems.push(`Policy excludes a requested package: ${id}`);
      }
      if (job.targets.some((t) => t.baseline.inventoryConflict))
        problems.push("Inventory counts disagree");
      if (problems.length) {
        job.selectionProblems = problems;
        job.state = "blocked";
      }
    }
    this.checkPolicy(job);
    if (existing && (this.closing || this.get(existing.id).state !== "planning"))
      return this.view(existing.id, requester);
    this.event(job, "Planned exact endpoints and updates; no actions submitted");
    return this.view(job.id, requester);
  }
  private unresolvedStandalone(run: Run): boolean {
    return (
      !run.patch &&
      !["blocked", "rejected"].includes(run.state) &&
      !(run.state === "pending" && time(run.expiresAt) <= this.now()) &&
      (!run.terminalResult || this.execution.occupiesRebootSlot(run))
    );
  }
  start(id: string, requester: string): Promise<unknown> {
    return this.serial(async () => {
      if (this.closing) throw new Error("Patch service is stopping");
      const job = this.get(id, requester);
      if (job.state === "expired") throw new Error("Plan expired; create a fresh plan");
      if (job.state !== "planned") return this.view(id, requester);
      if (this.now() >= time(job.expiresAt)) throw new Error("Plan expired; create a fresh plan");
      this.checkPolicy(job);
      if (job.campaign && !this.policy().campaigns.enabled)
        throw new Error("Campaign execution disabled by administrator");
      if (job.nativeScope) {
        const rows = await groupInventory(this.client, job.profile.organizationId);
        await this.checkNativeScope(job, rows);
        for (const target of job.targets) {
          const selected = job.steps
            .filter((step) => step.endpointId === target.id)
            .flatMap((step) => step.updates);
          if (!target.baseline.connected) continue;
          const row = rows.find((row) => row.id === target.id)!;
          const fresh = await inventory(
            this.client,
            job.profile.organizationId,
            row,
            this.now(),
            true,
          );
          const requested = fresh.updates.filter(
            (update) =>
              (!job.input.packageIds || job.input.packageIds.includes(update.id)) &&
              !exclusion(
                update,
                job.profile,
                this.selection(job),
                this.now(),
                this.policy().globalUpdateExclusions,
              ),
          );
          if (
            fresh.inventoryConflict ||
            requested.length !== selected.length ||
            selected.some(
              (update) =>
                !requested.some(
                  (current) =>
                    current.id === update.id && current.metadataHash === update.metadataHash,
                ),
            )
          )
            this.invalidateNativePlan(job, "Package evidence changed before start");
        }
        this.checkPolicy(job);
        if (this.closing || job.state !== "planned" || this.now() >= time(job.expiresAt))
          throw new Error("Plan revoked or expired during preflight");
      }
      for (const other of this.jobs.values()) {
        if (other.id === job.id || other.profile.organizationId !== job.profile.organizationId)
          continue;
        const ids = reservedIds(other, this.execution);
        if (job.targets.some((t) => ids.has(t.id)))
          throw new Error("An endpoint is reserved by another patch job or unresolved execution");
      }
      job.state = "running";
      job.startedAt = new Date(this.now()).toISOString();
      job.deadline = new Date(time(job.startedAt) + dispatchWindow(job) * 60_000).toISOString();
      this.event(
        job,
        this.execution.approvalMode === "human"
          ? "Job started; human mode prepares individual runs for browser approval"
          : "Job started; agent mode dispatches administrator-allowlisted runs directly",
      );
      try {
        // Claim the reservation before awaiting evidence so concurrent standalone
        // preparation/approval cannot slip between the overlap check and start.
        for (const run of this.execution.allRuns()) {
          if (
            run.organizationId !== job.profile.organizationId ||
            !this.unresolvedStandalone(run) ||
            !run.targets.some((t) => job.targets.some((j) => j.id === t.id))
          )
            continue;
          if (!["submitted", "succeeded", "failed"].includes(run.state))
            throw new Error("Existing standalone run requires resolution");
          // Only the execution journal confirms every endpoint result and,
          // for a reboot, settlement of its separate verification window.
          await this.execution.status(run.id, run.requester);
          if (this.unresolvedStandalone(this.execution.get(run.id)))
            throw new Error("Standalone run is still active");
        }
      } catch {
        job.state = "blocked";
        this.event(
          job,
          "Existing standalone execution overlaps these endpoints; resolve it and create a fresh job",
        );
        throw new Error("Existing execution overlaps patch targets");
      }
      return this.view(id, requester);
    });
  }
  stop(id: string, requester: string): unknown {
    const job = this.get(id, requester);
    if (["planning", "planned", "running"].includes(job.state)) {
      job.state = "stopped";
      for (const step of job.steps) if (step.state === "queued") step.state = "cancelled";
      this.event(job, "Stopped further dispatch; already-submitted executions are still monitored");
      this.execution.cancelPatch(job.id);
    }
    return this.view(id, requester);
  }
  private checkPolicy(job: PatchJob): void {
    if (
      job.campaign &&
      ((job.state === "running" && !this.policy().campaigns.enabled) ||
        fingerprint({ ...this.policy().campaigns, enabled: undefined }) !== job.campaign.policyHash)
    )
      throw new Error("Campaign policy changed or execution disabled");
    if (
      fingerprint({
        profile: this.profile(job.profile.id),
        globalUpdateExclusions: this.policy().globalUpdateExclusions,
      }) !== job.policyHash
    )
      throw new Error("Patch profile changed");
    for (const [id, hash] of Object.entries(job.actionHashes))
      if (this.entryHash(this.entry(id, job.profile)) !== hash)
        throw new Error("Execution policy changed");
  }
  private context(context: PatchRunContext): { job: PatchJob; step: PatchStep } {
    const job = this.get(context.jobId);
    const step = job.steps.find((s) => s.id === context.stepId);
    if (!step) throw new Error("Patch step not found");
    return { job, step };
  }
  private actions(context: PatchRunContext, entry: DispatchEntry): Record<string, unknown>[] {
    const { job, step } = this.context(context);
    this.checkPolicy(job);
    if (job.state !== "running" || step.actionId !== entry.id)
      throw new ExecutionRejection("patch_revoked", "Patch job is not dispatchable");
    return structuredClone(step.actions);
  }
  private guard(run: Run): void {
    if (!run.patch) throw new Error("Patch context missing");
    const { job, step } = this.context(run.patch);
    this.checkPolicy(job);
    if (
      this.closing ||
      job.state !== "running" ||
      run.requestId !== step.requestId ||
      run.actionId !== step.actionId ||
      run.requester !== job.requester ||
      run.organizationId !== job.profile.organizationId ||
      fingerprint(run.payload.actions) !== fingerprint(step.actions) ||
      fingerprint(run.input.endpointIds) !== fingerprint([step.endpointId])
    )
      throw new ExecutionRejection("patch_revoked", "Patch dispatch revoked");
    if (
      this.execution
        .allRuns()
        .some(
          (other) =>
            other.id !== run.id &&
            other.organizationId === run.organizationId &&
            other.targets.some((t) => t.id === step.endpointId) &&
            this.unresolvedStandalone(other),
        )
    )
      throw new ExecutionRejection("execution_unresolved", "Standalone execution overlaps");
    const now = this.now();
    if (step.retryAt && !(now >= time(step.retryAt)))
      throw new ExecutionRejection("patch_revoked", "Retry delay has not elapsed");
    if (!hasDispatchTime(job, step, now))
      throw new ExecutionRejection("patch_deadline", "Patch dispatch window closed");
    if (step.executionWindowMinutes !== undefined) {
      // Recheck the exact previewed limit even after human approval and API throttling.
      const authorized = installationWindow(job, this.entry(step.actionId, job.profile));
      if (
        step.executionWindowMinutes !== authorized ||
        run.patch.executionWindowMinutes !== authorized ||
        run.payload.retry_minutes !== String(authorized)
      )
        throw new ExecutionRejection("patch_revoked", "Patch execution window changed");
      return;
    }
    // Reboots, diagnostics and older journaled plans retain their original hard cutoff.
    run.payload.retry_minutes = String(
      Math.min(Number(run.payload.retry_minutes), Math.floor((time(job.deadline) - now) / 60000)),
    );
  }
  private invalidateNativePlan(job: PatchJob, message: string): never {
    if (job.state === "planned" || job.state === "running") {
      job.state = "blocked";
      for (const step of job.steps) if (step.state === "queued") step.state = "cancelled";
      this.execution.cancelPatch(job.id);
      this.event(job, message);
    }
    throw new ExecutionRejection("patch_scope_changed", message);
  }
  private async checkNativeScope(job: PatchJob, rows: Record<string, unknown>[]): Promise<void> {
    if (!job.nativeScope) return;
    let scope;
    try {
      scope = await resolveNativeScope(
        this.client,
        job.profile,
        job.input.groupName,
        rows,
        job.input.endpointIds,
      );
    } catch (error) {
      if (error instanceof ExecutionRejection)
        this.invalidateNativePlan(job, "Frozen endpoint scope changed");
      throw error;
    }
    const exclusions = this.executionPolicy().globalTargetExclusions.find(
      (e) => e.organizationId === job.profile.organizationId,
    );
    if (
      fingerprint(scope) !== fingerprint(job.nativeScope) ||
      job.targets.some((target) => {
        const row = rows.find((row) => row.id === target.id);
        return (
          !row ||
          exclusions?.endpointIds.includes(target.id) ||
          nativeGroups(row).some((name) => exclusions?.groupNames.includes(name))
        );
      })
    )
      this.invalidateNativePlan(job, "Frozen endpoint scope changed");
  }
  private async validate(run: Run, preflightRows?: Record<string, unknown>[]): Promise<void> {
    this.guard(run);
    const { job, step } = this.context(run.patch!);
    const rows = preflightRows ?? (await groupInventory(this.client, job.profile.organizationId));
    await this.checkNativeScope(job, rows);
    const row = rows.find((r) => r.id === step.endpointId);
    if (!row || (job.input.groupName && !nativeGroups(row).includes(job.input.groupName)))
      throw new ExecutionRejection("endpoint_scope_mismatch", "Endpoint left requested group");
    const fresh = await inventory(
      this.client,
      job.profile.organizationId,
      row,
      this.now(),
      job.profile.nativePackagesOnly,
    );
    if (fresh.inventoryConflict)
      throw new ExecutionRejection("inventory_conflict", "Summary and details disagree");
    if (step.kind === "reboot") {
      if (!job.campaign?.allowReboots) throw new Error("Reboot not authorized by plan");
      if (
        !fresh.connected ||
        !isWorkstation(row) ||
        !fresh.reboot ||
        !job.steps.some(
          (selected) =>
            selected.endpointId === step.endpointId &&
            selected.updates.length > 0 &&
            ((selected.state === "succeeded" && selected.terminalConfirmed) ||
              (selected.deferredForReboot &&
                selected.updates.every((update) =>
                  fresh.updates.some(
                    (current) =>
                      current.id === update.id &&
                      current.metadataHash === update.metadataHash &&
                      !this.exclusion(job, current),
                  ),
                ))),
        )
      )
        throw new ExecutionRejection("reboot_ineligible", "Campaign reboot eligibility changed");
      if (run.input.endpointIds.length !== 1)
        throw new Error("Reboot requires exactly one endpoint");
      // Refresh after the package read. A historical pending state cannot
      // override a cleared reboot flag or changed membership at dispatch.
      const entry = this.sourcedEntry(step.actionId, job.profile);
      const latest = (await groupInventory(this.client, entry.organizationId)).find(
        (candidate) => candidate.id === step.endpointId,
      );
      const excluded = this.executionPolicy().globalTargetExclusions.find(
        (v) => v.organizationId === entry.organizationId,
      );
      const groups = latest ? nativeGroups(latest) : [];
      if (
        !latest ||
        !isWorkstation(latest) ||
        latest.status !== "Connected" ||
        !rebootFlag(latest) ||
        (job.input.groupName && !groups.includes(job.input.groupName)) ||
        (!entry.allowedEndpointIds.includes(step.endpointId) &&
          !groups.some((name) => entry.allowedGroupNames.includes(name))) ||
        !groups.some((name) => job.profile.allowedGroupNames.includes(name)) ||
        excluded?.endpointIds.includes(step.endpointId) ||
        groups.some((name) => excluded?.groupNames.includes(name))
      )
        throw new ExecutionRejection("reboot_ineligible", "Campaign reboot eligibility changed");
      this.guard(run);
      return;
    }
    if (!fresh.connected) throw new ExecutionRejection("endpoint_offline", "Endpoint offline");
    if (fresh.reboot) throw new ExecutionRejection("reboot_required", "Endpoint requires reboot");
    for (const selected of step.updates) {
      const current = fresh.updates.find((u) => u.id === selected.id);
      if (
        !current ||
        current.metadataHash !== selected.metadataHash ||
        this.exclusion(job, current)
      ) {
        if (job.nativeScope) this.invalidateNativePlan(job, "Package evidence changed at dispatch");
        throw new ExecutionRejection("update_eligibility_changed", "Update eligibility changed");
      }
    }
    this.guard(run);
  }
  tick(): Promise<void> {
    if (this.ticking) return this.ticking;
    this.ticking = this.serial(() => this.tickOnce()).finally(() => {
      this.ticking = undefined;
    });
    return this.ticking;
  }
  private async tickOnce(): Promise<void> {
    if (this.closing) return;
    // Share one admission across jobs, rotating so a long campaign cannot
    // starve another job. Every job still receives its monitoring pass.
    let admitted = false;
    const jobs = [...this.jobs.values()];
    const first = jobs.findIndex((job) => job.id === this.lastDispatchJobId) + 1;
    for (let index = 0; index < jobs.length; index++) {
      const job = jobs[(first + index) % jobs.length]!;
      if (job.state === "planned" && this.now() >= time(job.expiresAt)) {
        job.state = "expired";
        for (const step of job.steps) step.state = "cancelled";
        this.save(job);
      }
      // Unknown submissions retain reservations and can be reconciled separately.
      if (!monitoring(job) && !job.steps.some((step) => step.state === "unknown")) continue;
      try {
        if (job.state === "running" && this.now() >= time(job.deadline)) {
          job.state = "deadline";
          for (const step of job.steps) if (step.state === "queued") step.state = "cancelled";
          this.execution.cancelPatch(job.id);
          beginDeadlineVerification(job, this.now());
          this.event(job, "Dispatch deadline reached. Monitoring continues for submitted work.");
        }
        // Recover a saved request ID before considering any new submission.
        for (const step of job.steps.filter(unsettled)) {
          try {
            await this.monitor(job, step);
          } catch {
            step.error =
              "Execution evidence unavailable; retaining reservation and retrying status lookup";
          }
        }
        if (job.state !== "running") {
          // Persist late terminal results and their verification grace together.
          beginDeadlineVerification(job, this.now());
          if (job.verificationUntil && this.now() >= time(job.verificationUntil)) {
            for (const target of job.targets)
              if (["awaiting_fresh_inventory", "running", "queued"].includes(target.state))
                target.state = "residual_failed";
            delete job.verificationUntil;
            this.save(job);
            continue;
          }
          this.save(job);
          const rows = await groupInventory(this.client, job.profile.organizationId);
          for (const target of job.targets) {
            if (
              job.steps.some(
                (step) =>
                  step.endpointId === target.id && (step.state === "queued" || unsettled(step)),
              )
            )
              continue;
            const row = rows.find((candidate) => candidate.id === target.id);
            if (!row) {
              target.state = "offline";
              continue;
            }
            try {
              await this.verify(job, target, row);
            } catch {
              target.state = "awaiting_fresh_inventory";
              target.note = "Inventory unavailable, malformed or truncated; verification deferred";
            }
          }
          if (!job.targets.some((target) => target.state === "awaiting_fresh_inventory"))
            delete job.verificationUntil;
          this.save(job);
          continue;
        }
        this.checkPolicy(job);
        const rows = await groupInventory(this.client, job.profile.organizationId);
        for (const reboot of job.steps.filter(
          (s) => s.kind === "reboot" && s.runId && !s.rebootVerifiedAt && s.state === "succeeded",
        )) {
          const row = rows.find((r) => r.id === reboot.endpointId);
          this.execution.observeReboot(reboot.runId!, row);
          const evidence = this.execution.get(reboot.runId!).reboot;
          if (evidence) reboot.disconnectedObserved = evidence.disconnectedObserved;
          if (evidence?.verifiedAt) {
            if (job.campaign?.allowReboots && job.state === "running" && !evidence.unconfirmedAt) {
              for (const pending of job.steps.filter(
                (s) =>
                  s.endpointId === reboot.endpointId &&
                  s.deferredForReboot &&
                  s.state === "cancelled" &&
                  !s.runId &&
                  !s.postReboot,
              )) {
                pending.state = "queued";
                pending.postReboot = true;
                delete pending.deferredForReboot;
                delete job.settledAt;
              }
            }
            reboot.rebootVerifiedAt = evidence.verifiedAt;
            job.targets.find((t) => t.id === reboot.endpointId)!.state = "awaiting_fresh_inventory";
          } else if (evidence?.unconfirmedAt) {
            job.targets.find((t) => t.id === reboot.endpointId)!.state = "reboot_unconfirmed";
            job.targets.find((t) => t.id === reboot.endpointId)!.note =
              "Reboot execution succeeded but fresh endpoint evidence was not confirmed";
          }
        }
        const waveTargets = job.campaign
          ? job.targets.slice(
              job.campaign.wave * job.campaign.waveSize,
              (job.campaign.wave + 1) * job.campaign.waveSize,
            )
          : job.targets;
        const waveIds = new Set(waveTargets.map((t) => t.id));
        for (const target of waveTargets) {
          const row = rows.find((r) => r.id === target.id);
          if (
            job.steps.some((s) => s.endpointId === target.id && s.state === "queued") &&
            row?.status !== "Connected"
          ) {
            target.state = "offline";
            if (job.campaign)
              for (const pending of job.steps.filter(
                (s) => s.endpointId === target.id && s.state === "queued",
              ))
                pending.state = "cancelled";
          }
          if (
            !job.steps.some((s) => s.endpointId === target.id && s.kind === "reboot") &&
            job.steps.some((s) => s.endpointId === target.id && reportsReboot(s))
          ) {
            target.state = "pending_reboot";
            target.note = "Separate allowlisted reboot action required";
            for (const pending of job.steps.filter(
              (s) => s.endpointId === target.id && s.state === "queued",
            )) {
              pending.state = "cancelled";
              if (pending.updates.length && job.campaign?.allowReboots && rebootFlag(row))
                pending.deferredForReboot = true;
            }
          }
        }
        if (
          job.campaign &&
          job.campaign.allowReboots === true &&
          job.profile.rebootActionId &&
          this.execution.availableRebootSlots(job.profile.organizationId) > 0
        ) {
          const target = waveTargets.find((t) =>
            canReboot(
              job,
              t,
              rows.find((r) => r.id === t.id),
            ),
          );
          if (target) {
            const entry = this.sourcedEntry(job.profile.rebootActionId, job.profile);
            const def = await snapshot(this.client, entry);
            if (
              def.definitionHash !== entry.definitionHash ||
              entry.kind !== "automation" ||
              entry.maxEndpoints !== 1 ||
              def.actions.length !== 1 ||
              def.actions[0]!.template_id !== "reboot"
            )
              throw new Error("Reboot definition requires single-endpoint administrator review");
            if (job.state !== "running" || this.closing) continue;
            job.steps.push({
              id: randomUUID(),
              endpointId: target.id,
              actionId: entry.id,
              kind: "reboot",
              updates: [],
              actions: def.actions,
              requestId: randomUUID(),
              state: "queued",
              attempt: 0,
            });
            this.save(job);
          }
        }
        // One step per tick keeps dispatch bounded and leaves room for reporting.
        const step = job.steps.find(
          (s) =>
            s.state === "queued" &&
            waveIds.has(s.endpointId) &&
            (!s.retryAt || this.now() >= time(s.retryAt)) &&
            !job.steps.some((o) => o.endpointId === s.endpointId && unsettled(o)) &&
            rows.find((r) => r.id === s.endpointId)?.status === "Connected",
        );
        if (step) {
          const target = job.targets.find((t) => t.id === step.endpointId)!;
          const row = rows.find((r) => r.id === step.endpointId);
          if (!row || (job.input.groupName && !nativeGroups(row).includes(job.input.groupName))) {
            step.state = "cancelled";
            target.state = "failed";
            target.note = "Endpoint left captured group";
          } else if (row.status !== "Connected") target.state = "offline";
          else if (step.kind !== "reboot" && rebootFlag(row)) {
            target.state = "pending_reboot";
            target.note = "Separate allowlisted reboot action required";
            for (const s of job.steps.filter(
              (s) => s.endpointId === step.endpointId && s.state === "queued",
            )) {
              s.state = "cancelled";
              if (s.updates.length && job.campaign?.allowReboots) s.deferredForReboot = true;
            }
          } else if (job.state === "running" && !hasDispatchTime(job, step, this.now())) {
            step.state = "cancelled";
            step.preflightFailure = preflightFailure(
              new ExecutionRejection("patch_deadline", "Insufficient dispatch time"),
            );
            step.error = step.preflightFailure.message;
          } else if (job.state === "running" && !admitted) {
            admitted = true;
            this.lastDispatchJobId = job.id;
            if (step.kind !== "reboot") target.state = "running";
            delete job.settledAt;
            delete target.scanObserved;
            step.state = "preparing";
            this.save(job); // requestId is durable before any execution service call.
            let view: { id: string } | undefined;
            try {
              view = (await this.execution.patchRun(
                {
                  actionId: step.actionId,
                  endpointIds: [step.endpointId],
                  parameters: {},
                  requestId: step.requestId,
                },
                job.requester,
                {
                  jobId: job.id,
                  stepId: step.id,
                  ...(step.executionWindowMinutes !== undefined
                    ? { executionWindowMinutes: step.executionWindowMinutes }
                    : {}),
                },
              )) as { id: string };
            } catch (error) {
              if (this.closing) throw new Error("Patch journal unavailable", { cause: error });
              const run = this.execution.findByRequestId(step.requestId);
              if (run) step.runId = run.id;
              else if (step.kind === "reboot" && rejectionCode(error) === "execution_unresolved") {
                step.state = "queued";
                step.error = "Waiting for an organization reboot slot";
              } else {
                step.state = "failed";
                step.preflightFailure = preflightFailure(error);
                step.error = step.preflightFailure.message;
              }
            }
            if (view) step.runId = view.id;
            this.save(job);
            if (step.runId) await this.monitor(job, step);
          }
        }
        const waveBusy = job.steps.some(
          (s) => waveIds.has(s.endpointId) && (s.state === "queued" || unsettled(s)),
        );
        for (const target of waveTargets) {
          // Refresh settled targets again when the wave drains, not on every
          // other workstation's dispatch. New actions always get live preflight.
          if (
            waveBusy &&
            target.verification &&
            ["verified_current", "excluded_only"].includes(target.state)
          )
            continue;
          if (
            job.steps.some(
              (s) => s.endpointId === target.id && (s.state === "queued" || unsettled(s)),
            )
          )
            continue;
          const row = rows.find((r) => r.id === target.id);
          if (!row) target.state = "offline";
          if (row) {
            try {
              await this.verify(job, target, row);
            } catch {
              target.state = "awaiting_fresh_inventory";
              target.note = "Inventory unavailable, malformed or truncated; verification deferred";
            }
          }
        }
        if (job.state !== "running") {
          this.save(job);
          continue;
        }
        if (!waveBusy) {
          job.settledAt ??= new Date(this.now()).toISOString();
          const graceExpired = this.now() - time(job.settledAt) >= verificationGraceMs;
          if (graceExpired)
            for (const target of waveTargets) {
              if (
                target.state === "pending_reboot" &&
                job.steps.some(
                  (s) => s.kind === "reboot" && s.state === "succeeded" && !s.rebootVerifiedAt,
                )
              ) {
                target.state = "reboot_unconfirmed";
                target.note = "Further reboots withheld because a prior reconnect is unconfirmed";
              }
              if (["awaiting_fresh_inventory", "queued", "running"].includes(target.state))
                target.state = "residual_failed";
            }
          if (
            waveTargets.every((target) => {
              if (["awaiting_fresh_inventory", "queued", "running"].includes(target.state))
                return false;
              if (target.state === "reboot_unconfirmed") return graceExpired;
              return !canReboot(
                job,
                target,
                rows.find((row) => row.id === target.id),
              );
            })
          ) {
            if (
              job.campaign &&
              (job.campaign.wave + 1) * job.campaign.waveSize < job.targets.length
            ) {
              job.campaign.wave++;
              delete job.settledAt;
            } else if (job.campaign && !job.nativeScope && job.campaign.pass === 0) {
              await this.catchUp(job, rows);
            } else {
              job.state = job.targets.every((t) =>
                ["verified_current", "excluded", "excluded_only"].includes(t.state),
              )
                ? "completed"
                : "completed_with_residuals";
            }
          }
        }
        this.save(job);
      } catch {
        // GET failures are retryable next tick; no new request ID is generated.
        this.event(
          job,
          "Check deferred: API evidence, policy or definition unavailable; inspect before deadline",
        );
      }
    }
  }
  private async catchUp(job: PatchJob, rows: Record<string, unknown>[]): Promise<void> {
    // Build off a clone: failed reads must not partially append a second pass.
    const next = structuredClone(job);
    for (const target of next.targets) {
      if (
        [
          "pending_reboot",
          "reboot_unconfirmed",
          "unknown_execution",
          "prerequisite_missing",
          "inventory_conflict",
        ].includes(target.state)
      )
        continue;
      const row = rows.find((r) => r.id === target.id);
      if (!row || row.status !== "Connected") {
        target.state = "offline";
        continue;
      }
      if (job.input.groupName && !nativeGroups(row).includes(job.input.groupName)) {
        target.state = "failed";
        target.note = "Endpoint left captured group";
        continue;
      }
      const fresh = await inventory(
        this.client,
        job.profile.organizationId,
        row,
        this.now(),
        job.profile.nativePackagesOnly,
      );
      if (["verified_current", "excluded_only"].includes(target.state))
        await this.verify(next, target, row, fresh);
      if (fresh.reboot || fresh.inventoryConflict) continue;
      const updates = fresh.updates.filter((u) => {
        if (this.exclusion(job, u)) return false;
        return !job.steps.some(
          (s) => s.endpointId === target.id && s.updates.some((prior) => prior.id === u.id),
        );
      });
      for (const kind of ["native", "chrome", "edge"] as const) {
        const selected = updates.filter((u) =>
          kind === "native" ? !u.browser : u.browser === kind,
        );
        if (!selected.length) continue;
        if (selected.length > 100) throw new Error("inventory_incomplete: package batch limit");
        const native = nativeAuthorization(job.profile);
        const actionId =
          kind === "native"
            ? (native?.id ?? job.profile.nativeActionId!)
            : kind === "chrome"
              ? job.profile.chromeActionId!
              : job.profile.edgeActionId!;
        const entry = this.entry(actionId, job.profile);
        const def = isSourced(entry)
          ? await snapshot(this.client, entry)
          : { definitionHash: "", actions: [] as Record<string, unknown>[] };
        if (isSourced(entry) && def.definitionHash !== entry.definitionHash)
          throw new Error("definition_changed");
        if (
          kind !== "native" &&
          (!job.profile.browserProcessClosureApproved ||
            (this.selection(job).requireCatalogApproval &&
              !(kind === "chrome" && job.profile.chromeLatestScriptApproved === true)) ||
            entry.kind !== "script" ||
            Object.keys(entry.parameters).length ||
            ((def.actions[0]!.params as Record<string, unknown>).run_script_params as unknown[])
              .length)
        )
          throw new Error("Browser action requires review");
        const actions =
          kind === "native"
            ? [
                {
                  name: "Deploy captured catch-up packages",
                  template_id: "deploy_update",
                  params: {
                    scope: "Specified",
                    packages: selected.map((u) => ({ [u.id]: u.version })),
                    reboot_options: { auto_reboot: "no" },
                    require_update_approval: this.selection(job).requireCatalogApproval
                      ? "yes"
                      : "no",
                    automatic_approve_updates: "no",
                  },
                },
              ]
            : def.actions;
        next.steps.push({
          id: randomUUID(),
          endpointId: target.id,
          actionId,
          executionWindowMinutes: installationWindow(job, entry),
          kind,
          updates: selected,
          actions,
          requestId: randomUUID(),
          state: "queued",
          attempt: 0,
          postReboot:
            target.rebootVerifiedAt !== undefined ||
            job.steps.some((s) => s.endpointId === target.id && !!s.rebootVerifiedAt),
        });
        target.state = "queued";
      }
    }
    if (job.state !== "running" || this.closing) return;
    this.checkPolicy(job);
    next.campaign!.pass = 1;
    // A fresh catch-up read can complete an already verified campaign without
    // cycling through every empty wave and repeating its inventory requests.
    if (
      next.targets.every((target) => ["verified_current", "excluded_only"].includes(target.state))
    )
      next.state = "completed";
    else next.campaign!.wave = 0;
    delete next.settledAt;
    this.save(next);
    Object.assign(job, next);
  }
  private async monitor(job: PatchJob, step: PatchStep): Promise<void> {
    const run = step.runId
      ? this.execution.get(step.runId)
      : this.execution.findByRequestId(step.requestId);
    if (!run) {
      // A crash before the execution record was created is safe to prepare again.
      step.state = job.state === "running" ? "queued" : "cancelled";
      return;
    }
    step.runId = run.id;
    if (run.state === "pending") {
      // A stop may race preparation before the run is visible to cancelPatch.
      // Recheck when recovering that same pending run after a restart.
      if (job.state !== "running") {
        this.execution.cancelPatch(job.id);
        step.state = "cancelled";
      } else if (time(run.expiresAt) <= this.now()) {
        step.state = "failed";
        step.error = "Human approval expired";
      } else step.state = "waiting_approval";
      return;
    }
    if (["blocked", "rejected"].includes(run.state)) {
      step.state = "failed";
      if (run.preflightFailure) step.preflightFailure = run.preflightFailure;
      step.error =
        run.preflightFailure?.message ??
        (run.state === "rejected"
          ? "Approval rejected or revoked"
          : "Run blocked. Review policy, scope and eligibility.");
      return;
    }
    if (run.state === "unknown" && job.nativeScope) {
      await this.execution.status(run.id, job.requester);
      if (this.execution.get(run.id).state !== "unknown") return this.monitor(job, step);
    }
    if (run.state === "unknown") {
      step.state = "unknown";
      job.targets.find((t) => t.id === step.endpointId)!.state = "unknown_execution";
      step.error = "Unknown submission; manually reconcile Action1 before any new run";
      return;
    }
    if (!["submitted", "succeeded", "failed"].includes(run.state)) return;
    step.state = "submitted";
    const evidence = (await this.execution.status(run.id, job.requester, step.endpointId)) as {
      instance: Record<string, unknown>;
      endpointResults: Record<string, unknown>[];
      resultDetails?: unknown[];
      detailsMayBeTruncated?: boolean;
    };
    // Patch runs are single-target. A partial or contradictory result must
    // retain the reservation, even when one row matches the expected device.
    const [endpoint] = evidence.endpointResults;
    if (
      evidence.endpointResults.length !== 1 ||
      endpoint?.id !== step.endpointId ||
      !/^(Success|Failed|Error|Completed|Warning|Stopped)$/i.test(
        String(evidence.instance.status),
      ) ||
      !Number.isFinite(time(evidence.instance.end_time))
    )
      return;
    const status = String(endpoint.status);
    if (!/^(Success|Failed|Error|Warning|Stopped)$/i.test(status)) return;
    step.terminalConfirmed = true;
    step.completedAt = new Date(time(evidence.instance.end_time)).toISOString();
    const rows = [endpoint, ...(evidence.resultDetails ?? [])];
    const text = outputText(rows);
    step.detailsComplete =
      Array.isArray(evidence.resultDetails) &&
      !evidence.detailsMayBeTruncated &&
      text.length <= 65536;
    step.output = sanitizeObject(text.slice(0, 65536)) as string;
    step.state =
      /^Success$/i.test(status) && /^(Success|Completed)$/i.test(String(evidence.instance.status))
        ? "succeeded"
        : "failed";
    if (
      step.state === "failed" &&
      rows.some(
        (r) =>
          r &&
          typeof r === "object" &&
          [1460, "1460"].includes((r as Record<string, unknown>).exit_code as number),
      )
    ) {
      step.state = "unknown";
      step.error = "Installer monitoring timeout; underlying work may still be running";
      job.targets.find((t) => t.id === step.endpointId)!.state = "unknown_execution";
      this.save(job);
      return;
    }
    if (step.state === "failed") {
      step.error = "Action1 reported execution failure; see collected output";
      // Only complete, consistent structured evidence can authorize another attempt.
      const hint = step.kind === "native" ? nativeFailureHint(step.output, rows) : undefined;
      const installerBusy = isInstallerBusyFailure(step, evidence.instance.status, rows);
      const transientDownload =
        job.profile.retryTransientDownloads === true &&
        isRetryableWindowsDownloadFailure(step, evidence.instance.status, rows);
      step.retryable = !hint && (installerBusy || transientDownload);
      if (hint) step.error = hint;
      if (step.retryable && transientDownload)
        step.error = "Confirmed transient Windows download failure";
      if (job.state === "running" && step.kind !== "diagnostic" && step.kind !== "reboot") {
        if (
          step.retryable &&
          step.attempt === 0 &&
          hasDispatchTime(job, step, this.now() + (transientDownload ? downloadRetryDelayMs : 0)) &&
          !job.steps.some(
            (prior) =>
              prior.endpointId === step.endpointId &&
              prior.attempt === 1 &&
              prior.updates.some((u) =>
                step.updates.some((v) => v.id === u.id && v.metadataHash === u.metadataHash),
              ),
          )
        )
          job.steps.push({
            id: randomUUID(),
            requestId: randomUUID(),
            endpointId: step.endpointId,
            actionId: step.actionId,
            ...(step.executionWindowMinutes !== undefined
              ? { executionWindowMinutes: step.executionWindowMinutes }
              : {}),
            kind: step.kind,
            updates: step.updates,
            actions: step.actions,
            state: "queued",
            attempt: 1,
            ...(step.postReboot ? { postReboot: true } : {}),
            ...(transientDownload
              ? {
                  retryReason: "windows_download" as const,
                  retryAt: new Date(this.now() + downloadRetryDelayMs).toISOString(),
                }
              : { retryReason: "installer_busy" as const }),
          });
        else if (
          job.profile.diagnosticActionId &&
          !job.steps.some((s) => s.endpointId === step.endpointId && s.kind === "diagnostic")
        ) {
          const entry = this.sourcedEntry(job.profile.diagnosticActionId, job.profile);
          const def = await snapshot(this.client, entry);
          if (job.state !== "running" || this.closing || this.now() >= time(job.deadline)) return;
          if (
            entry.kind !== "script" ||
            def.definitionHash !== entry.definitionHash ||
            Object.keys(entry.parameters).length ||
            ((def.actions[0]!.params as Record<string, unknown>).run_script_params as unknown[])
              .length
          )
            throw new Error("Diagnostic definition requires review");
          job.steps.push({
            id: randomUUID(),
            endpointId: step.endpointId,
            actionId: entry.id,
            kind: "diagnostic",
            updates: [],
            actions: def.actions,
            requestId: randomUUID(),
            state: "queued",
            attempt: 0,
          });
        }
      }
    }
    // After the cutoff, the caller journals the result together with the
    // verification deadline before the first post-install inventory request.
    if (job.state === "running") this.save(job);
  }
  private async verify(
    job: PatchJob,
    target: PatchJob["targets"][number],
    row: Record<string, unknown>,
    current?: Inventory,
  ): Promise<void> {
    const fresh =
      current ??
      (await inventory(
        this.client,
        job.profile.organizationId,
        row,
        this.now(),
        job.profile.nativePackagesOnly,
      ));
    target.verification = fresh;
    if (fresh.inventoryConflict) {
      target.state = "inventory_conflict";
      return;
    }
    const reboot = job.steps.find((s) => s.endpointId === target.id && s.kind === "reboot");
    const rebootVerifiedAt = reboot?.rebootVerifiedAt ?? target.rebootVerifiedAt;
    if (reboot && !rebootVerifiedAt) {
      target.state = "reboot_unconfirmed";
      return;
    }
    if (!fresh.connected) {
      target.state = "offline";
      return;
    }
    if (
      !hasPackageWork(job, target.id) &&
      (job.nativeScope ||
        (job.campaign && fresh.reboot && !fresh.updates.some((u) => !this.exclusion(job, u))))
    ) {
      target.state = target.baseline.connected ? "excluded_only" : "offline";
      return;
    }
    const steps = job.steps.filter(
      (s) => s.endpointId === target.id && s.kind !== "diagnostic" && s.kind !== "reboot",
    );
    if (fresh.reboot || (!rebootVerifiedAt && steps.some(reportsReboot))) {
      target.state = "pending_reboot";
      target.note = "Separate allowlisted reboot action required";
      return;
    }
    const failed = steps.some(
      (s, index) =>
        ["cancelled", "failed"].includes(s.state) &&
        !steps
          .slice(index + 1)
          .some(
            (r) =>
              r.kind === s.kind &&
              r.state === "succeeded" &&
              s.updates.every((u) =>
                r.updates.some((v) => v.id === u.id && v.metadataHash === u.metadataHash),
              ),
          ),
    );
    if (failed) {
      target.state = steps.some((s) => /prerequisite|\.NET Desktop Runtime/i.test(s.output ?? ""))
        ? "prerequisite_missing"
        : "residual_failed";
      target.note =
        "Review execution evidence; additional repairs need separately reviewed actions";
      return;
    }
    const completed = Math.max(
      time(job.startedAt),
      ...steps.map((s) => time(s.completedAt)).filter(Number.isFinite),
    );
    if (/^(SCANNING|IN_PROGRESS|RUNNING)$/i.test(fresh.scanStatus)) target.scanObserved = true;
    const freshScan =
      /^(SUCCESS|COMPLETED)$/i.test(fresh.scanStatus) &&
      ((Number.isFinite(time(fresh.scanAt)) && time(fresh.scanAt) >= completed) ||
        target.scanObserved === true);
    const remaining = fresh.updates.filter(
      (u) =>
        (!job.nativeScope ||
          steps.some((step) => step.updates.some((update) => update.id === u.id))) &&
        !this.exclusion(job, u),
    );
    const browsers = steps.filter(
      (s, index) =>
        (s.kind === "chrome" || s.kind === "edge") &&
        !steps.slice(index + 1).some((other) => other.kind === s.kind),
    );
    const browserOk = browsers.every(
      (s) =>
        s.state === "succeeded" &&
        s.detailsComplete &&
        browserVerified(s.kind as "chrome" | "edge", s.output ?? "", s.updates),
    );
    // Action1's live inventory can change without exposing a scan timestamp.
    // Browser routes also require unrelated inventory records to remain intact
    // when inferring freshness from a delta, even with a successful scan status.
    const selectedIds = new Set(steps.flatMap((step) => step.updates.map((update) => update.id)));
    // The failure check above already required exact successful replacements
    // for any failed or cancelled attempt. Keep those attempts in the journal.
    const effectiveSteps = steps.filter((step) => !["failed", "cancelled"].includes(step.state));
    const selectedInventoryChanged =
      effectiveSteps.length > 0 &&
      (!browsers.length ||
        target.baseline.updates.every(
          (before) =>
            selectedIds.has(before.id) ||
            fresh.updates.some(
              (after) => after.id === before.id && after.metadataHash === before.metadataHash,
            ),
        )) &&
      effectiveSteps.every(
        (step) =>
          step.state === "succeeded" &&
          step.terminalConfirmed &&
          step.updates.length > 0 &&
          Number.isFinite(time(step.completedAt)),
      ) &&
      time(fresh.checkedAt) >= completed &&
      [...selectedIds].every(
        (id) =>
          target.baseline.updates.some((update) => update.id === id) &&
          !fresh.updates.some((update) => update.id === id),
      );
    const browserInventoryChanged =
      selectedInventoryChanged &&
      browserOk &&
      effectiveSteps.every((step) => step.kind === "chrome" || step.kind === "edge");
    const inventoryVerified =
      freshScan ||
      browserInventoryChanged ||
      (selectedInventoryChanged && /^(SUCCESS|COMPLETED)$/i.test(fresh.scanStatus));
    const needsFreshInventory = steps.length > 0 || !fresh.updates.length;
    if ((!inventoryVerified && needsFreshInventory) || remaining.length || !browserOk) {
      target.state = "awaiting_fresh_inventory";
      target.note = !inventoryVerified
        ? "Need a successful scan observed after completion; last_seen alone is not scan evidence"
        : remaining.length
          ? "Eligible updates remain; fresh planning may be needed"
          : "Browser installed-version or per-user coverage not verified";
      return;
    }
    target.state =
      steps.length === 0 && fresh.updates.length > 0 ? "excluded_only" : "verified_current";
    target.note =
      browserInventoryChanged && !freshScan
        ? "Requested scope verified by installed browser versions and complete post-run inventory: selected browser updates disappeared, other baseline records remain, and no eligible updates remain"
        : "No remaining eligible updates in a verified fresh complete inventory";
  }
}
