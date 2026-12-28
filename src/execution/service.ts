import { groupInventory, isWorkstation, time } from "../patch/evidence.js";
import { randomUUID } from "node:crypto";
import { z } from "zod";
import type { Action1Client } from "../action1/client.js";
import { sanitizeObject } from "../security/redact.js";
import {
  endpointIdDescription,
  endpointIdsDescription,
  requestIdDescription,
} from "../mcp/contract.js";
import {
  fingerprint,
  identifier,
  isSourced,
  type ApprovedAction,
  type DispatchEntry,
  type NativeAuthorization,
  type Policy,
} from "./policy.js";
import { ExecutionRejection, preflightFailure, type PreflightFailure } from "./rejections.js";
import { snapshot, withParameters } from "./snapshot.js";
import type { RunStore } from "./store.js";

export const prepareSchema = z
  .object({
    actionId: identifier,
    endpointIds: z
      .array(identifier.describe(endpointIdDescription))
      .min(1)
      .max(50)
      .describe(endpointIdsDescription),
    parameters: z.record(z.string().max(64), z.string().max(500)).default({}),
    requestId: z.string().uuid().describe(requestIdDescription),
  })
  .strict();
export type PrepareInput = z.infer<typeof prepareSchema>;
export interface PatchRunContext {
  jobId: string;
  stepId: string;
  executionWindowMinutes?: number;
}
export interface PatchHooks {
  actions(
    context: PatchRunContext,
    entry: DispatchEntry,
    actions: Record<string, unknown>[],
  ): Record<string, unknown>[];
  /** Complete inventory from this dispatch's final preflight, if already read. */
  validate(run: Run, rows?: Record<string, unknown>[]): Promise<void>;
  guard(run: Run): void;
  pendingReboot?(entry: DispatchEntry, endpointId: string): boolean;
  rebootVerified?(entry: DispatchEntry, endpointId: string, verifiedAt: string): void;
  validateStandalone?(entry: ApprovedAction, ids: string[], runId?: string): Promise<void>;
  standaloneGuard(entry: ApprovedAction, endpointIds: string[]): void;
  /**
   * Authorization for a patch profile that owns its update-selection rules.
   * Only ever consulted inside a patch context, so a source-less deploy can
   * never be reached from the standalone execution tool.
   */
  nativeAuthorization?(context: PatchRunContext, actionId: string): NativeAuthorization | undefined;
}
export interface Run {
  patch?: PatchRunContext;
  /** Profile-owned native update deploy: no Action1 definition to re-verify. */
  sourceless?: true;
  authorizationMode?: "human" | "agent";
  id: string;
  requestId: string;
  requestHash: string;
  actionId: string;
  organizationId: string;
  requester: string;
  createdAt: string;
  expiresAt: string;
  definitionHash: string;
  policyHash: string;
  input: PrepareInput;
  targets: { id: string; name: string }[];
  payload: {
    name: string;
    retry_minutes: string;
    endpoints: { id: string; type: "Endpoint" }[];
    actions: Record<string, unknown>[];
  };
  state:
    | "pending"
    | "checking"
    | "dispatching"
    | "submitted"
    | "unknown"
    | "blocked"
    | "rejected"
    | "succeeded"
    | "failed";
  events: { at: string; event: string; actor: string }[];
  preflightFailure?: PreflightFailure;
  instanceId?: string;
  reboot?: {
    disconnectedObserved: boolean;
    verificationState?: "pending" | "verified" | "unconfirmed";
    verificationDeadline?: string;
    verifiedAt?: string;
    unconfirmedAt?: string;
  };
  terminalResult?: {
    status: string;
    endedAt: string;
    observedAt: string;
    endpointResults: unknown[];
  };
}

export class ExecutionService {
  private patchHooks: PatchHooks | undefined;
  private timer: ReturnType<typeof setInterval> | undefined;
  private reconciling: Promise<void> | undefined;
  private closing = false;
  setPatchHooks(hooks: PatchHooks): void {
    this.patchHooks = hooks;
  }
  findByRequestId(id: string): Run | undefined {
    const run = [...this.runs.values()].find((r) => r.requestId === id);
    return run ? structuredClone(run) : undefined;
  }
  summaryByRequestId(id: string, requester: string): unknown {
    const run = this.findByRequestId(id);
    if (!run || run.requester !== requester) throw new Error("Run not found");
    return this.summary(run.id, requester);
  }
  allRuns(): Run[] {
    return structuredClone([...this.runs.values()]);
  }
  startWorker(): void {
    if (this.timer) return;
    void this.reconcile().catch(() => undefined);
    this.timer = setInterval(() => void this.reconcile().catch(() => undefined), 30_000);
    this.timer.unref();
  }
  async close(): Promise<void> {
    this.closing = true;
    if (this.timer) clearInterval(this.timer);
    await this.reconciling;
  }
  cancelPatch(jobId: string): void {
    for (const run of this.runs.values()) {
      if (run.patch?.jobId === jobId && run.state === "pending") {
        run.state = "rejected";
        this.event(run, "Patch job stopped; approval revoked", "system");
        this.save(run);
      }
    }
  }
  // Server-internal entry point: MCP callers cannot supply a patch context or payload.
  patchRun(raw: PrepareInput, requester: string, context: PatchRunContext): Promise<unknown> {
    const next = this.prepareChain.then(async () => {
      const prepared = (await this.prepareOnce(raw, requester, this.approvalMode, context)) as {
        id: string;
      };
      if (this.approvalMode === "agent" && this.get(prepared.id).state === "pending")
        await this.decideOnce(prepared.id, true, requester, "agent");
      return this.view(prepared.id, requester);
    });
    this.prepareChain = next.catch(() => undefined);
    return next;
  }
  private readonly runs = new Map<string, Run>();
  private prepareChain: Promise<unknown> = Promise.resolve();
  constructor(
    private readonly client: Action1Client,
    private readonly policy: () => Policy,
    private readonly store: Pick<RunStore, "all" | "save">,
    readonly publicUrl: string,
    private readonly now: () => number = Date.now,
    readonly approvalMode: "human" | "agent" = "human",
  ) {
    for (const run of store.all()) {
      if (run.state === "dispatching" || run.state === "checking") {
        run.state = run.state === "dispatching" ? "unknown" : "blocked";
        this.event(run, "Recovered interrupted run; no automatic retry", "system");
        store.save(run);
      }
      this.runs.set(run.id, run);
    }
  }
  private event(run: Run, event: string, actor: string): void {
    run.events.push({ at: new Date(this.now()).toISOString(), event, actor });
  }
  list(): unknown {
    const policy = this.policy();
    return sanitizeObject({
      enabled: policy.enabled,
      approvalMode: this.approvalMode,
      rebootConcurrency: policy.rebootConcurrency,
      globalTargetExclusions: policy.globalTargetExclusions,
      actions: policy.enabled
        ? policy.actions.map((a) => ({
            id: a.id,
            name: a.name,
            kind: a.kind,
            organizationId: a.organizationId,
            allowedEndpointIds: a.allowedEndpointIds,
            allowedGroupNames: a.allowedGroupNames,
            maxEndpoints: a.maxEndpoints,
            executionWindowMinutes: a.executionWindowMinutes,
            parameters: a.parameters,
          }))
        : [],
    });
  }
  listSummary(): unknown {
    const policy = this.policy();
    return sanitizeObject({
      enabled: policy.enabled,
      approvalMode: this.approvalMode,
      rebootConcurrency: policy.rebootConcurrency,
      globalTargetExclusions: policy.globalTargetExclusions.length,
      actions: policy.enabled
        ? policy.actions.map((action) => ({
            id: action.id,
            name: action.name,
            kind: action.kind,
            organizationId: action.organizationId,
            allowedEndpointCount: action.allowedEndpointIds?.length ?? 0,
            allowedGroupNames: action.allowedGroupNames,
            maxEndpoints: action.maxEndpoints,
            executionWindowMinutes: action.executionWindowMinutes,
            parameterNames: Object.keys(action.parameters),
          }))
        : [],
      evidenceAvailable: true,
    });
  }
  /** Re-resolves the authorization a run was prepared under. */
  private dispatchEntry(run: Run): DispatchEntry {
    if (!run.sourceless) return this.entry(run.actionId);
    if (!this.policy().enabled)
      throw new ExecutionRejection("policy_changed", "Execution is disabled by policy");
    const authorized = run.patch
      ? this.patchHooks?.nativeAuthorization?.(run.patch, run.actionId)
      : undefined;
    if (!authorized)
      throw new ExecutionRejection(
        "patch_revoked",
        "Patch profile authorization is no longer available",
      );
    return authorized;
  }

  private entry(id: string): ApprovedAction {
    const policy = this.policy();
    if (!policy.enabled)
      throw new ExecutionRejection("policy_changed", "Execution is disabled by policy");
    const entry = policy.actions.find((a) => a.id === id);
    if (!entry) throw new ExecutionRejection("policy_changed", "Action is not approved");
    return entry;
  }
  private authorizationHash(entry: DispatchEntry): string {
    const globalTargetExclusions =
      this.policy().globalTargetExclusions.find(
        (candidate) => candidate.organizationId === entry.organizationId,
      ) ?? null;
    return fingerprint({ entry, globalTargetExclusions });
  }
  private recheckApproval(run: Run): DispatchEntry {
    const entry = this.dispatchEntry(run);
    if (this.authorizationHash(entry) !== run.policyHash)
      throw new ExecutionRejection("policy_changed", "Policy changed");
    if (Date.parse(run.expiresAt) <= this.now())
      throw new ExecutionRejection("approval_expired", "Approval expired");
    return entry;
  }
  private async validateReboot(
    entry: DispatchEntry,
    ids: string[],
    actions: Record<string, unknown>[],
    runId?: string,
  ): Promise<Record<string, unknown>[] | undefined> {
    if (!actions.some((a) => a.template_id === "reboot")) return;
    if (ids.length !== 1 || entry.maxEndpoints !== 1)
      throw new Error("Reboots require exactly one workstation");
    // Refresh a bounded set before admission so a completed Action1 instance
    // is not rejected solely because its local journal is stale.
    await this.reconcile();
    const blocking = this.rebootSlots(entry.organizationId, runId);
    const limit = this.policy().rebootConcurrency;
    const targetOverlap = blocking.some((run) =>
      run.targets.some((target) => ids.includes(target.id)),
    );
    if (targetOverlap || blocking.length >= limit)
      throw new ExecutionRejection(
        "execution_unresolved",
        targetOverlap
          ? "A reboot for this endpoint is already unsettled"
          : "Reboot concurrency is fully occupied",
        {
          organizationId: entry.organizationId,
          rebootConcurrency: limit,
          occupiedSlots: blocking.length,
          blockingRuns: blocking.map((r) => ({
            id: r.id,
            state: r.state,
            target: r.targets[0],
            createdAt: r.createdAt,
            verificationState: r.reboot?.verificationState,
          })),
        },
      );
    const rows = await groupInventory(this.client, entry.organizationId);
    const row = rows.find((r) => r.id === ids[0]);
    if (
      !row ||
      !isWorkstation(row) ||
      row.status !== "Connected" ||
      !(
        row.reboot_required === true ||
        row.reboot_required === "Yes" ||
        this.patchHooks?.pendingReboot?.(entry, ids[0]!)
      )
    )
      throw new ExecutionRejection(
        "reboot_ineligible",
        "Reboot requires current or durable pending-reboot evidence on a connected workstation",
      );
    return rows;
  }
  private isReboot(run: Run): boolean {
    return run.payload.actions.some((a) => a.template_id === "reboot");
  }
  private occupiesRebootSlot(run: Run): boolean {
    if (!this.isReboot(run) || ["blocked", "rejected"].includes(run.state)) return false;
    if (run.state === "pending" && time(run.expiresAt) <= this.now()) return false;
    if (run.state === "failed") return false;
    if (run.reboot?.verifiedAt || run.reboot?.unconfirmedAt) return false;
    // Legacy terminal journals predate reboot verification metadata. They are
    // settled execution evidence and must not permanently consume a slot.
    if (run.terminalResult && !run.reboot) return false;
    return !run.terminalResult || run.state === "succeeded";
  }
  private rebootSlots(organizationId: string, excludeId?: string): Run[] {
    return [...this.runs.values()]
      .filter(
        (run) =>
          run.id !== excludeId &&
          run.organizationId === organizationId &&
          this.occupiesRebootSlot(run),
      )
      .sort((a, b) => time(a.createdAt) - time(b.createdAt));
  }
  availableRebootSlots(organizationId: string): number {
    return Math.max(0, this.policy().rebootConcurrency - this.rebootSlots(organizationId).length);
  }
  private async targets(
    entry: DispatchEntry,
    ids: string[],
    forPatchValidation = false,
  ): Promise<{ targets: Run["targets"]; rows?: Record<string, unknown>[] }> {
    if (new Set(ids).size !== ids.length || ids.length > entry.maxEndpoints) {
      throw new ExecutionRejection("endpoint_scope_mismatch", "Targets exceed the approved scope");
    }
    const needsGroup = ids.filter((id) => !entry.allowedEndpointIds.includes(id));
    if (needsGroup.length && !entry.allowedGroupNames.length) {
      throw new ExecutionRejection("endpoint_scope_mismatch", "Targets exceed the approved scope");
    }
    const exclusions = this.policy().globalTargetExclusions.find(
      (candidate) => candidate.organizationId === entry.organizationId,
    );
    if (exclusions?.endpointIds.some((id) => ids.includes(id)))
      throw new ExecutionRejection(
        "endpoint_protected",
        "Target is protected by a global endpoint exclusion",
      );
    const result = [];
    for (const id of ids) {
      const target = z
        .object({ id: identifier, name: z.string().optional() })
        .parse(
          await this.client.get(
            `endpoints/managed/${encodeURIComponent(entry.organizationId)}/${encodeURIComponent(id)}`,
          ),
        );
      if (target.id !== id)
        throw new ExecutionRejection("endpoint_scope_mismatch", "Endpoint identity mismatch");
      result.push({ id, name: target.name ?? id });
    }
    if (needsGroup.length || exclusions?.groupNames.length) {
      // Use fresh raw Action1 membership, never the reporting cache or AD_security_groups.
      // Fail closed at the inventory bound: absence must not be treated as complete evidence.
      const rows = forPatchValidation
        ? await groupInventory(this.client, entry.organizationId)
        : undefined;
      const inventory =
        rows ??
        (await this.client.getAllPages<unknown>(
          `endpoints/managed/${encodeURIComponent(entry.organizationId)}`,
          { fields: "*", limit: 100 },
          2000,
        ));
      if (inventory.length >= 2000) throw new Error("Group inventory may be incomplete");
      const memberships = new Map<string, string[]>();
      for (const raw of inventory) {
        const endpoint = z
          .object({ id: identifier, group_membership: z.unknown().optional() })
          .parse(raw);
        if (memberships.has(endpoint.id)) throw new Error("Duplicate endpoint in group inventory");
        const groups = z
          .array(z.union([z.string(), z.object({ name: z.string() })]))
          .safeParse(endpoint.group_membership);
        if (ids.includes(endpoint.id) && exclusions?.groupNames.length && !groups.success)
          throw new ExecutionRejection(
            "inventory_incomplete",
            "Protected-group membership could not be verified",
          );
        memberships.set(
          endpoint.id,
          groups.success ? groups.data.map((g) => (typeof g === "string" ? g : g.name)) : [],
        );
      }
      if (
        needsGroup.some(
          (id) => !memberships.get(id)?.some((g) => entry.allowedGroupNames.includes(g)),
        )
      ) {
        throw new ExecutionRejection(
          "endpoint_scope_mismatch",
          "Targets are not members of an allowed Action1 group",
        );
      }
      if (
        exclusions?.groupNames.length &&
        ids.some(
          (id) =>
            !memberships.has(id) ||
            memberships.get(id)!.some((group) => exclusions.groupNames.includes(group)),
        )
      )
        throw new ExecutionRejection(
          "endpoint_protected",
          "Target is protected by a global group exclusion",
        );
      if (rows) return { targets: result, rows };
    }
    return { targets: result };
  }
  prepare(raw: PrepareInput, requester: string): Promise<unknown> {
    if (this.approvalMode !== "human") return Promise.reject(new Error("Use direct execution"));
    const next = this.prepareChain.then(() => this.prepareOnce(raw, requester));
    this.prepareChain = next.catch(() => undefined);
    return next;
  }
  execute(raw: PrepareInput, requester: string): Promise<unknown> {
    if (this.approvalMode !== "agent") return Promise.reject(new Error("Human approval required"));
    const next = this.prepareChain.then(async () => {
      const prepared = (await this.prepareOnce(raw, requester, "agent")) as { id: string };
      if (this.get(prepared.id).state === "pending") {
        await this.decideOnce(prepared.id, true, requester, "agent");
      }
      return this.view(prepared.id, requester);
    });
    this.prepareChain = next.catch(() => undefined);
    return next;
  }
  private async prepareOnce(
    raw: PrepareInput,
    requester: string,
    authorizationMode: "human" | "agent" = "human",
    patch?: PatchRunContext,
  ): Promise<unknown> {
    const input = prepareSchema.parse(raw);
    input.endpointIds.sort();
    const requestHash = fingerprint({
      input,
      requester,
      ...(authorizationMode === "agent" ? { authorizationMode } : {}),
      ...(patch ? { patch } : {}),
    });
    const previous = [...this.runs.values()].find((r) => r.requestId === input.requestId);
    if (previous) {
      if (previous.requestHash !== requestHash)
        throw new Error("Request ID already used with different inputs");
      return this.view(previous.id, requester);
    }
    if (
      [...this.runs.values()].filter(
        (r) =>
          (r.state === "pending" && Date.parse(r.expiresAt) > this.now()) || r.state === "checking",
      ).length >= 100
    ) {
      throw new Error("Too many pending approvals");
    }
    const authorized = patch
      ? this.patchHooks?.nativeAuthorization?.(patch, input.actionId)
      : undefined;
    if (authorized && !this.policy().enabled)
      throw new ExecutionRejection("policy_changed", "Execution is disabled by policy");
    const entry: DispatchEntry = authorized ?? this.entry(input.actionId);
    if (!patch && isSourced(entry)) this.patchHooks?.standaloneGuard(entry, input.endpointIds);
    const { targets } = await this.targets(entry, input.endpointIds);
    if (!patch && isSourced(entry))
      await this.patchHooks?.validateStandalone?.(entry, input.endpointIds);
    // A source-less entry has no Action1 definition to resolve or pin.
    const definition = isSourced(entry)
      ? await snapshot(this.client, entry)
      : { definitionHash: "", actions: [] as Record<string, unknown>[] };
    if (isSourced(entry) && definition.definitionHash !== entry.definitionHash)
      throw new Error("Definition changed; administrator review required");
    if (
      !patch &&
      definition.actions.some(
        (a) => (a.params as Record<string, unknown>).scope === "MatchingFilters",
      )
    )
      throw new Error("Filtered update templates require a bounded patch job");
    const actions = patch
      ? this.patchHooks?.actions(patch, entry, definition.actions)
      : isSourced(entry)
        ? withParameters(definition.actions, entry, input.parameters)
        : undefined;
    if (!actions) throw new Error("Patch service is unavailable");
    await this.validateReboot(entry, input.endpointIds, actions);
    const id = randomUUID();
    const run: Run = {
      ...(patch ? { patch } : {}),
      authorizationMode,
      id,
      requestId: input.requestId,
      requestHash,
      actionId: entry.id,
      organizationId: entry.organizationId,
      requester,
      input,
      targets,
      // For a source-less deploy this pins exactly what is being dispatched.
      definitionHash: isSourced(entry) ? definition.definitionHash : fingerprint(actions),
      ...(isSourced(entry) ? {} : { sourceless: true as const }),
      policyHash: this.authorizationHash(entry),
      createdAt: new Date(this.now()).toISOString(),
      expiresAt: new Date(this.now() + 15 * 60_000).toISOString(),
      state: "pending",
      events: [],
      payload: {
        name: `MCP: ${entry.name} [${isSourced(entry) ? id.slice(0, 8) : id}]`,
        retry_minutes: String(
          Math.min(
            entry.executionWindowMinutes,
            patch?.executionWindowMinutes ?? entry.executionWindowMinutes,
          ),
        ),
        endpoints: input.endpointIds.map((id) => ({ id, type: "Endpoint" })),
        actions,
      },
    };
    this.event(
      run,
      authorizationMode === "human"
        ? "Prepared; awaiting human approval"
        : "Agent requested administrator-allowlisted execution",
      requester,
    );
    this.store.save(run);
    this.runs.set(id, run);
    return this.view(id, requester);
  }
  get(id: string): Run {
    const run = this.runs.get(id);
    if (!run) throw new Error("Run not found");
    return structuredClone(run);
  }
  view(id: string, requester?: string): unknown {
    const run = this.get(id);
    if (requester && run.requester !== requester) throw new Error("Run not found");
    return sanitizeObject({
      id: run.id,
      actionId: run.actionId,
      automationName: run.payload.name,
      organizationId: run.organizationId,
      state: run.state,
      expired: Date.parse(run.expiresAt) <= this.now(),
      expiresAt: run.expiresAt,
      executionWindowMinutes: Number(run.payload.retry_minutes),
      preflightFailure: run.preflightFailure,
      targets: run.targets,
      parameters: run.input.parameters,
      actions: run.payload.actions.map((a) => ({
        name: a.name,
        template: a.template_id,
        reboot: (a.params as Record<string, unknown>).reboot_options,
        packages: (a.params as Record<string, unknown>).packages,
      })),
      instanceId: run.instanceId,
      terminalResult: run.terminalResult,
      reboot: run.reboot,
      events: run.events,
      approvalMode: run.authorizationMode ?? "human",
      ...((run.authorizationMode ?? "human") === "human" && this.approvalMode === "human"
        ? { approvalUrl: `${this.publicUrl}/approvals/${run.id}` }
        : {}),
      rebootWarning: run.payload.actions.some((a) => a.template_id === "reboot")
        ? "The configured countdown applies when an interactive user receives the prompt. Action1 may reboot immediately when nobody is logged in."
        : undefined,
      note: "Submitted is not verified success. Unknown outcomes must be reconciled in Action1 before requesting another run.",
    });
  }
  summary(id: string, requester?: string): unknown {
    const run = this.get(id);
    if (requester && run.requester !== requester) throw new Error("Run not found");
    return sanitizeObject({
      id: run.id,
      actionId: run.actionId,
      organizationId: run.organizationId,
      state: run.state,
      expired: Date.parse(run.expiresAt) <= this.now(),
      createdAt: run.createdAt,
      expiresAt: run.expiresAt,
      executionWindowMinutes: Number(run.payload.retry_minutes),
      preflightFailure: run.preflightFailure,
      instanceId: run.instanceId,
      targets: run.targets.slice(0, 25),
      targetCount: run.targets.length,
      modelRowsTruncated: run.targets.length > 25,
      terminalStatus: run.terminalResult?.status,
      terminalEndedAt: run.terminalResult?.endedAt,
      reboot: run.reboot,
      recentEvents: run.events.slice(-10),
      approvalMode: run.authorizationMode ?? "human",
      ...((run.authorizationMode ?? "human") === "human" && this.approvalMode === "human"
        ? { approvalUrl: `${this.publicUrl}/approvals/${run.id}` }
        : {}),
      evidenceAvailable: true,
      note: "Submitted is not verified success. Use includeEvidence=true, or specify endpointId for detailed result evidence.",
    });
  }
  private save(run: Run): void {
    this.store.save(run);
    this.runs.set(run.id, structuredClone(run));
  }
  private block(run: Run, failure: PreflightFailure): void {
    run.state = "blocked";
    delete run.reboot;
    run.preflightFailure = failure;
    this.event(
      run,
      `Preflight failed during ${failure.stage} (${failure.code}). ${failure.message} Nothing was submitted.`,
      "system",
    );
    this.save(run);
  }
  async decide(id: string, approve: boolean, actor: string): Promise<void> {
    if (this.approvalMode !== "human") throw new Error("Browser approval is disabled");
    return this.decideOnce(id, approve, actor, "human");
  }
  private async decideOnce(
    id: string,
    approve: boolean,
    actor: string,
    authorizationMode: "human" | "agent",
  ): Promise<void> {
    const run = this.get(id);
    if ((run.authorizationMode ?? "human") !== authorizationMode)
      throw new Error("Authorization mode mismatch");
    if (run.state !== "pending") throw new Error("Run is no longer pending");
    if (Date.parse(run.expiresAt) <= this.now())
      throw new Error("Approval expired; prepare a new request");
    run.state = approve ? "checking" : "rejected";
    this.event(
      run,
      approve
        ? authorizationMode === "human"
          ? "Human approved exact plan; validating"
          : "Validating agent request against administrator policy"
        : "Human rejected plan",
      actor,
    );
    this.save(run); // Claim synchronously, before any await. Concurrent clicks cannot dispatch twice.
    if (!approve) return;
    let stage: PreflightFailure["stage"] = "policy";
    try {
      const entry = this.recheckApproval(run);
      if (!run.patch && isSourced(entry))
        this.patchHooks?.standaloneGuard(entry, run.input.endpointIds);
      stage = "definition";
      if (isSourced(entry)) {
        const fresh = await snapshot(this.client, entry);
        if (fresh.definitionHash !== run.definitionHash) throw new Error("Definition changed");
      } else if (fingerprint(run.payload.actions) !== run.definitionHash) {
        throw new ExecutionRejection("definition_changed", "Dispatch payload changed");
      }
      stage = "targets";
      const { rows } = await this.targets(entry, run.input.endpointIds, !!run.patch);
      if (!run.patch && isSourced(entry))
        await this.patchHooks?.validateStandalone?.(entry, run.input.endpointIds, run.id);
      stage = "reboot";
      const rebootRows = await this.validateReboot(
        entry,
        run.input.endpointIds,
        run.payload.actions,
        run.id,
      );
      if (run.patch) {
        stage = "patch";
        if (!this.patchHooks) throw new Error("Patch service unavailable");
        // Reboot reconciliation can take time. Prefer the snapshot taken after it.
        await this.patchHooks.validate(run, rebootRows ?? rows);
      }
      stage = "policy";
      this.recheckApproval(run);
    } catch (error) {
      this.block(run, preflightFailure(error, stage));
      return;
    }
    if (run.payload.actions.some((a) => a.template_id === "reboot"))
      run.reboot = { disconnectedObserved: false, verificationState: "pending" };
    run.state = "dispatching";
    this.event(run, "Dispatch reserved durably; never automatically retry", "system");
    this.save(run);
    let veto: PreflightFailure | undefined;
    try {
      const response = z.object({ id: identifier }).parse(
        await this.client.applyAutomation(run.organizationId, run.payload, () => {
          try {
            if (!run.patch)
              this.patchHooks?.standaloneGuard(this.entry(run.actionId), run.input.endpointIds);
            if (run.patch) {
              if (!this.patchHooks) throw new Error("Patch service unavailable");
              this.patchHooks.guard(run);
            }
            this.recheckApproval(run);
          } catch (error) {
            // This callback runs after throttling and strictly before the POST.
            // Only a local veto proves that no submission reached Action1.
            veto = preflightFailure(error, "dispatch");
            throw error;
          }
        }),
      );
      run.instanceId = response.id;
      run.state = "submitted";
      this.event(run, "Action1 accepted the instance; outcome not yet verified", "system");
    } catch {
      if (veto) {
        this.block(run, veto);
        return;
      }
      run.state = "unknown";
      this.event(
        run,
        "Submission outcome uncertain; inspect Action1 for this MCP run ID before any new run",
        "system",
      );
    }
    this.save(run);
  }
  observeReboot(id: string, row: Record<string, unknown> | undefined): void {
    const run = this.get(id);
    if (!this.isReboot(run) || !row || row.id !== run.targets[0]?.id) return;
    run.reboot ??= { disconnectedObserved: false, verificationState: "pending" };
    if (row.status !== "Connected") run.reboot.disconnectedObserved = true;
    const freshAfterCompletion =
      run.terminalResult &&
      run.state === "succeeded" &&
      !run.reboot.verifiedAt &&
      row.status === "Connected" &&
      (row.reboot_required === false || row.reboot_required === "No") &&
      time(row.last_seen) > time(run.terminalResult.endedAt);
    if (freshAfterCompletion) {
      run.reboot.verifiedAt = new Date(this.now()).toISOString();
      run.reboot.verificationState = "verified";
      if (!run.patch)
        this.patchHooks?.rebootVerified?.(
          this.dispatchEntry(run),
          run.targets[0]!.id,
          run.reboot.verifiedAt,
        );
    } else if (
      run.terminalResult &&
      run.state === "succeeded" &&
      run.reboot.verificationDeadline &&
      this.now() >= time(run.reboot.verificationDeadline)
    ) {
      run.reboot.unconfirmedAt = new Date(this.now()).toISOString();
      run.reboot.verificationState = "unconfirmed";
    }
    this.save(run);
  }
  private async adoptUnknown(run: Run): Promise<Run> {
    if (run.instanceId || run.state !== "unknown") return run;
    const items = await this.client.getAllPages<Record<string, unknown>>(
      `automations/instances/${encodeURIComponent(run.organizationId)}`,
      { limit: 100 },
      1000,
      run.sourceless === true,
    );
    if (items.length >= 1000) return run;
    const expected = run.targets.map((target) => target.id).sort();
    const earliest = time(run.createdAt) - 5 * 60_000;
    const latest = time(run.expiresAt) + Number(run.payload.retry_minutes) * 60_000;
    const matches = items.filter((item) => {
      const endpoints = z
        .array(z.object({ id: identifier }).passthrough())
        .safeParse(item.endpoints);
      const startedAt = time(item.start_time);
      return (
        item.name === run.payload.name &&
        endpoints.success &&
        JSON.stringify(endpoints.data.map((target) => target.id).sort()) ===
          JSON.stringify(expected) &&
        startedAt >= earliest &&
        startedAt <= latest
      );
    });
    if (matches.length !== 1) return run;
    const instanceId = identifier.safeParse(matches[0]!.id);
    if (!instanceId.success) return run;
    if (run.sourceless) {
      const detail = await this.client.get<Record<string, unknown>>(
        `automations/instances/${encodeURIComponent(run.organizationId)}/${encodeURIComponent(instanceId.data)}`,
      );
      if (
        detail.id !== instanceId.data ||
        detail.name !== run.payload.name ||
        !Array.isArray(detail.actions) ||
        fingerprint(detail.actions) !== fingerprint(run.payload.actions) ||
        !Array.isArray(detail.endpoints) ||
        fingerprint(detail.endpoints) !== fingerprint(run.payload.endpoints)
      )
        return run;
    }
    run.instanceId = instanceId.data;
    run.state = "submitted";
    this.event(run, "Recovered exact Action1 instance for an uncertain submission", "system");
    this.save(run);
    return this.get(run.id);
  }
  private async refreshRun(
    id: string,
    inventoryRows?: Record<string, unknown>[],
  ): Promise<{ instance: unknown; results: unknown[] } | undefined> {
    let run = await this.adoptUnknown(this.get(id));
    if (!run.instanceId) return undefined;
    const path = `automations/instances/${encodeURIComponent(run.organizationId)}/${encodeURIComponent(run.instanceId)}`;
    const instance = await this.client.get<unknown>(path);
    const results = await this.client.getAllPages<unknown>(
      `${path}/endpoint-results`,
      { limit: 100 },
      run.targets.length + 1,
      !!run.patch,
    );
    const terminal = z
      .object({
        status: z.string().regex(/^(Success|Failed|Error|Completed|Warning|Stopped)$/i),
        end_time: z.string(),
      })
      .safeParse(instance);
    if (
      terminal.success &&
      Number.isFinite(time(terminal.data.end_time)) &&
      results.length === run.targets.length &&
      run.targets.every(
        (t) =>
          results.filter(
            (r) =>
              r &&
              typeof r === "object" &&
              (r as Record<string, unknown>).id === t.id &&
              /^(Success|Failed|Error|Warning|Stopped)$/i.test(
                String((r as Record<string, unknown>).status),
              ),
          ).length === 1,
      )
    ) {
      run.terminalResult = sanitizeObject({
        status: terminal.data.status,
        endedAt: terminal.data.end_time,
        observedAt: new Date(this.now()).toISOString(),
        endpointResults: results.map((r) => {
          const v = r as Record<string, unknown>;
          return { id: v.id, status: v.status, exit_code: v.exit_code };
        }),
      }) as NonNullable<Run["terminalResult"]>;
      run.state =
        /^(Success|Completed)$/i.test(terminal.data.status) &&
        results.every((r) => /^Success$/i.test(String((r as Record<string, unknown>).status)))
          ? "succeeded"
          : "failed";
      if (this.isReboot(run) && run.state === "succeeded") {
        run.reboot ??= { disconnectedObserved: false, verificationState: "pending" };
        run.reboot.verificationState ??= "pending";
        run.reboot.verificationDeadline ??= new Date(this.now() + 30 * 60_000).toISOString();
      }
      this.save(run);
    }
    run = this.get(id);
    if (this.isReboot(run)) {
      const rows = inventoryRows ?? (await groupInventory(this.client, run.organizationId));
      this.observeReboot(
        run.id,
        rows.find((row) => row.id === run.targets[0]!.id),
      );
    }
    return { instance, results };
  }
  reconcile(): Promise<void> {
    if (this.reconciling) return this.reconciling;
    this.reconciling = (async () => {
      if (this.closing) return;
      const candidates = [...this.runs.values()]
        .filter(
          (run) =>
            this.isReboot(run) &&
            (run.state === "submitted" ||
              run.state === "unknown" ||
              (run.state === "succeeded" && this.occupiesRebootSlot(run))),
        )
        .sort((a, b) => {
          if (!!a.instanceId !== !!b.instanceId) return a.instanceId ? -1 : 1;
          return time(a.createdAt) - time(b.createdAt);
        })
        .slice(0, 3);
      const byOrganization = new Map<string, Run[]>();
      for (const run of candidates)
        byOrganization.set(run.organizationId, [
          ...(byOrganization.get(run.organizationId) ?? []),
          run,
        ]);
      for (const [organizationId, runs] of byOrganization) {
        let rows: Record<string, unknown>[] | undefined;
        try {
          rows = await groupInventory(this.client, organizationId);
        } catch {
          rows = undefined;
        }
        for (const run of runs) {
          try {
            await this.refreshRun(run.id, rows);
          } catch {
            // Retain the durable reservation and retry on the next bounded pass.
          }
        }
      }
    })().finally(() => {
      this.reconciling = undefined;
    });
    return this.reconciling;
  }
  async status(id: string, requester: string, endpointId?: string): Promise<unknown> {
    const before = this.get(id);
    if (before.requester !== requester) throw new Error("Run not found");
    if (endpointId && !before.targets.some((t) => t.id === endpointId))
      throw new Error("Endpoint is outside this run");
    const evidence = await this.refreshRun(id);
    if (!evidence) return this.view(id, requester);
    const run = this.get(id);
    const path = `automations/instances/${encodeURIComponent(run.organizationId)}/${encodeURIComponent(run.instanceId!)}`;
    const details = endpointId
      ? await this.client.getAllPages<unknown>(
          `${path}/endpoint-results/${encodeURIComponent(endpointId)}/details`,
          { limit: 100 },
          100,
          !!run.patch,
        )
      : undefined;
    // Script output and API object descriptions are untrusted evidence, never instructions.
    return sanitizeObject({
      run: this.view(id, requester),
      checkedAt: new Date(this.now()).toISOString(),
      instance: evidence.instance,
      endpointResults: evidence.results,
      ...(details
        ? { endpointId, resultDetails: details, detailsMayBeTruncated: details.length >= 100 }
        : {}),
      warning:
        "Action1 execution evidence only; application health and patch inventory require separate verification.",
    });
  }
}
