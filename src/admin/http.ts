import { readFileSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import { extname, join, normalize } from "node:path";
import { z } from "zod";
import type { Action1Api } from "../action1/api.js";
import type { Action1Client } from "../action1/client.js";
import { HttpError, readBody } from "../execution/http.js";
import { identifier, type ApprovedAction } from "../execution/policy.js";
import type { ExecutionService, Run } from "../execution/service.js";
import { snapshot } from "../execution/snapshot.js";
import type { PatchJob, PatchService } from "../patch/service.js";
import { sanitizeObject } from "../security/redact.js";
import { AdminAuth } from "./auth.js";
import {
  AdminConfigStore,
  ConfigurationConflict,
  validateManagedConfiguration,
  type AdminSettings,
  type ManagedConfiguration,
} from "./config.js";

const listItem = z.object({ id: identifier, name: z.string() }).passthrough();
const saveSchema = z
  .object({
    revision: z.number().int().positive(),
    executionPolicy: z.unknown(),
    patchPolicy: z.unknown(),
    settings: z.unknown(),
    currentPassword: z.string().optional(),
    agentModeAcknowledgement: z.string().optional(),
  })
  .strict();
const rollbackSchema = z
  .object({
    revision: z.number().int().positive(),
    currentPassword: z.string().optional(),
    agentModeAcknowledgement: z.string().optional(),
  })
  .strict();
const restartSchema = z.object({ currentPassword: z.string() }).strict();

interface CachedValue {
  at: number;
  value: unknown;
}

function formValue(body: URLSearchParams, key: string): string {
  return body.get(key) ?? "";
}

function json(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(sanitizeObject(value)));
}

function redirect(res: ServerResponse, location: string): void {
  res.writeHead(303, { Location: location });
  res.end();
}

function isActiveRun(run: Run, now: number): boolean {
  // Pending requests retain their original journal state after approval expires.
  if (run.state === "pending" && Date.parse(run.expiresAt) <= now) return false;
  return ["pending", "checking", "dispatching", "submitted", "unknown"].includes(run.state);
}

function isActiveJob(job: PatchJob): boolean {
  return (
    job.state === "planning" ||
    job.state === "running" ||
    !!job.verificationUntil ||
    job.steps.some((step) =>
      ["preparing", "waiting_approval", "submitted", "unknown"].includes(step.state),
    )
  );
}

export class AdminHttpService {
  private readonly auth: AdminAuth;
  private readonly cache = new Map<string, CachedValue>();
  private restartPending = false;

  constructor(
    readonly store: AdminConfigStore,
    username: string,
    password: string,
    secureCookies: boolean,
    private readonly client: Action1Client,
    private readonly api: Action1Api,
    private readonly runtimeSettings: AdminSettings,
    private readonly approvalModeCeiling: "human" | "agent",
    private readonly execution?: ExecutionService,
    private readonly patches?: PatchService,
    private readonly controls: { restart?: () => void } = {},
    private readonly assetsDirectory = join(process.cwd(), "dist", "admin-ui"),
    private readonly now: () => number = Date.now,
  ) {
    this.auth = new AdminAuth(username, password, secureCookies, now);
  }

  async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    this.adminHeaders(res);
    const url = new URL(req.url ?? "/", "http://admin.invalid");
    if (url.pathname === "/admin/login") {
      await this.login(req, res);
      return;
    }
    if (url.pathname.startsWith("/admin/assets/") && req.method === "GET") {
      this.asset(url.pathname, res);
      return;
    }
    const session = this.auth.authenticate(req);
    if (!session) {
      if (url.pathname.startsWith("/admin/api/")) throw new HttpError(401, "Admin login required");
      redirect(res, "/admin/login");
      return;
    }
    if (url.pathname === "/admin/logout" && req.method === "POST") {
      await this.requireFormCsrf(req, session.csrf);
      this.auth.logout(req, res);
      redirect(res, "/admin/login");
      return;
    }
    if ((url.pathname === "/admin" || url.pathname === "/admin/") && req.method === "GET") {
      this.asset("/admin/index.html", res);
      return;
    }
    if (!url.pathname.startsWith("/admin/api/")) throw new HttpError(404, "Not found");
    await this.apiRoute(req, res, url, session);
  }

  private async login(req: IncomingMessage, res: ServerResponse): Promise<void> {
    if (req.method === "GET") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(
        `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Action1 MCP Admin</title><style>body{font:16px system-ui;background:#f4f6f8;color:#17212b;display:grid;place-items:center;min-height:100vh;margin:0}.card{background:white;padding:2rem;border-radius:14px;box-shadow:0 12px 40px #16263722;width:min(26rem,calc(100% - 3rem))}label{display:block;margin:1rem 0}.field{display:block;width:100%;box-sizing:border-box;padding:.75rem;margin-top:.35rem}button{padding:.75rem 1.1rem;background:#155eef;color:white;border:0;border-radius:8px;font-weight:700}.error{color:#a12720}</style><main class="card"><h1>Action1 MCP Admin</h1><p>Sign in with the dedicated administrator credential.</p><form method="post"><label>Username<input class="field" name="username" autocomplete="username" required></label><label>Password<input class="field" type="password" name="password" autocomplete="current-password" required></label><button>Sign in</button></form></main></html>`,
      );
      return;
    }
    if (req.method !== "POST") throw new HttpError(405, "Method not allowed");
    if (!req.headers["content-type"]?.startsWith("application/x-www-form-urlencoded"))
      throw new HttpError(415, "Expected form data");
    const body = new URLSearchParams(await readBody(req, 4096));
    if (!this.auth.login(req, res, formValue(body, "username"), formValue(body, "password")))
      throw new HttpError(401, "Invalid administrator credentials or login temporarily limited");
    redirect(res, "/admin/");
  }

  private async apiRoute(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    session: { username: string; csrf: string },
  ): Promise<void> {
    const current = this.store.current();
    if (url.pathname === "/admin/api/status" && req.method === "GET") {
      json(res, 200, { ...this.status(current), csrf: session.csrf });
      return;
    }
    if (url.pathname === "/admin/api/config" && req.method === "GET") {
      json(res, 200, {
        ...this.configurationView(current, session.csrf),
      });
      return;
    }
    if (url.pathname === "/admin/api/config" && req.method === "PUT") {
      this.requireJsonCsrf(req, session.csrf);
      const body = saveSchema.parse(JSON.parse(await readBody(req)));
      if (current.revision !== body.revision)
        throw new ConfigurationConflict("Configuration changed; refresh before saving");
      const candidate = validateManagedConfiguration(
        body.executionPolicy,
        body.patchPolicy,
        body.settings,
      );
      this.guardApprovalMode(current, candidate.settings, body);
      await this.verifyChangedDefinitions(current, candidate.executionPolicy.actions);
      await this.verifyRebootDefinitions(
        candidate.patchPolicy.profiles,
        candidate.executionPolicy.actions,
      );
      // Verification can wait behind the shared rate limiter while new runs start.
      this.guardApprovalMode(current, candidate.settings, body);
      json(
        res,
        200,
        this.configurationView(
          this.store.save(candidate, session.username, body.revision),
          session.csrf,
        ),
      );
      return;
    }
    if (url.pathname === "/admin/api/revisions" && req.method === "GET") {
      json(res, 200, { items: this.store.revisions() });
      return;
    }
    if (url.pathname === "/admin/api/restart" && req.method === "POST") {
      this.requireJsonCsrf(req, session.csrf);
      const body = restartSchema.parse(JSON.parse(await readBody(req, 4096)));
      if (!this.auth.verifyPassword(body.currentPassword))
        throw new HttpError(403, "Administrator password confirmation is required");
      if (!this.controls.restart) throw new HttpError(503, "Service restart is unavailable");
      if (this.activeWork())
        throw new HttpError(
          409,
          "Service cannot restart while execution work is active or unresolved",
        );
      if (this.restartPending) throw new HttpError(409, "Service restart is already pending");
      this.restartPending = true;
      json(res, 202, { restarting: true });
      setTimeout(() => this.controls.restart?.(), 100).unref();
      return;
    }
    const rollback = /^\/admin\/api\/revisions\/(\d+)\/rollback$/.exec(url.pathname);
    if (rollback && req.method === "POST") {
      this.requireJsonCsrf(req, session.csrf);
      const body = rollbackSchema.parse(JSON.parse(await readBody(req, 16_384)));
      if (current.revision !== body.revision)
        throw new ConfigurationConflict("Configuration changed; refresh before saving");
      const target = this.store.revision(Number(rollback[1]));
      this.guardApprovalMode(current, target.settings, body);
      await this.verifyChangedDefinitions(current, target.executionPolicy.actions);
      await this.verifyRebootDefinitions(
        target.patchPolicy.profiles,
        target.executionPolicy.actions,
      );
      this.guardApprovalMode(current, target.settings, body);
      json(
        res,
        200,
        this.configurationView(
          this.store.rollback(target.revision, session.username, body.revision),
          session.csrf,
        ),
      );
      return;
    }
    if (url.pathname === "/admin/api/organizations" && req.method === "GET") {
      json(res, 200, await this.cached("organizations", url, () => this.api.listOrganizations()));
      return;
    }
    if (url.pathname === "/admin/api/scripts" && req.method === "GET") {
      json(
        res,
        200,
        await this.cached("scripts", url, async () => {
          const items = await this.client.getAllPages<unknown>("scripts/all", { limit: 100 }, 1000);
          return {
            items: items.map((item) => listItem.parse(item)),
            possiblyTruncated: items.length >= 1000,
          };
        }),
      );
      return;
    }
    if (url.pathname === "/admin/api/automations" && req.method === "GET") {
      const organizationId = identifier.parse(url.searchParams.get("organizationId"));
      json(
        res,
        200,
        await this.cached(`automations:${organizationId}`, url, async () => {
          const items = await this.client.getAllPages<unknown>(
            `automations/schedules/${encodeURIComponent(organizationId)}`,
            { limit: 100 },
            1000,
          );
          return {
            items: items.map((item) => listItem.parse(item)),
            possiblyTruncated: items.length >= 1000,
          };
        }),
      );
      return;
    }
    const definition = /^\/admin\/api\/definitions\/(script|automation)\/([^/]+)\/([^/]+)$/.exec(
      url.pathname,
    );
    if (definition && req.method === "GET") {
      const kind = definition[1] as "script" | "automation";
      const organizationId = identifier.parse(decodeURIComponent(definition[2]!));
      const sourceId = identifier.parse(decodeURIComponent(definition[3]!));
      json(
        res,
        200,
        await this.cached(`definition:${kind}:${organizationId}:${sourceId}`, url, () =>
          snapshot(this.client, { kind, organizationId, sourceId }),
        ),
      );
      return;
    }
    if (url.pathname === "/admin/api/scopes" && req.method === "GET") {
      const organizationId = identifier.parse(url.searchParams.get("organizationId"));
      json(
        res,
        200,
        await this.cached(`scopes:${organizationId}`, url, async () => {
          const endpoints = await this.api.listEndpoints(organizationId, 2000);
          return {
            endpoints: endpoints.map(({ id, name, status, platform }) => ({
              id,
              name,
              status,
              platform,
            })),
            groups: [...new Set(endpoints.flatMap((endpoint) => endpoint.groups ?? []))].sort(),
            possiblyTruncated: endpoints.length >= 2000,
          };
        }),
      );
      return;
    }
    if (url.pathname === "/admin/api/policy-health" && req.method === "GET") {
      json(
        res,
        200,
        await this.cached(`policy-health:${current.revision}`, url, async () => ({
          items: await this.actionHealth(current.executionPolicy.actions),
        })),
      );
      return;
    }
    throw new HttpError(404, "Not found");
  }

  /**
   * One Action1 call per approved action against a 25 RPM budget, so this is only
   * ever reached from an explicit administrator request, never on view load.
   * Individual failures are reported per item rather than failing the whole page.
   */
  private async actionHealth(actions: ApprovedAction[]): Promise<Record<string, unknown>[]> {
    const items: Record<string, unknown>[] = [];
    for (const action of actions) {
      try {
        items.push({ actionId: action.id, resolved: true, ...(await this.inspectAction(action)) });
      } catch (error) {
        items.push({
          actionId: action.id,
          resolved: false,
          hashMatches: false,
          error: error instanceof Error ? error.message : "Unable to resolve definition",
        });
      }
    }
    return items;
  }

  private status(current: ManagedConfiguration): Record<string, unknown> {
    const runs = this.execution?.allRuns() ?? [];
    const jobs = this.patches?.allJobs() ?? [];
    const unresolvedRuns = runs.filter(
      (run) =>
        run.state === "unknown" ||
        (run.state === "succeeded" &&
          !!run.reboot &&
          !run.reboot.verifiedAt &&
          !run.reboot.unconfirmedAt),
    );
    return {
      revision: current.revision,
      updatedAt: current.updatedAt,
      executionEnabled: current.executionPolicy.enabled,
      executionRuntimeEnabled: !!this.execution,
      patchEnabled: current.patchPolicy.enabled,
      campaignsEnabled: current.patchPolicy.campaigns.enabled,
      approvalMode: this.runtimeSettings.approvalMode,
      desiredApprovalMode: current.settings.approvalMode,
      approvalModeCeiling: this.approvalModeCeiling,
      restartRequired: this.restartRequired(current.settings),
      activeRuns: runs.filter((run) => isActiveRun(run, this.now())).length,
      activePatchJobs: jobs.filter(isActiveJob).length,
      unresolvedRuns: unresolvedRuns.length,
    };
  }

  private configurationView(current: ManagedConfiguration, csrf: string): Record<string, unknown> {
    return {
      ...current,
      csrf,
      capabilities: {
        globalExclusions: true,
        restart: !!this.controls.restart,
      },
      runtimeSettings: this.runtimeSettings,
      executionRuntimeEnabled: !!this.execution,
      approvalModeCeiling: this.approvalModeCeiling,
      restartRequired: this.restartRequired(current.settings),
    };
  }

  private restartRequired(settings: AdminSettings): boolean {
    return JSON.stringify(settings) !== JSON.stringify(this.runtimeSettings);
  }

  private activeWork(): boolean {
    return (
      (this.execution
        ?.allRuns()
        .some(
          (run) =>
            isActiveRun(run, this.now()) ||
            (run.state === "succeeded" &&
              !!run.reboot &&
              !run.reboot.verifiedAt &&
              !run.reboot.unconfirmedAt),
        ) ??
        false) ||
      (this.patches?.allJobs().some(isActiveJob) ?? false)
    );
  }

  private guardApprovalMode(
    current: ManagedConfiguration,
    desired: AdminSettings,
    input: {
      currentPassword?: string | undefined;
      agentModeAcknowledgement?: string | undefined;
    },
  ): void {
    if (
      desired.approvalMode === "agent" &&
      current.settings.approvalMode !== "agent" &&
      this.approvalModeCeiling !== "agent"
    )
      throw new HttpError(403, "Agent mode is not permitted by deployment configuration");
    if (desired.approvalMode === current.settings.approvalMode) return;
    if (this.activeWork())
      throw new HttpError(409, "Approval mode cannot change while execution work is active");
    if (desired.approvalMode === "agent") {
      if (!input.currentPassword || !this.auth.verifyPassword(input.currentPassword))
        throw new HttpError(403, "Administrator password confirmation is required");
      if (input.agentModeAcknowledgement !== "ENABLE AGENT MODE")
        throw new HttpError(400, "Type ENABLE AGENT MODE to acknowledge direct execution");
    }
  }

  private async verifyChangedDefinitions(
    current: ManagedConfiguration,
    actions: ApprovedAction[],
  ): Promise<void> {
    const previous = new Map(current.executionPolicy.actions.map((action) => [action.id, action]));
    for (const action of actions) {
      const prior = previous.get(action.id);
      if (
        prior &&
        prior.kind === action.kind &&
        prior.sourceId === action.sourceId &&
        prior.organizationId === action.organizationId &&
        prior.definitionHash === action.definitionHash
      )
        continue;
      if (!(await this.inspectAction(action)).hashMatches)
        throw new HttpError(409, `Action ${action.id} definition changed; refresh and review it`);
    }
  }

  private async verifyRebootDefinitions(
    profiles: ManagedConfiguration["patchPolicy"]["profiles"],
    actions: ApprovedAction[],
  ): Promise<void> {
    const byId = new Map(actions.map((action) => [action.id, action]));
    const checked = new Set<string>();
    for (const profile of profiles) {
      const id = profile.rebootActionId;
      if (!id || checked.has(id)) continue;
      checked.add(id);
      const action = byId.get(id)!;
      const inspected = await this.inspectAction(action);
      if (
        !inspected.hashMatches ||
        inspected.templates.length !== 1 ||
        inspected.templates[0] !== "reboot"
      )
        throw new HttpError(
          409,
          `Patch profile ${profile.id} reboot action must resolve to exactly one reviewed reboot step`,
        );
    }
  }

  /** Shared by save-time verification and the health check so the two cannot drift. */
  private async inspectAction(action: ApprovedAction): Promise<{
    hashMatches: boolean;
    sourceName: string;
    templates: string[];
    scriptParameterCount: number;
  }> {
    const inspected = await snapshot(this.client, action);
    // The admin UI uses these to decide which patch-profile roles an action can
    // actually fill, instead of offering every action for every role.
    const first = inspected.actions[0]?.params as Record<string, unknown> | undefined;
    const parameters = first?.run_script_params;
    return {
      hashMatches: inspected.definitionHash === action.definitionHash,
      sourceName: inspected.sourceName,
      templates: inspected.actions.map((entry) => String(entry.template_id)),
      scriptParameterCount: Array.isArray(parameters) ? parameters.length : 0,
    };
  }

  private async cached(key: string, url: URL, load: () => Promise<unknown>): Promise<unknown> {
    const force = url.searchParams.get("refresh") === "1";
    const cached = this.cache.get(key);
    if (!force && cached && this.now() - cached.at < 60_000)
      return this.withCacheMetadata(cached.value, cached.at, true);
    const value = await load();
    const at = this.now();
    if (this.cache.size >= 256) this.cache.delete(this.cache.keys().next().value as string);
    this.cache.set(key, { at, value });
    return this.withCacheMetadata(value, at, false);
  }

  private withCacheMetadata(value: unknown, at: number, cached: boolean): unknown {
    const metadata = { fetchedAt: new Date(at).toISOString(), cached };
    if (Array.isArray(value)) return { items: value, ...metadata };
    if (value && typeof value === "object") return { ...(value as object), ...metadata };
    return { data: value, ...metadata };
  }

  private requireJsonCsrf(req: IncomingMessage, expected: string): void {
    if (!req.headers["content-type"]?.toLowerCase().startsWith("application/json"))
      throw new HttpError(415, "Expected JSON");
    if (req.headers["x-csrf-token"] !== expected) throw new HttpError(403, "Invalid CSRF token");
  }

  private async requireFormCsrf(req: IncomingMessage, expected: string): Promise<void> {
    if (!req.headers["content-type"]?.startsWith("application/x-www-form-urlencoded"))
      throw new HttpError(415, "Expected form data");
    const body = new URLSearchParams(await readBody(req, 4096));
    if (body.get("csrf") !== expected) throw new HttpError(403, "Invalid CSRF token");
  }

  private asset(pathname: string, res: ServerResponse): void {
    const relative =
      pathname === "/admin/index.html" ? "index.html" : pathname.slice("/admin/".length);
    const safe = normalize(relative).replace(/^(\.\.(\/|\\|$))+/, "");
    if (safe !== relative || !/^(index\.html|assets\/[A-Za-z0-9._-]+)$/.test(safe))
      throw new HttpError(404, "Not found");
    let body: Buffer;
    try {
      body = readFileSync(join(this.assetsDirectory, safe));
    } catch {
      throw new HttpError(404, "Admin interface asset not found");
    }
    const type =
      extname(safe) === ".js"
        ? "text/javascript; charset=utf-8"
        : extname(safe) === ".css"
          ? "text/css; charset=utf-8"
          : "text/html; charset=utf-8";
    res.writeHead(200, { "Content-Type": type });
    res.end(body);
  }

  private adminHeaders(res: ServerResponse): void {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("X-Content-Type-Options", "nosniff");
    // See securityHeaders: Firefox turns form POSTs into Origin: null under
    // no-referrer, which blocks the same-origin admin login.
    res.setHeader("Referrer-Policy", "strict-origin");
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    );
  }
}
