import { afterEach, describe, expect, it, vi } from "vitest";
import type { Server } from "node:http";
import { once } from "node:events";
import type { AddressInfo } from "node:net";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { AdminConfigStore, validateManagedConfiguration } from "../src/admin/config.js";
import { AdminHttpService } from "../src/admin/http.js";
import type { Action1Api } from "../src/action1/api.js";
import type { Action1Client } from "../src/action1/client.js";
import { createAction1HttpServer } from "../src/http.js";
import { Logger } from "../src/logger.js";
import { httpSchema } from "../src/execution/http.js";
import { snapshot } from "../src/execution/snapshot.js";

const servers: Server[] = [];
const stores: AdminConfigStore[] = [];
const directories: string[] = [];

afterEach(async () => {
  for (const server of servers.splice(0)) {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
  for (const store of stores.splice(0)) store.close();
  for (const directory of directories.splice(0))
    rmSync(directory, { recursive: true, force: true });
});

function makeService(
  options: {
    ceiling?: "human" | "agent";
    active?: boolean;
    pendingReboot?: boolean;
    runs?: () => unknown[];
    jobs?: unknown[];
  } = {},
) {
  const directory = mkdtempSync(join(tmpdir(), "action1-admin-http-"));
  directories.push(directory);
  const store = new AdminConfigStore(directory, { settings: { version: 1 } as never });
  stores.push(store);
  const getAllPages = vi.fn(async (path: string) => {
    if (path === "scripts/all") return [{ id: "script-1", name: "Status script" }];
    if (path.startsWith("automations/schedules/")) return [{ id: "automation-1", name: "Nightly" }];
    return [];
  });
  const client = {
    getAllPages,
    get: vi.fn(async () => ({
      id: "script-1",
      name: "Status script",
      script_text: "Write-Output ok",
      language: "PowerShell",
      platform: "Windows",
      params: [],
    })),
  } as unknown as Action1Client;
  const api = {
    listOrganizations: vi.fn(async () => [{ id: "org-1", name: "Tenant" }]),
    listEndpoints: vi.fn(async () => [
      { id: "endpoint-1", name: "Workstation", groups: ["Workstations"] },
    ]),
  } as unknown as Action1Api;
  const execution =
    options.active || options.pendingReboot || options.runs
      ? ({
          allRuns:
            options.runs ??
            (() =>
              options.pendingReboot
                ? [{ state: "succeeded", reboot: { verificationState: "pending" } }]
                : [{ state: "submitted" }]),
        } as never)
      : undefined;
  const restart = vi.fn();
  const service = new AdminHttpService(
    store,
    "admin",
    "p".repeat(40),
    false,
    client,
    api,
    store.current().settings,
    options.ceiling ?? "human",
    execution,
    options.jobs ? ({ allJobs: () => options.jobs } as never) : undefined,
    { restart },
  );
  const config = httpSchema.parse({ MCP_BEARER_TOKEN: "m".repeat(40) });
  const server = createAction1HttpServer(
    config,
    api,
    new Logger("error"),
    {},
    undefined,
    undefined,
    service,
  );
  servers.push(server);
  server.listen(0, "127.0.0.1");
  return once(server, "listening").then(() => ({
    service,
    store,
    client,
    getAllPages,
    restart,
    url: (config.MCP_PUBLIC_URL = `http://127.0.0.1:${(server.address() as AddressInfo).port}`),
  }));
}

async function login(url: string): Promise<{ cookie: string; csrf: string }> {
  const response = await fetch(`${url}/admin/login`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: "username=admin&password=" + "p".repeat(40),
    redirect: "manual",
  });
  expect(response.status).toBe(303);
  const setCookie = response.headers.get("set-cookie");
  expect(setCookie).toBeTruthy();
  const cookie = setCookie!.split(";", 1)[0]!;
  const status = await fetch(`${url}/admin/api/status`, { headers: { cookie } });
  expect(status.status).toBe(200);
  const body = (await status.json()) as { csrf: string };
  return { cookie, csrf: body.csrf };
}

describe("admin HTTP service", () => {
  it("requires a session and CSRF token, then supports logout", async () => {
    const { url } = await makeService();
    const loginPage = await fetch(`${url}/admin/login`);
    expect(loginPage.status).toBe(200);
    expect(loginPage.headers.get("referrer-policy")).toBe("strict-origin");
    expect(loginPage.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
    expect((await fetch(`${url}/admin/api/status`)).status).toBe(401);
    expect(
      (await fetch(`${url}/admin/api/status`, { headers: { cookie: "broken=%E0%A4%A" } })).status,
    ).toBe(401);
    expect(
      (
        await fetch(`${url}/admin/login`, {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body: "username=admin&password=wrong",
        })
      ).status,
    ).toBe(401);

    const session = await login(url);
    const config = await fetch(`${url}/admin/api/config`, { headers: { cookie: session.cookie } });
    expect(config.status).toBe(200);
    expect(await config.json()).toMatchObject({
      csrf: session.csrf,
      executionRuntimeEnabled: false,
      capabilities: { globalExclusions: true, restart: true },
    });
    const noCsrf = await fetch(`${url}/admin/api/config`, {
      method: "PUT",
      headers: { cookie: session.cookie, "content-type": "application/json" },
      body: "{}",
    });
    expect(noCsrf.status).toBe(403);

    const logout = await fetch(`${url}/admin/logout`, {
      method: "POST",
      headers: { cookie: session.cookie, "content-type": "application/x-www-form-urlencoded" },
      body: `csrf=${encodeURIComponent(session.csrf)}`,
      redirect: "manual",
    });
    expect(logout.status, await logout.clone().text()).toBe(303);
    expect(
      (await fetch(`${url}/admin/api/status`, { headers: { cookie: session.cookie } })).status,
    ).toBe(401);
  });

  it("requires reauthentication and settled work before requesting a restart", async () => {
    const ready = await makeService();
    const session = await login(ready.url);
    const request = (password: string) =>
      fetch(`${ready.url}/admin/api/restart`, {
        method: "POST",
        headers: {
          cookie: session.cookie,
          "content-type": "application/json",
          "x-csrf-token": session.csrf,
        },
        body: JSON.stringify({ currentPassword: password }),
      });
    expect((await request("wrong")).status).toBe(403);
    expect((await request("p".repeat(40))).status).toBe(202);
    await new Promise((resolve) => setTimeout(resolve, 150));
    expect(ready.restart).toHaveBeenCalledTimes(1);

    const active = await makeService({ active: true });
    const activeSession = await login(active.url);
    const blocked = await fetch(`${active.url}/admin/api/restart`, {
      method: "POST",
      headers: {
        cookie: activeSession.cookie,
        "content-type": "application/json",
        "x-csrf-token": activeSession.csrf,
      },
      body: JSON.stringify({ currentPassword: "p".repeat(40) }),
    });
    expect(blocked.status).toBe(409);
    expect(active.restart).not.toHaveBeenCalled();
  });

  it("excludes expired pending approvals from status and restart checks", async () => {
    const { url } = await makeService({
      runs: () => [{ state: "pending", expiresAt: new Date(0).toISOString() }],
    });
    const { cookie, csrf } = await login(url);
    const status = await fetch(`${url}/admin/api/status`, { headers: { cookie } });
    expect(await status.json()).toMatchObject({ activeRuns: 0 });
    const response = await fetch(`${url}/admin/api/restart`, {
      method: "POST",
      headers: { cookie, "content-type": "application/json", "x-csrf-token": csrf },
      body: JSON.stringify({ currentPassword: "p".repeat(40) }),
    });
    expect(response.status).toBe(202);
  });

  it.each([
    { state: "planning", steps: [] },
    { state: "stopped", steps: [{ state: "unknown" }] },
    { state: "deadline", steps: [], verificationUntil: "2099-01-01T00:00:00Z" },
  ])("blocks restart for ongoing patch work %j", async (job) => {
    const { url } = await makeService({ jobs: [job] });
    const { cookie, csrf } = await login(url);
    const status = await fetch(`${url}/admin/api/status`, { headers: { cookie } });
    expect(await status.json()).toMatchObject({ activePatchJobs: 1 });
    const response = await fetch(`${url}/admin/api/restart`, {
      method: "POST",
      headers: { cookie, "content-type": "application/json", "x-csrf-token": csrf },
      body: JSON.stringify({ currentPassword: "p".repeat(40) }),
    });
    expect(response.status).toBe(409);
  });

  it("rejects malformed and stale saves without reflecting request bodies or writing a revision", async () => {
    const { url, store } = await makeService();
    const { cookie, csrf } = await login(url);
    const save = (body: string) =>
      fetch(`${url}/admin/api/config`, {
        method: "PUT",
        headers: { cookie, "content-type": "application/json", "x-csrf-token": csrf },
        body,
      });
    const malformed = await save('{"currentPassword":mock-sensitive-value}');
    expect(malformed.status).toBe(400);
    expect(await malformed.text()).not.toContain("mock-sensitive-value");
    const { settings, executionPolicy, patchPolicy } = store.current();
    const stale = await save(
      JSON.stringify({ revision: 2, settings, executionPolicy, patchPolicy }),
    );
    expect(stale.status).toBe(409);
    expect(store.current().revision).toBe(1);
  });

  it("rechecks approval mode at commit if execution began during definition verification", async () => {
    let active = false;
    const { url, store, client } = await makeService({
      ceiling: "agent",
      runs: () => (active ? [{ state: "submitted" }] : []),
    });
    const { cookie, csrf } = await login(url);
    const source = { kind: "script" as const, organizationId: "org-1", sourceId: "script-1" };
    const definition = await snapshot(client, source);
    const originalGet = vi.mocked(client.get).getMockImplementation()!;
    vi.mocked(client.get).mockImplementation(async (...args) => {
      active = true;
      return originalGet(...args);
    });
    const { settings, executionPolicy, patchPolicy } = store.current();
    const response = await fetch(`${url}/admin/api/config`, {
      method: "PUT",
      headers: { cookie, "content-type": "application/json", "x-csrf-token": csrf },
      body: JSON.stringify({
        revision: 1,
        settings: { ...settings, approvalMode: "agent" },
        currentPassword: "p".repeat(40),
        agentModeAcknowledgement: "ENABLE AGENT MODE",
        executionPolicy: {
          ...executionPolicy,
          actions: [
            {
              ...source,
              id: "action-1",
              name: "Status",
              definitionHash: definition.definitionHash,
              allowedGroupNames: ["Group"],
            },
          ],
        },
        patchPolicy,
      }),
    });
    expect(response.status).toBe(409);
    expect(await response.text()).toContain("work is active");
    expect(store.current().settings.approvalMode).toBe("human");
  });

  it("caches Action1 discovery for one minute and refreshes on demand", async () => {
    const { url, getAllPages } = await makeService();
    const session = await login(url);
    const headers = { cookie: session.cookie };
    const first = await fetch(`${url}/admin/api/scripts`, { headers });
    const second = await fetch(`${url}/admin/api/scripts`, { headers });
    const refreshed = await fetch(`${url}/admin/api/scripts?refresh=1`, { headers });
    expect(first.status).toBe(200);
    expect((await first.clone().json()).items).toEqual([{ id: "script-1", name: "Status script" }]);
    expect((await second.json()).cached).toBe(true);
    expect((await refreshed.json()).cached).toBe(false);
    expect(getAllPages).toHaveBeenCalledTimes(2);
  });

  it("reports definition health per action and survives one that will not resolve", async () => {
    const { url, store, client } = await makeService();
    const pinned = await snapshot(client, {
      kind: "script",
      organizationId: "org-1",
      sourceId: "script-1",
    });
    const base = {
      kind: "script" as const,
      organizationId: "org-1",
      allowedGroupNames: ["Workstations"],
      allowedEndpointIds: [],
      maxEndpoints: 1,
      executionWindowMinutes: 30,
      parameters: {},
    };
    const current = store.current();
    store.save(
      validateManagedConfiguration(
        {
          ...current.executionPolicy,
          actions: [
            {
              ...base,
              id: "pinned",
              name: "Pinned",
              sourceId: "script-1",
              definitionHash: pinned.definitionHash,
            },
            {
              ...base,
              id: "stale",
              name: "Stale",
              sourceId: "script-1",
              definitionHash: "0".repeat(64),
            },
            // The mocked client returns script-1 for every path, so resolving this
            // one trips the identity check and fails the way a deleted script would.
            {
              ...base,
              id: "gone",
              name: "Gone",
              sourceId: "script-9",
              definitionHash: "0".repeat(64),
            },
          ],
        },
        current.patchPolicy,
        current.settings,
      ),
      "admin",
      current.revision,
    );

    const session = await login(url);
    const headers = { cookie: session.cookie };
    const response = await fetch(`${url}/admin/api/policy-health`, { headers });
    expect(response.status, await response.clone().text()).toBe(200);
    const body = (await response.json()) as {
      cached: boolean;
      items: Array<Record<string, unknown>>;
    };
    expect(body.cached).toBe(false);
    // templates and scriptParameterCount let the admin UI decide which patch-profile
    // roles an action can fill without a second round of Action1 calls.
    const script = {
      sourceName: "Status script",
      templates: ["run_script"],
      scriptParameterCount: 0,
    };
    expect(body.items).toEqual([
      { actionId: "pinned", resolved: true, hashMatches: true, ...script },
      { actionId: "stale", resolved: true, hashMatches: false, ...script },
      { actionId: "gone", resolved: false, hashMatches: false, error: expect.any(String) },
    ]);
    expect((await (await fetch(`${url}/admin/api/policy-health`, { headers })).json()).cached).toBe(
      true,
    );
    expect(
      (await (await fetch(`${url}/admin/api/policy-health?refresh=1`, { headers })).json()).cached,
    ).toBe(false);
    const changed = store.current();
    changed.executionPolicy.actions = [];
    store.save(changed, "admin", changed.revision);
    const updated = await fetch(`${url}/admin/api/policy-health`, { headers });
    expect(await updated.json()).toMatchObject({ cached: false, items: [] });
  });

  it("rejects a reboot role whose pinned definition is not exactly one reboot step", async () => {
    const { url, store, client } = await makeService();
    const prompt = {
      show_message: "yes",
      message_text: "Save your work",
      timeout: 30,
    };
    const schedule = {
      id: "reboot-source",
      name: "Ambiguous reboot",
      actions: [1, 2].map((index) => ({
        name: `Reboot ${index}`,
        template_id: "reboot",
        params: { ...prompt, reboot_options: { auto_reboot: "yes", ...prompt } },
      })),
      endpoints: [],
      settings: "RunNow",
      retry_minutes: "60",
    };
    vi.mocked(client.get).mockResolvedValue(schedule);
    const pinned = await snapshot(client, {
      kind: "automation",
      organizationId: "org-1",
      sourceId: schedule.id,
    });
    const action = {
      id: "reboot-action",
      name: "Ambiguous reboot",
      kind: "automation" as const,
      sourceId: schedule.id,
      organizationId: "org-1",
      definitionHash: pinned.definitionHash,
      allowedGroupNames: ["Workstations"],
      allowedEndpointIds: [],
      maxEndpoints: 1,
      executionWindowMinutes: 30,
      parameters: {},
    };
    const current = store.current();
    const session = await login(url);
    const response = await fetch(`${url}/admin/api/config`, {
      method: "PUT",
      headers: {
        cookie: session.cookie,
        "content-type": "application/json",
        "x-csrf-token": session.csrf,
      },
      body: JSON.stringify({
        revision: current.revision,
        settings: current.settings,
        executionPolicy: { ...current.executionPolicy, actions: [action] },
        patchPolicy: {
          ...current.patchPolicy,
          profiles: [
            {
              id: "profile-1",
              name: "Profile",
              mode: "all",
              organizationId: "org-1",
              allowedGroupNames: ["Workstations"],
              updateSelection: {
                excludeNames: [],
                excludePackageIds: [],
                requireCatalogApproval: false,
                installDelayDays: 0,
              },
              chromeActionId: action.id,
              edgeActionId: action.id,
              rebootActionId: action.id,
              maxEndpoints: 1,
              executionWindowMinutes: 30,
            },
          ],
        },
      }),
    });
    expect(response.status, await response.clone().text()).toBe(409);
    expect(await response.json()).toMatchObject({
      error: expect.stringContaining("one reviewed reboot step"),
    });
    expect(store.current().revision).toBe(current.revision);
  });

  it("enforces the deployment approval ceiling and active-work gate", async () => {
    const blocked = await makeService({ ceiling: "human" });
    const blockedSession = await login(blocked.url);
    const blockedBody = {
      revision: 1,
      executionPolicy: blocked.store.current().executionPolicy,
      patchPolicy: blocked.store.current().patchPolicy,
      settings: { ...blocked.store.current().settings, approvalMode: "agent" },
      currentPassword: "p".repeat(40),
      agentModeAcknowledgement: "ENABLE AGENT MODE",
    };
    const ceiling = await fetch(`${blocked.url}/admin/api/config`, {
      method: "PUT",
      headers: {
        cookie: blockedSession.cookie,
        "content-type": "application/json",
        "x-csrf-token": blockedSession.csrf,
      },
      body: JSON.stringify(blockedBody),
    });
    expect(ceiling.status).toBe(403);

    const active = await makeService({ ceiling: "agent", active: true });
    const activeSession = await login(active.url);
    const activeResponse = await fetch(`${active.url}/admin/api/config`, {
      method: "PUT",
      headers: {
        cookie: activeSession.cookie,
        "content-type": "application/json",
        "x-csrf-token": activeSession.csrf,
      },
      body: JSON.stringify({ ...blockedBody, revision: 1 }),
    });
    expect(activeResponse.status, await activeResponse.clone().text()).toBe(409);

    const pendingReboot = await makeService({ ceiling: "agent", pendingReboot: true });
    const pendingSession = await login(pendingReboot.url);
    const pendingStatus = (await (
      await fetch(`${pendingReboot.url}/admin/api/status`, {
        headers: { cookie: pendingSession.cookie },
      })
    ).json()) as { unresolvedRuns: number };
    expect(pendingStatus.unresolvedRuns).toBe(1);
    const pendingResponse = await fetch(`${pendingReboot.url}/admin/api/config`, {
      method: "PUT",
      headers: {
        cookie: pendingSession.cookie,
        "content-type": "application/json",
        "x-csrf-token": pendingSession.csrf,
      },
      body: JSON.stringify({ ...blockedBody, revision: 1 }),
    });
    expect(pendingResponse.status).toBe(409);
  });
});

describe("admin HTTP configuration schema", () => {
  it("keeps admin disabled by default and requires an isolated credential when enabled", () => {
    const base = { MCP_BEARER_TOKEN: "m".repeat(40) };
    expect(httpSchema.parse(base).ACTION1_ADMIN_ENABLED).toBe("false");
    expect(() => httpSchema.parse({ ...base, ACTION1_ADMIN_ENABLED: "true" })).toThrow();
    expect(
      httpSchema.parse({
        ...base,
        ACTION1_ADMIN_ENABLED: "true",
        ACTION1_ADMIN_CONFIG_DIR: "/var/lib/action1-admin",
        ACTION1_ADMIN_USERNAME: "admin",
        ACTION1_ADMIN_PASSWORD: "p".repeat(40),
      }).ACTION1_ADMIN_USERNAME,
    ).toBe("admin");
    expect(() =>
      httpSchema.parse({
        ...base,
        ACTION1_ADMIN_ENABLED: "true",
        ACTION1_ADMIN_CONFIG_DIR: "/var/lib/action1-admin",
        ACTION1_ADMIN_USERNAME: "admin",
        ACTION1_ADMIN_PASSWORD: "m".repeat(40),
      }),
    ).toThrow("credentials must differ");
    expect(() =>
      httpSchema.parse({
        ...base,
        ACTION1_EXECUTION_ENABLED: "true",
        ACTION1_EXECUTION_APPROVAL_MODE: "agent",
        ACTION1_EXECUTION_POLICY: "/policy.json",
        ACTION1_EXECUTION_STATE_DIR: "/state",
        ACTION1_ADMIN_ENABLED: "true",
        ACTION1_ADMIN_CONFIG_DIR: "/var/lib/action1-admin",
        ACTION1_ADMIN_USERNAME: "admin",
        ACTION1_ADMIN_PASSWORD: "p".repeat(40),
      }),
    ).toThrow("human approval mode");
    expect(
      httpSchema.parse({
        ...base,
        ACTION1_EXECUTION_ENABLED: "true",
        ACTION1_EXECUTION_STATE_DIR: "/state",
        ACTION1_APPROVAL_USERNAME: "approver",
        ACTION1_APPROVAL_PASSWORD: "a".repeat(40),
        ACTION1_ADMIN_ENABLED: "true",
        ACTION1_ADMIN_CONFIG_DIR: "/var/lib/action1-admin",
        ACTION1_ADMIN_USERNAME: "admin",
        ACTION1_ADMIN_PASSWORD: "p".repeat(40),
      }).ACTION1_EXECUTION_POLICY,
    ).toBeUndefined();
  });
});
