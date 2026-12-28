import { describe, expect, it, vi } from "vitest";
import { Action1Client } from "../src/action1/client.js";
import { normalizeV4Read, type ReadApiVersion } from "../src/action1/compatibility.js";
import { normalizeMissingUpdate } from "../src/services/normalize.js";
import { loadConfig } from "../src/config.js";

const env = { ACTION1_CLIENT_ID: "mock", ACTION1_CLIENT_SECRET: "mock" };
const baseUrl = "https://app.example.test/proxy/api/3.0";
const token = () => Response.json({ access_token: "mock", expires_in: 3600 });

function setup(version: ReadApiVersion, maxRpm = 25) {
  let now = Date.parse("2026-12-08T18:00:00.250Z");
  const sleepFn = vi.fn(async (ms: number) => {
    now += ms;
  });
  const fetchFn = vi.fn<typeof fetch>();
  const client = new Action1Client({
    baseUrl,
    clientId: "client",
    clientSecret: "mock",
    maxRpm,
    fetchFn,
    sleepFn,
    nowFn: () => now,
  });
  const reader = client.forReadApi(version);
  const urls = () => fetchFn.mock.calls.map(([url]) => new URL(String(url)));
  const paths = () => urls().map((url) => url.pathname);
  return { fetchFn, sleepFn, client, reader, urls, paths };
}

describe("MCP read API selection", () => {
  it("defaults to v3, validates overrides and never treats a v4 base as an operational URL", async () => {
    expect(loadConfig(env).ACTION1_READ_API_VERSION).toBe("3.0");
    for (const version of ["auto", "4.0", "3.0"]) {
      expect(
        loadConfig({ ...env, ACTION1_READ_API_VERSION: version, ACTION1_BASE_URL: baseUrl })
          .ACTION1_READ_API_VERSION,
      ).toBe(version);
    }
    expect(() => loadConfig({ ...env, ACTION1_READ_API_VERSION: "latest" })).toThrow(
      "ACTION1_READ_API_VERSION",
    );
    expect(() =>
      loadConfig({ ...env, ACTION1_BASE_URL: "https://app.example.test/api/4.0" }),
    ).toThrow("ACTION1_BASE_URL");
    expect(() =>
      loadConfig({
        ...env,
        ACTION1_READ_API_VERSION: "auto",
        ACTION1_BASE_URL: "https://app.example.test/",
      }),
    ).toThrow("ACTION1_BASE_URL");
    const { reader, fetchFn, paths } = setup("3.0");
    fetchFn.mockResolvedValueOnce(token()).mockResolvedValueOnce(Response.json({}));
    await reader.get("/organizations");
    expect(paths()).toEqual(["/proxy/api/3.0/oauth2/token", "/proxy/api/3.0/organizations"]);
  });

  it.each([
    [{ etp_enabled: "yes" }, "4.0"],
    [{ etp_enabled: "no" }, "3.0"],
    [{ type: "Enterprise", id: "test", etp_enabled: null }, "3.0"],
    [{ type: "Enterprise", id: "test" }, "3.0"],
    [null, "3.0"],
  ] as const)("selects once for concurrent reads using %j", async (enterprise, version) => {
    const { reader, fetchFn, paths } = setup("auto");
    fetchFn
      .mockResolvedValueOnce(token())
      .mockResolvedValueOnce(
        enterprise ? Response.json(enterprise) : new Response(null, { status: 404 }),
      )
      .mockImplementation(async () => Response.json({}));
    await Promise.all([reader.get("me"), reader.get("organizations")]);
    await reader.get("me");
    expect(paths().slice(0, 2)).toEqual([
      "/proxy/api/3.0/oauth2/token",
      "/proxy/api/4.0/enterprise",
    ]);
    expect(fetchFn.mock.calls[1]?.[1]).toMatchObject({
      method: "GET",
      headers: { authorization: "Bearer mock" },
    });
    expect(paths().slice(2)).toEqual(
      ["me", "organizations", "me"].map((path) => "/proxy/api/" + version + "/" + path),
    );
  });

  it.each([200, 201, 401, 403, 503])(
    "never guesses a version after a failed enterprise probe (%s)",
    async (status) => {
      const { reader, fetchFn, paths } = setup("auto");
      fetchFn
        .mockResolvedValueOnce(token())
        .mockResolvedValueOnce(
          Response.json(
            { type: "Enterprise", id: "id", etp_enabled: "private-invalid" },
            { status },
          ),
        );
      if (status === 401) fetchFn.mockResolvedValueOnce(token());
      fetchFn
        .mockResolvedValueOnce(Response.json({ etp_enabled: "yes" }))
        .mockResolvedValueOnce(Response.json({}));
      await expect(reader.get("me")).rejects.toThrow("version discovery failed");
      expect(paths()).toHaveLength(2);
      await reader.get("me");
      expect(paths().slice(2)).toEqual([
        ...(status === 401 ? ["/proxy/api/3.0/oauth2/token"] : []),
        "/proxy/api/4.0/enterprise",
        "/proxy/api/4.0/me",
      ]);
    },
  );

  it("never interprets OAuth failure as a legacy enterprise", async () => {
    const { reader, fetchFn } = setup("auto");
    fetchFn.mockResolvedValueOnce(new Response(null, { status: 404 }));
    await expect(reader.get("organizations")).rejects.toMatchObject({
      code: "ACTION1_AUTH_FAILED",
      status: 404,
    });
    expect(fetchFn).toHaveBeenCalledTimes(1);
  });

  it("never probes with malformed credentials or out-of-base requests", async () => {
    const { reader, fetchFn } = setup("auto");
    await expect(reader.get("https://other.test/api/3.0/me")).rejects.toThrow("outside");
    expect(fetchFn).not.toHaveBeenCalled();
    fetchFn.mockResolvedValueOnce(Response.json({}));
    await expect(reader.get("me")).rejects.toMatchObject({ code: "ACTION1_AUTH_FAILED" });
    expect(fetchFn).toHaveBeenCalledTimes(1);
  });

  it("shares rate limits and OAuth without changing operational reads or submission paths", async () => {
    const { reader, client, fetchFn, sleepFn, paths } = setup("4.0", 2);
    fetchFn.mockResolvedValueOnce(token()).mockImplementation(async () => Response.json({}));
    await reader.get("me");
    await client.get("me");
    await client.applyAutomation("org", {});
    await expect(reader.applyAutomation("org", {})).rejects.toThrow("cannot submit");
    expect(paths()).toEqual([
      "/proxy/api/3.0/oauth2/token",
      "/proxy/api/4.0/me",
      "/proxy/api/3.0/me",
      "/proxy/api/3.0/automations/instances/org",
    ]);
    expect(fetchFn.mock.calls[3]?.[1]?.method).toBe("POST");
    expect(sleepFn).toHaveBeenCalledExactlyOnceWith(60_001);
  });
});

describe("v4 evidence compatibility", () => {
  it("checks nested package organization identity before projecting the row", () => {
    const pkg = (org: string) => ({
      id: "app",
      versions: [{ id: "v1", configuration: { organization_id: org, version: "1" } }],
    });
    expect(() => normalizeV4Read("/software-repository/org/app", pkg("other"))).toThrow(
      "conflicting",
    );
    expect(() => normalizeV4Read("/updates/org", { items: [pkg("other")] })).toThrow("conflicting");
    expect(normalizeV4Read("/software-repository/org/app", pkg("all"))).toMatchObject({
      versions: [{ id: "v1", version: "1" }],
    });
  });
  const schedule = {
    id: "weekly",
    configuration: { id: "weekly", organization_id: "org", name: "Weekly", actions: [] },
    status: { last_run: "2026-12-08_12-10-00", next_run: null },
    endpoints: [{ id: "device" }],
  };
  it("projects schedules and retains caller filters across aliased and versioned pages", async () => {
    const { reader, fetchFn, urls } = setup("4.0");
    fetchFn
      .mockResolvedValueOnce(token())
      .mockResolvedValueOnce(
        Response.json({
          items: [schedule],
          total_items: "3",
          next_page: "/API/automations/schedules/org?from=1&fields=unsafe",
        }),
      )
      .mockResolvedValueOnce(
        Response.json({ items: [schedule], total_items: "3", from: "1", limit: "1" }),
      )
      .mockResolvedValueOnce(
        Response.json({
          items: [schedule],
          total_items: "3",
          from: "2",
          limit: "1",
          next_page: "",
        }),
      );
    const result = await reader.getAllPages("automations/schedules/org", {
      limit: 1,
      filter: "daily",
    });
    expect(result).toHaveLength(3);
    expect(result[0]).toMatchObject({
      id: "weekly",
      name: "Weekly",
      last_run: schedule.status.last_run,
      next_run: null,
      endpoints: schedule.endpoints,
    });
    for (const [offset, url] of urls().slice(1).entries()) {
      expect(url.pathname).toBe("/proxy/api/4.0/automations/schedules/org");
      expect(Object.fromEntries(url.searchParams)).toMatchObject({
        from: String(offset),
        fields: "configuration,endpoints,status",
        filter: "daily",
      });
    }
    expect(
      reader.pageOffset("updates/org", "https://app.example.test/proxy/api/4.0/updates/org?from=1"),
    ).toBe(1);
    for (const link of [
      "https://other.test/proxy/api/4.0/updates/org?from=1",
      "/proxy/api/3.0/updates/org?from=1",
      "/API/updates/other?from=1",
      "?from=1&from=2",
    ]) {
      expect(() => reader.pageOffset("updates/org", link)).toThrow("page link");
    }
  });

  it("normalizes nested and flat app versions, preserving the version identity", async () => {
    const { reader, fetchFn } = setup("4.0");
    const version = {
      id: "v1",
      configuration: {
        id: "v1",
        package_id: "app",
        version: "10.2",
        release_date: "2026-11-01",
        allow_x86_x64_on_arm: true,
      },
      security_severity: "None",
    };
    const item = { id: "app", name: "Browser", versions: [version] };
    const os = { id: "os", versions: [{ id: "v2", version: "Latest" }] };
    fetchFn
      .mockResolvedValueOnce(token())
      .mockResolvedValueOnce(Response.json({ items: [item, os] }));
    const page = await reader.getAllPages("endpoints/managed/org/device/missing-updates");
    expect(normalizeMissingUpdate(page[0])).toMatchObject({
      id: "app",
      versionId: "v1",
      version: "10.2",
      releaseDate: "2026-11-01",
      securitySeverity: "Unspecified",
    });
    expect(normalizeMissingUpdate(page[1])).toMatchObject({
      id: "os",
      versionId: "v2",
      version: "Latest",
    });
    expect(normalizeV4Read("/software-repository/org/app/versions/v1", version)).toMatchObject({
      id: "v1",
      version: "10.2",
      allow_x86_x64_on_arm: "yes",
    });
    expect(normalizeV4Read("/software-repository/org/app", item)).toMatchObject({
      versions: [{ id: "v1", version: "10.2" }],
    });
    expect(normalizeV4Read("/updates/org", { items: [item] })).toMatchObject({
      items: [{ versions: [{ id: "v1", version: "10.2" }] }],
    });
  });

  it("leaves report cells and instance result details untouched", () => {
    const cells = { items: [{ configuration: "ordinary", status: { name: "ordinary" } }] };
    for (const route of [
      "/reportdata/org/report/data",
      "/automations/instances/org/id/endpoint-results",
    ])
      expect(normalizeV4Read(route, cells)).toBe(cells);
    for (const row of [{ name: "Task" }, { configuration: { id: "id", name: "Task" } }])
      expect(
        normalizeV4Read("/automations/instances/org/id", { id: "id", status: "Running", ...row }),
      ).toMatchObject({ id: "id", name: "Task", status: "Running" });
  });

  it.each([
    { configuration: "private" },
    { name: "private" },
    { configuration: { id: "private" } },
    { configuration: { organization_id: "private" } },
    { configuration: { name: 123 } },
    { status: "private" },
  ])("rejects conflicting or invalid schedule evidence without echoing values", (fields) => {
    expect(() =>
      normalizeV4Read("/automations/schedules/org/weekly", { ...schedule, ...fields }),
    ).toThrow("Invalid or conflicting Action1 read evidence");
  });
  it.each([
    { id: "private" },
    { package_id: "private" },
    { version: "private" },
    { release_date: 123 },
  ])("rejects conflicting or invalid version evidence", (configuration) => {
    expect(() =>
      normalizeMissingUpdate({ id: "app", versions: [{ id: "v1", version: "10", configuration }] }),
    ).toThrow("Invalid or conflicting Action1 read evidence");
  });
});

describe("Retry-After handling", () => {
  const limited = (header: string) =>
    new Response(null, { status: 429, headers: { "Retry-After": header } });
  it.each([
    ["7", 7000],
    ["Tue, 08 Dec 2026 18:00:08 GMT", 8000],
    ["Mon, 07 Dec 2026 18:00:07 GMT", 1000],
    ["invalid", 1000],
  ] as const)("waits for %s before retrying a read", async (header, ms) => {
    const { reader, fetchFn, sleepFn } = setup("4.0");
    fetchFn
      .mockResolvedValueOnce(token())
      .mockResolvedValueOnce(limited(header))
      .mockResolvedValueOnce(Response.json({}));
    await reader.get("me");
    expect(sleepFn).toHaveBeenCalledExactlyOnceWith(ms);
  });
  it.each(["token", "read", "probe"])(
    "returns long %s backoffs without retrying",
    async (operation) => {
      const { reader, fetchFn, sleepFn } = setup(operation === "probe" ? "auto" : "4.0");
      if (operation !== "token") fetchFn.mockResolvedValueOnce(token());
      fetchFn.mockResolvedValueOnce(limited("900"));
      await expect(reader.get("me")).rejects.toMatchObject({
        code: "ACTION1_RATE_LIMITED",
        status: 429,
        retryable: true,
        retryAfterSeconds: 900,
      });
      expect(sleepFn).not.toHaveBeenCalled();
      expect(fetchFn).toHaveBeenCalledTimes(operation === "token" ? 1 : 2);
    },
  );
  it("surfaces the last Retry-After value after exhausting retries", async () => {
    const { reader, fetchFn, sleepFn } = setup("3.0");
    fetchFn
      .mockResolvedValueOnce(token())
      .mockResolvedValueOnce(limited("2"))
      .mockResolvedValueOnce(limited("12"));
    await expect(reader.get("me")).rejects.toMatchObject({ retryAfterSeconds: 12 });
    expect(sleepFn).toHaveBeenCalledExactlyOnceWith(2000);
  });
});
