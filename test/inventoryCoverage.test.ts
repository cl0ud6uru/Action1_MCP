import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { afterEach, expect, it, vi } from "vitest";
import { Action1Api } from "../src/action1/api.js";
import { Action1Client } from "../src/action1/client.js";
import { Logger } from "../src/logger.js";
import { registerAction1Tools } from "../src/tools/registerTools.js";

const resources: (Client | McpServer)[] = [];
afterEach(async () => {
  await Promise.all(resources.splice(0).map((resource) => resource.close()));
});

async function connect(read: (url: URL) => unknown) {
  const fetchFn = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input));
    if (url.pathname.endsWith("/oauth2/token"))
      return Response.json({ access_token: "fixture", expires_in: 3600 });
    if (init?.method !== "GET") throw new Error("Unexpected mutation");
    const response = read(url);
    return response instanceof Response ? response : Response.json(response);
  });
  const transport = new Action1Client({
    baseUrl: "https://example.test/api/3.0",
    clientId: "fixture",
    clientSecret: "fixture",
    maxRpm: 25,
    fetchFn,
  }).forReadApi("3.0");
  const server = new McpServer({ name: "test", version: "1" });
  registerAction1Tools(
    server,
    new Action1Api(transport),
    { organizationId: "org" },
    new Logger("error"),
  );
  const client = new Client({ name: "test", version: "1" });
  resources.push(client, server);
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([client.connect(a), server.connect(b)]);
  return {
    fetchFn,
    client,
    async call(name: string, args: Record<string, unknown> = {}) {
      const result = await client.callTool({ name, arguments: args });
      return JSON.parse((result.content as { text: string }[])[0]!.text);
    },
  };
}

const risk = "action1_summarize_patch_risk";

it("continues the text summary at the first row that was not shown", async () => {
  const { call } = await connect(() => ({
    items: Array.from({ length: 52 }, (_, i) => endpoint(i)),
    total_items: 52,
  }));
  const name = "action1_search_endpoints";
  const first = await call(name, { limit: 100 });
  expect(first.data.pagination).toMatchObject({ limit: 25, hasMore: true, nextOffset: 25 });
  const next = await call(name, { limit: 100, offset: first.data.pagination.nextOffset });
  expect(next.data.endpoints[0].id).toBe("ep-25");
  expect(next.data.pagination.nextOffset).toBe(50);
  const full = await call(name, { limit: 100, responseMode: "full" });
  expect(full.data.endpoints).toHaveLength(52);
  expect(full.data.pagination.nextOffset).toBeNull();
});

it("never marks a truncated missing-update summary as complete", async () => {
  const { call } = await connect((url) =>
    url.pathname.endsWith("/missing-updates")
      ? {
          items: Array.from({ length: 26 }, (_, i) => ({ id: "update-" + i, name: "App" })),
          total_items: 26,
        }
      : { items: [endpoint(1)], total_items: 1 },
  );
  const result = await call("action1_get_endpoint_missing_updates", {
    endpointIdOrName: "ep-1",
    limit: 50,
  });
  expect(result.data).toMatchObject({
    complete: false,
    modelRowsTruncated: true,
    nextAction: { instruction: expect.stringContaining("responseMode='full'") },
  });
});

const auditWindow = {
  startedAfter: "2026-05-18T00:00:00Z",
  startedBefore: "2026-05-19T00:00:00Z",
};

it("advances by actual audit rows, filters locally and withholds raw audit payloads", async () => {
  const requests: number[] = [];
  const { call } = await connect((url) => {
    const from = Number(url.searchParams.get("from"));
    requests.push(from);
    return {
      from,
      limit: 1,
      total_items: "2",
      events: [
        {
          timestamp: "2026-05-18_10-15-00",
          event: from === 1 ? "POST" : "GET",
          user_name: "test-user",
          details: { name: "Deploy Updates", secret: "hidden" },
          arbitrary: "hidden",
        },
      ],
    };
  });
  const result = await call("action1_search_audit_trail", { ...auditWindow, search: "deploy" });
  expect(requests).toEqual([0, 1]);
  expect(result.data).toMatchObject({
    events: [{ user: "test-user", event: "POST" }],
    scanned: 2,
    complete: true,
  });
  expect(JSON.stringify(result)).not.toMatch(/hidden|arbitrary|"raw"/);
});

it("keeps bounded and invalid audit evidence visibly incomplete", async () => {
  const { call } = await connect(() => ({
    total_items: 101,
    items: Array.from({ length: 100 }, (_, i) => ({
      event: "GET",
      timestamp: i ? "2026-05-18_10-15-00" : "unknown",
    })),
  }));
  const result = await call("action1_search_audit_trail", { ...auditWindow, maxScan: 100 });
  expect(result.data).toMatchObject({ events: [], scanned: 100, complete: false });
  expect(result.warnings).toEqual([
    expect.stringContaining("invalid timestamp"),
    expect.stringContaining("scan limit"),
  ]);
});

it("finds a runner beyond the first history row from a partial audit identity", async () => {
  const run = {
    start_time: "2026-05-18_10-15-00",
    status: "Success",
    name: "Deploy Updates",
    id: "run-1",
    schedule_id: "schedule-1",
    endpoint_names: ["PC-1"],
  };
  const audit = {
    timestamp: run.start_time,
    user: "candidate",
    event: "POST",
    details: { name: run.name },
  };
  const { call } = await connect((url) => {
    if (url.pathname.endsWith("/instances/org"))
      return {
        items: [{ ...run, id: "run-2", name: "Unrelated" }, run],
        total_items: 2,
      };
    return {
      items: [
        { ...audit, user: "other", organization_id: "different" },
        { ...audit, user: "unrelated", details: { run: "run-10" } },
        audit,
      ],
      total_items: 3,
    };
  });
  const result = await call("action1_find_automation_runner", {
    automationName: run.name,
    approximateStartedAt: run.start_time,
    limitCandidates: 1,
  });
  expect(result.data.matches).toMatchObject([
    {
      automation: { runId: run.id },
      runner: { type: "user", name: "candidate" },
    },
  ]);
  expect(result.data.matches[0].evidence).toHaveLength(2);
});

function endpoint(id: number, critical = false) {
  return {
    id: "ep-" + id,
    name: "PC-" + id,
    status: critical ? "Disconnected" : "Connected",
    last_seen: critical ? "2020-01-01_00-00-00" : new Date().toISOString(),
    missing_updates: { critical: critical ? 1 : 0, other: 0 },
  };
}

it("includes a critical device on page two across all inventory reports and shares the cached scan", async () => {
  const rows = Array.from({ length: 501 }, (_, i) => endpoint(i + 1, i === 500));
  const { call, fetchFn } = await connect((url) => {
    expect(url.searchParams.get("fields")).toBe("*");
    const from = Number(url.searchParams.get("from"));
    return {
      from,
      items: rows.slice(from, from + 500),
      total_items: "501",
      next_page: from === 0 ? "/API/endpoints/managed/org?from=500&fields=ignored" : null,
    };
  });
  const result = await call(risk, { includeEndpoints: true });
  expect(result).toMatchObject({
    ok: true,
    warnings: [],
    data: {
      coverage: { complete: true, observedEndpointCount: 501, reportedEndpointCount: 501 },
      nextCursor: null,
      summary: {
        totalEndpoints: 501,
        endpointsMissingCriticalUpdates: 1,
        offlineEndpoints: 1,
        highestRiskEndpoints: [{ id: "ep-501" }],
      },
    },
  });
  for (const name of [
    "action1_list_devices_missing_critical_updates",
    "action1_list_stale_or_disconnected_endpoints",
    "action1_search_endpoints",
  ]) {
    const response = await call(name, {
      limit: 1,
      ...(name === "action1_search_endpoints" ? { query: "PC-501" } : {}),
    });
    expect(response.data).toMatchObject({
      endpoints: [{ id: "ep-501" }],
      pagination: { totalMatches: 1, hasMore: false },
      coverage: { complete: true },
    });
  }
  expect(fetchFn).toHaveBeenCalledTimes(3);
});

it("preserves lower bounds on page failure and binds the retry cursor to the organization and tool", async () => {
  let failed = false;
  const { call, fetchFn } = await connect((url) => {
    const from = Number(url.searchParams.get("from"));
    if (from && !failed) {
      failed = true;
      return Response.json({ error: "private diagnostic" }, { status: 503 });
    }
    return { items: [endpoint(from, from === 1)], from, limit: "1", total_items: "2" };
  });
  const failedResult = await call(risk);
  expect(failedResult).toMatchObject({
    ok: true,
    data: {
      coverage: { complete: false, observedEndpointCount: 1 },
      summary: {
        totalEndpoints: null,
        endpointsMissingCriticalUpdates: null,
        observed: { endpointsMissingCriticalUpdates: 0 },
      },
    },
  });
  expect(failedResult.warnings[0]).toContain("incomplete");
  expect(JSON.stringify(failedResult)).not.toContain("private diagnostic");
  const cursor = failedResult.data.nextCursor;
  expect(typeof cursor).toBe("string");
  for (const args of [{ cursor, organizationId: "org-2" }, { cursor: cursor + "X" }]) {
    expect((await call(risk, args)).ok).toBe(false);
  }
  expect((await call("action1_search_endpoints", { cursor })).ok).toBe(false);
  expect(fetchFn).toHaveBeenCalledTimes(3);
  expect((await call(risk, { cursor })).data).toMatchObject({
    nextCursor: null,
    coverage: { complete: false, inventoryOffset: 1 },
    summary: { observed: { endpointsMissingCriticalUpdates: 1 } },
  });
  expect((await call(risk)).data.summary.endpointsMissingCriticalUpdates).toBe(1);
});

it.each([
  { from: 1, items: [endpoint(0)], total_items: 2 },
  { from: 1, items: [], total_items: 2 },
  { from: 1, items: [endpoint(1)], total_items: 3 },
  { from: 0, items: [endpoint(1)], total_items: 2 },
  { from: 1, items: [{ ...endpoint(1), organization_id: "different" }], total_items: 2 },
])(
  "does not count duplicate, empty, changing, repeated or mismatched pages as complete",
  async (bad) => {
    const { call } = await connect((url) =>
      url.searchParams.get("from") === "0"
        ? { from: 0, items: [endpoint(0)], total_items: 2 }
        : bad,
    );
    expect((await call(risk)).data).toMatchObject({
      coverage: { complete: false, observedEndpointCount: 1 },
      summary: { totalEndpoints: null },
    });
  },
);

it("rejects cross-resource continuation links before making any further read", async () => {
  const { call, fetchFn } = await connect(() => ({
    items: [endpoint(1)],
    next_page: "https://example.test/api/3.0/users?from=1",
  }));
  expect((await call(risk)).ok).toBe(false);
  expect(fetchFn).toHaveBeenCalledTimes(2);
});

it("keeps missing endpoint signals distinct from explicit zeros", async () => {
  const { call } = await connect(() => ({
    items: [{ id: "pc", name: "PC", status: "Connected" }],
    total_items: 1,
  }));
  expect((await call(risk)).data.summary).toMatchObject({
    totalEndpoints: 1,
    offlineEndpoints: 0,
    endpointsMissingCriticalUpdates: null,
    unknown: { missingCriticalUpdates: 1 },
  });
});

it("does not count unconfirmed connections as online or an invalid check-in as stale", async () => {
  const { call } = await connect(() => ({
    items: [
      { ...endpoint(1, true), status: "Pending", last_seen: new Date().toISOString() },
      { ...endpoint(2, true), status: "Connected", last_seen: "N/A" },
      { ...endpoint(3, true), last_seen: undefined },
    ],
    total_items: 3,
  }));
  const online = await call("action1_list_devices_missing_critical_updates", {
    includeOffline: false,
  });
  expect(online.data).toMatchObject({
    endpoints: [{ id: "ep-2" }],
    coverage: { complete: false, unknownCount: 1 },
    pagination: { totalMatches: null, observedMatches: 1 },
  });
  const stale = await call("action1_list_stale_or_disconnected_endpoints");
  expect(stale.data).toMatchObject({
    endpoints: [{ id: "ep-3" }],
    coverage: { complete: false, unknownCount: 2 },
    pagination: { totalMatches: null, observedMatches: 1 },
  });
});

it("flags partial update details in the group report before severity filtering", async () => {
  const { call } = await connect((url) =>
    url.pathname.endsWith("/missing-updates")
      ? {
          items: [
            { id: "app", name: "App", versions: [{ id: "v1", security_severity: "Important" }] },
          ],
          total_items: 2,
        }
      : { items: [{ ...endpoint(1, true), group_membership: ["Lab"] }], total_items: 1 },
  );
  const report = await call("action1_report_group_critical_updates", {
    groupName: "Lab",
    missingUpdateLimitPerEndpoint: 1,
    includeAutomationHistory: false,
  });
  expect(report.data).toMatchObject({
    summary: { endpointsMissingCriticalUpdates: 1 },
    endpoints: [{ updatesComplete: false, matchingUpdates: 0 }],
  });
  expect(report.warnings).toContainEqual(expect.stringContaining("Only part of the update list"));
});

it("reads empty native groups and pages verified membership via exact IDs", async () => {
  const { call } = await connect((url) => {
    if (url.pathname.endsWith("/contents")) return { items: [], total_items: 0 };
    if (url.pathname.endsWith("/empty")) return { id: "empty", name: "Lab" };
    return { items: [{ id: "empty", name: "Lab" }], total_items: 1 };
  });
  expect((await call("action1_list_endpoint_groups")).data.groups).toEqual([
    { id: "empty", name: "Lab" },
  ]);
  expect((await call("action1_list_groups")).data.groups).toEqual(["Lab"]);
  expect((await call("action1_list_group_members", { groupId: "empty" })).data).toMatchObject({
    group: { id: "empty", name: "Lab" },
    members: [],
    complete: true,
    totalItems: 0,
  });
});

it("does not turn a short page with a lower-bound total into an exact count", async () => {
  const { call } = await connect((url) =>
    url.searchParams.get("from") === "0"
      ? { items: [endpoint(0)], total_items: "1+" }
      : { items: [endpoint(1, true)], total_items: 2 },
  );
  expect((await call(risk)).data.summary).toMatchObject({
    totalEndpoints: 2,
    endpointsMissingCriticalUpdates: 1,
  });
});

it.each([{ items: [] }, { items: [endpoint(1)] }, { items: [endpoint(1)], total_items: 2 }])(
  "keeps a scan partial when the next page ends below an earlier minimum",
  async (tail) => {
    const { call, fetchFn } = await connect((url) =>
      url.searchParams.get("from") === "0"
        ? { items: [endpoint(0, true)], total_items: "3+" }
        : tail,
    );
    expect(await call(risk)).toMatchObject({
      warnings: [expect.stringContaining("incomplete")],
      data: {
        coverage: { complete: false, observedEndpointCount: 1, reportedEndpointCount: null },
        summary: { totalEndpoints: null, observed: { endpointsMissingCriticalUpdates: 1 } },
        nextCursor: expect.any(String),
      },
    });
    expect(fetchFn).toHaveBeenCalledTimes(3);
  },
);

it("retains the largest minimum across intervening pages", async () => {
  const pages = [
    { items: [endpoint(0)], total_items: "4+" },
    { items: [endpoint(1)], total_items: "2+" },
    { items: [endpoint(2)], total_items: 3 },
  ];
  const { call } = await connect(() => pages.shift());
  expect((await call(risk)).data).toMatchObject({
    coverage: { complete: false, observedEndpointCount: 2, reportedEndpointCount: null },
    summary: { totalEndpoints: null },
  });
});

it("rejects a later minimum above an earlier exact total", async () => {
  const pages = [
    { items: [endpoint(0)], total_items: 3 },
    { items: [endpoint(1)], total_items: "4+" },
    { items: [endpoint(2)], total_items: 3 },
  ];
  const { call, fetchFn } = await connect(() => pages.shift());
  expect((await call(risk)).data).toMatchObject({
    coverage: { complete: false, observedEndpointCount: 1, reportedEndpointCount: null },
    summary: { totalEndpoints: null },
  });
  expect(fetchFn).toHaveBeenCalledTimes(3);
});

it("accepts an undeclared final count when the observed rows satisfy the minimum", async () => {
  const pages = [
    { items: [endpoint(0)], total_items: "2+" },
    { items: [endpoint(1), endpoint(2, true)] },
  ];
  const { call } = await connect(() => pages.shift());
  expect((await call(risk)).data).toMatchObject({
    coverage: { complete: true, observedEndpointCount: 3, reportedEndpointCount: null },
    summary: { totalEndpoints: 3, endpointsMissingCriticalUpdates: 1 },
  });
});

it.each(["-1", "Infinity", 0, 2.5])(
  "keeps invalid or conflicting critical count %s unknown",
  async (count) => {
    const { call } = await connect(() => ({
      items: [{ ...endpoint(1, true), missing_critical_updates: count }],
      total_items: 1,
    }));
    const summary = await call(risk);
    expect(summary.data.summary.endpointsMissingCriticalUpdates).toBeNull();
    const list = await call("action1_list_devices_missing_critical_updates");
    expect(list.data).toMatchObject({
      coverage: { complete: false, unknownCount: 1 },
      pagination: { totalMatches: null },
    });
    expect(list.warnings).toHaveLength(1);
  },
);

it("shows the reported IP in search and patch status and bypasses cached inventory for IP lookup", async () => {
  const cached = { ...endpoint(1), address: "192.0.2.10" };
  const fresh = { ...endpoint(1), address: "192.0.2.20", last_seen: "2026-12-22_10-00-00" };
  const { client, call, fetchFn } = await connect((url) => {
    expect(url.searchParams.get("fields")).toBe("*");
    if (url.pathname === "/api/3.0/endpoints/managed/org")
      return { items: [cached], total_items: 1 };
    expect(url.pathname).toBe("/api/3.0/endpoints/managed/org/ep-1");
    return fresh;
  });
  for (const responseMode of ["summary", "full"]) {
    const search = await client.callTool({
      name: "action1_search_endpoints",
      arguments: { query: cached.name, responseMode },
    });
    const expected = { data: { endpoints: [{ id: cached.id, ipAddress: cached.address }] } };
    expect(search.structuredContent).toMatchObject(expected);
    expect(JSON.parse((search.content as { text: string }[])[0]!.text)).toMatchObject(expected);
  }
  const status = await call("action1_get_endpoint_patch_status", { endpointIdOrName: cached.id });
  expect(status.data.endpoint.ipAddress).toBe(cached.address);
  const result = await call("action1_get_endpoint_ip", { endpointId: cached.id });
  expect(result).toMatchObject({
    ok: true,
    data: {
      organizationId: "org",
      endpointId: fresh.id,
      name: fresh.name,
      status: fresh.status,
      ipAddress: fresh.address,
      lastSeen: fresh.last_seen,
      retrievedAt: expect.any(String),
      sourceFreshness: "unknown",
    },
  });
  expect(fetchFn).toHaveBeenCalledTimes(3);
});

it("warns on an offline address and never reuses it when Action1 omits the address", async () => {
  const offline = { ...endpoint(1, true), address: "192.0.2.8" };
  const rows = [offline, { ...endpoint(1), last_seen: undefined }];
  const { call } = await connect(() => rows.shift());
  const lookup = () => call("action1_get_endpoint_ip", { endpointId: offline.id });
  const previous = await lookup();
  expect(previous.data).toMatchObject({ ipAddress: offline.address, lastSeen: offline.last_seen });
  expect(previous.warnings).toContainEqual(expect.stringMatching(/last known/i));
  const missing = await lookup();
  expect(missing.data).toMatchObject({ ipAddress: null, lastSeen: null });
  expect(missing.warnings).toContainEqual(expect.stringMatching(/no usable IPv4/i));
});

it.each([
  { id: "ep-2" },
  { endpoint_id: "ep-2" },
  { device_id: "ep-2" },
  { organization_id: "other" },
  { ok: false },
])("rejects an IP from a different endpoint or organization (%j)", async (mismatch) => {
  const { call } = await connect(() => ({ ...endpoint(1), address: "192.0.2.12", ...mismatch }));
  const result = await call("action1_get_endpoint_ip", { endpointId: "ep-1" });
  expect(result.ok).toBe(false);
  expect(JSON.stringify(result)).not.toContain("192.0.2.12");
});

it("refuses installed software attributed to another endpoint", async () => {
  const { call } = await connect(() => ({
    items: [{ endpoint_id: "ep-2", fields: { Name: "Other software" } }],
    total_items: 1,
  }));
  const result = await call("action1_get_endpoint_installed_software", { endpointId: "ep-1" });
  expect(result.ok).toBe(false);
  expect(JSON.stringify(result)).not.toContain("Other software");
});

it("excludes same-named AD groups and reports failed member lookups as incomplete", async () => {
  const { call } = await connect((url) => {
    if (url.pathname.endsWith("/ep-2/missing-updates"))
      return Response.json({ error: "private diagnostic" }, { status: 503 });
    return {
      items: [
        { ...endpoint(1, true), AD_security_groups: ["Lab"], group_membership: ["Other"] },
        { ...endpoint(2, true), group_membership: ["Lab"] },
      ],
      total_items: 2,
    };
  });
  const result = await call("action1_search_updates_across_group", {
    groupName: "Lab",
    updateQuery: "App",
  });
  expect(result.data.summary).toMatchObject({
    groupEndpointsTotal: 1,
    groupEndpointsScanned: 0,
    failedEndpointLookups: 1,
    missingUpdatesMayBeTruncated: true,
  });
  expect(result.warnings).toEqual([expect.stringContaining("PC-2")]);
  expect(JSON.stringify(result)).not.toContain("private diagnostic");
});

it("looks up the exact endpoint beyond a bounded window and checks its returned ID", async () => {
  const { call } = await connect((url) => {
    if (url.pathname.endsWith("/ep-42") || url.pathname.endsWith("/ep-43"))
      return endpoint(42, true);
    const from = Number(url.searchParams.get("from"));
    return { items: [endpoint(from)], from, limit: 1, total_items: 45 };
  });
  const first = await call("action1_search_endpoints");
  expect(first.data.coverage).toMatchObject({ complete: false, observedEndpointCount: 20 });
  expect(first.data.nextCursor).toBeTruthy();
  const status = "action1_get_endpoint_patch_status";
  expect((await call(status, { endpointIdOrName: "ep-42" })).data.risk).toBe("high");
  expect((await call(status, { endpointIdOrName: "ep-43" })).ok).toBe(false);
});

it("keeps exact package/version IDs across an empty filtered page and checks the next request scope", async () => {
  const { call } = await connect((url) => {
    const from = Number(url.searchParams.get("from"));
    const row = {
      id: "package-1",
      name: "App",
      versions: [
        {
          id: "v-" + from,
          configuration: { version: "2.1", release_date: "2026-12-20" },
          security_CVE: "CVE-2026-1234",
          security_severity: from ? "Critical" : "Important",
        },
      ],
    };
    return { items: [row], from, limit: 1, total_items: 2 };
  });
  const name = "action1_list_available_updates";
  const first = await call(name, { minSeverity: "Critical" });
  expect(first.data).toMatchObject({ complete: false, totalReturned: 0, updates: [] });
  const cursor = first.data.nextCursor;
  expect((await call(name, { cursor, minSeverity: "All" })).ok).toBe(false);
  const next = await call(name, { cursor, minSeverity: "Critical" });
  expect(next.data).toMatchObject({
    nextCursor: null,
    updates: [
      {
        id: "package-1",
        versionId: "v-1",
        version: "2.1",
        releaseDate: "2026-12-20",
        securityCves: ["CVE-2026-1234"],
      },
    ],
  });
});

it("never classifies explicit declines, ambiguous approvals or Not approved as Approved", async () => {
  const approved = { organization_id: "org", status: "Approved" };
  const versions = [
    { approval_status: "Not approved" },
    {
      approval_status: "Approved",
      scoped_approvals: [approved, { type: "Enterprise", status: "Declined" }],
    },
    { approval_status: "Approved", scoped_approvals: [approved, approved] },
    { approval_status: "New", scoped_approvals: [approved] },
  ];
  const { call } = await connect(() => ({
    items: versions.map((version, index) => ({
      id: "app-" + index,
      name: "App",
      versions: [version],
    })),
    total_items: versions.length,
  }));
  const result = await call("action1_list_available_updates", { approvalStatus: "approved" });
  expect(result.data.updates).toMatchObject([{ id: "app-3" }]);
});

it.each([
  { scope: { organization_id: "other" } },
  { organization_ids: ["org", "other"] },
  { versions: [{ scope: { organization_id: "other" } }] },
  { versions: [{ configuration: { organization_ids: ["other"] } }] },
])("rejects out-of-scope update data", async (mismatch) => {
  const { call } = await connect(() => ({
    items: [{ id: "private-id", name: "private-name", ...mismatch }],
    total_items: 1,
  }));
  const result = await call("action1_list_available_updates");
  expect(result.ok).toBe(false);
  expect(JSON.stringify(result)).not.toContain("private-");
});

it("publishes read-only discovery for all new workflows without a tenant connection", async () => {
  const { client, fetchFn } = await connect(() => {
    throw new Error("Unexpected connection");
  });
  const tools = (await client.listTools()).tools;
  for (const suffix of [
    "get_endpoint_ip",
    "list_endpoint_groups",
    "list_group_members",
    "get_update_impact",
    "get_patch_readiness",
    "list_vulnerabilities",
    "list_vulnerability_remediations",
    "get_cve_exposure",
    "list_reports",
    "get_report_snapshot",
    "get_report_drilldown",
    "get_report_status",
    "list_automation_schedules",
    "get_automation_deployment_statuses",
    "get_automation_instance_status",
    "get_automation_instance_results",
    "get_automation_endpoint_details",
  ]) {
    const name = "action1_" + suffix;
    expect(
      tools.find((t) => t.name === name),
      name,
    ).toMatchObject({
      annotations: { readOnlyHint: true, destructiveHint: false },
      outputSchema: { type: "object" },
    });
  }
  expect(tools.every((t) => t.annotations?.readOnlyHint)).toBe(true);
  expect(fetchFn).not.toHaveBeenCalled();
});

it("signals a failed endpoint search to the MCP client and preserves the backoff", async () => {
  const { client } = await connect(
    () => new Response("internal error text", { status: 429, headers: { "retry-after": "120" } }),
  );
  const result = await client.callTool({ name: "action1_search_endpoints", arguments: {} });
  expect(result.isError).toBe(true);
  expect(result.structuredContent).toMatchObject({
    ok: false,
    retryAfterSeconds: 120,
    error: { code: "ACTION1_RATE_LIMITED", retryable: true },
  });
  expect(JSON.stringify(result)).not.toContain("internal error text");
});

it("preserves scheduled trigger evidence without sending the raw instance to the runner tool", async () => {
  const { call } = await connect((url) =>
    url.pathname.endsWith("/instances/org")
      ? {
          items: [
            {
              id: "instance",
              status: "Success",
              trigger: "Scheduled",
              start_time: "2026-05-18_10-15-00",
              extra: "private",
            },
          ],
        }
      : { items: [] },
  );
  const result = await call("action1_find_automation_runner", {
    approximateStartedAt: "2026-05-18T10:15:00Z",
  });
  expect(result.data.matches[0].runner.type).toBe("system_schedule");
  expect(JSON.stringify(result)).not.toContain("private");
});
