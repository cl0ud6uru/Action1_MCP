import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { expect, it, vi } from "vitest";
import { Action1Api } from "../src/action1/api.js";
import type { Action1Client } from "../src/action1/client.js";
import {
  catalogInput,
  drilldownInput,
  listReports,
  reportRows,
  reportStatus,
  snapshotInput,
  statusInput,
} from "../src/action1/reportReads.js";
import { Logger } from "../src/logger.js";
import { registerReportReads } from "../src/tools/reportReads.js";

function mockApi(get: unknown) {
  return new Action1Api({
    get,
    getAllPages: async () => [{ id: "org", name: "Organization" }],
  } as unknown as Action1Client);
}

const reportId = "report-1";
const counters = {
  total_sent_requests: "3",
  total_live_responses: "3",
  total_errors: "0",
  last_requery: "2026-11-21_12-30-00",
};
const summary = {
  id: "summary-1",
  fields: { Count: "3", "Endpoint ID": "private", Password: "private", "Update Status": "private" },
  drilldown: "https://other.invalid/private",
};

it("limits the enterprise catalog to visible organizations, bounded report fields and scoped cursors", async () => {
  const get = vi.fn().mockResolvedValue({
    items: [
      { type: "ReportCategory", id: "group-1", name: "Inventory" },
      {
        type: "Report",
        id: "report-1",
        name: "Software inventory",
        description: "private",
        parent_category: "/API/reports/all/group-1",
      },
      {
        type: "Report",
        id: "report-2",
        name: "Device inventory",
        parent_category: "/API/reports/all/group-1",
      },
      { type: "Report", id: "report-3", name: "Logs", parent_category: "/API/reports/all/group-1" },
    ],
  });
  const api = mockApi(get);
  const input = catalogInput.parse({ query: "inventory", categoryId: "group-1", limit: 1 });
  await expect(listReports(api, "other", input)).rejects.toMatchObject({
    code: "ACTION1_PERMISSION_DENIED",
  });
  expect(get).not.toHaveBeenCalled();
  const first = await listReports(api, "org", input);
  expect(first).toMatchObject({
    reports: [{ reportId: "report-1", categoryId: "group-1" }],
    totalItems: 2,
    complete: false,
    nextCursor: expect.any(String),
  });
  expect(JSON.stringify(first)).not.toContain("private");
  const next = { ...input, cursor: first.nextCursor! };
  expect(await listReports(api, "org", next)).toMatchObject({
    reports: [{ reportId: "report-2" }],
    complete: false,
    nextCursor: null,
  });
  await expect(listReports(api, "org", { ...next, query: "logs" })).rejects.toMatchObject({
    code: "ACTION1_CONFIG_ERROR",
  });
  expect(get).toHaveBeenCalledWith("reports/all", { subtree: "Yes" });
});

it.each([
  [3, 3, 0, 0, "complete", 0],
  [5, 2, 1, 1, "pending", 2],
  [3, 2, 1, 1, "partial", 0],
  [2, 0, 2, 2, "failed", 0],
  [2, 2, 1, 1, "unknown", null],
  [3, 2, 1, 2, "unknown", null],
  [null, null, null, 0, "unknown", null],
] as const)(
  "derives state from the generation counters (%s sent, %s live, %s errors, %s listed)",
  async (sent, live, errors, listed, state, unresolvedEndpoints) => {
    const get = vi
      .fn()
      .mockResolvedValueOnce({
        items: [],
        total_sent_requests: sent,
        total_live_responses: live,
        total_errors: errors,
      })
      .mockResolvedValueOnce({
        items: Array.from({ length: listed }, (_, i) => ({
          id: "e-" + i,
          description: "Access denied: private",
          endpoint_name: "private",
        })),
        total_items: String(listed),
      });
    const status = await reportStatus(mockApi(get).client, "org", statusInput.parse({ reportId }));
    expect(status.generation).toMatchObject({ sent, live, errors, state, unresolvedEndpoints });
    expect(status.complete).toBe(state === "complete");
    if (listed) expect(status.errors[0]?.category).toBe("permission");
    expect(JSON.stringify(status)).not.toContain("private");
    expect(get).toHaveBeenCalledTimes(errors === 0 ? 1 : 2);
  },
);

it("continues error evidence only within the same report generation", async () => {
  const get = vi
    .fn()
    .mockResolvedValueOnce({ ...counters, items: [], total_live_responses: "1", total_errors: "2" })
    .mockResolvedValueOnce({ items: [{ id: "e1", description: "offline" }], total_items: "2" })
    .mockResolvedValueOnce({ ...counters, items: [] });
  const api = mockApi(get);
  const input = statusInput.parse({ reportId, limit: 1 });
  const first = await reportStatus(api.client, "org", input);
  expect(first).toMatchObject({
    errors: [{ errorId: "e1", category: "offline" }],
    nextCursor: expect.any(String),
  });
  await expect(
    reportStatus(api.client, "org", { ...input, cursor: first.nextCursor! }),
  ).rejects.toMatchObject({ code: "ACTION1_CONFIG_ERROR" });
});

it("retains a continuation across filtered empty pages and rejects changes to the report or parent", async () => {
  const get = vi
    .fn()
    .mockResolvedValueOnce({ items: [summary], total_items: "2" })
    .mockResolvedValueOnce({
      items: [{ ...summary, id: "live-1", response_type: "live" }],
      total_items: "2",
      from: 1,
    });
  const api = mockApi(get);
  const input = drilldownInput.parse({ reportId, parentRowId: "row-1", liveOnly: true, limit: 1 });
  const first = await reportRows(api.client, "org", input);
  expect(first).toMatchObject({
    rows: [],
    nextCursor: expect.any(String),
    totalItems: null,
    complete: false,
  });
  const next = { ...input, cursor: first.nextCursor! };
  for (const fields of [{ reportId: "other" }, { parentRowId: "another" }, { liveOnly: false }])
    await expect(reportRows(api.client, "org", { ...next, ...fields })).rejects.toMatchObject({
      code: "ACTION1_CONFIG_ERROR",
    });
  expect(get).toHaveBeenCalledTimes(1);
  expect(await reportRows(api.client, "org", next)).toMatchObject({
    rows: [{ rowId: "live-1", responseType: "live" }],
    nextCursor: null,
  });
  expect(get).toHaveBeenLastCalledWith("reportdata/org/report-1/data/row-1/drilldown", {
    from: 1,
    limit: 1,
    live_only: "yes",
  });
});

it("rejects out-of-scope or malformed report evidence", async () => {
  const input = snapshotInput.parse({ reportId });
  for (const data of [
    { items: [], report_id: "different" },
    { items: [{ ...summary, organization_id: "other" }] },
    { items: [{ ...summary, scope: { organization_id: "other" } }] },
    { items: [{ ...summary, organization_ids: ["org", "other"] }] },
    { items: [summary, summary] },
    { items: [{ id: "row", fields: "private" }] },
    { items: [{ ...summary, id: "../escape" }] },
    { items: [], ok: false },
  ]) {
    const api = mockApi(vi.fn().mockResolvedValue(data));
    await expect(reportRows(api.client, "org", input)).rejects.toThrow();
  }
});

it("registers strict read-only MCP report tools, projects safe fields and never follows a supplied link", async () => {
  const get = vi
    .fn()
    .mockResolvedValueOnce({ ...counters, items: [summary] })
    .mockResolvedValueOnce({
      ...counters,
      items: [
        {
          id: "details-1",
          response_type: "cache",
          last_refresh: "2026-11-21_10-00-00",
          fields: {
            "Service State": "Running",
            Name: "private",
            "Service Status": { nested: "private" },
          },
        },
      ],
    });
  const server = new McpServer({ name: "test", version: "1" });
  registerReportReads(server, mockApi(get), async () => "org", new Logger("error"));
  const client = new Client({ name: "test", version: "1" });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([client.connect(a), server.connect(b)]);
  try {
    const { tools } = await client.listTools();
    expect(tools).toHaveLength(4);
    for (const tool of tools) {
      expect(tool.annotations?.readOnlyHint).toBe(true);
      expect(tool.inputSchema.additionalProperties).toBe(false);
    }
    const name = "action1_get_report_snapshot";
    for (const args of [
      { reportId: "../other" },
      { reportId, requery: true },
      { reportId: "all" },
    ]) {
      expect((await client.callTool({ name, arguments: args })).isError).toBe(true);
    }
    expect(get).not.toHaveBeenCalled();
    const page = await client.callTool({ name, arguments: { reportId } });
    expect(page.structuredContent).toMatchObject({
      ok: true,
      data: {
        rows: [
          { rowId: "summary-1", fields: { Count: 3 }, hasDrilldown: true, responseType: "unknown" },
        ],
        generation: { state: "complete", lastRequery: "2026-11-21T12:30:00Z" },
      },
    });
    const detail = await client.callTool({
      name: "action1_get_report_drilldown",
      arguments: { reportId, parentRowId: "summary-1" },
    });
    expect(detail.structuredContent).toMatchObject({
      ok: true,
      data: {
        rows: [
          { rowId: "details-1", fields: { "Service State": "Running" }, responseType: "cache" },
        ],
      },
    });
    expect(JSON.stringify([page, detail])).not.toContain("private");
    expect(get.mock.calls.map((c) => c[0])).toEqual([
      "reportdata/org/report-1/data",
      "reportdata/org/report-1/data/summary-1/drilldown",
    ]);
  } finally {
    await client.close();
    await server.close();
  }
});

it("preserves encoded saved-report keys as a single validated URL segment", async () => {
  const key = "Suite%2520%28x64%29";
  const get = vi
    .fn()
    .mockResolvedValueOnce({ ...counters, items: [{ ...summary, id: key }] })
    .mockResolvedValueOnce({ ...counters, items: [] });
  const api = mockApi(get);
  const first = await reportRows(api.client, "org", snapshotInput.parse({ reportId }));
  expect(first.rows[0]?.rowId).toBe(key);
  const detail = drilldownInput.parse({ reportId, parentRowId: first.rows[0]?.rowId });
  await reportRows(api.client, "org", detail);
  expect(get).toHaveBeenLastCalledWith(
    "reportdata/org/report-1/data/" + key + "/drilldown",
    expect.anything(),
  );
  for (const parentRowId of [
    "..",
    "%2e%2e",
    "%252e%252e",
    "a%2Fb",
    "%252F",
    "%255c",
    "%00",
    "%0A",
    "%23",
    "%3F",
    "%25252f",
    "bad%",
    "password%3Dprivate",
  ]) {
    expect(drilldownInput.safeParse({ reportId, parentRowId }).success, parentRowId).toBe(false);
  }
});
