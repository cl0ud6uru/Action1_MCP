import { afterEach, describe, expect, it, vi } from "vitest";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import type { Action1Api } from "../src/action1/api.js";
import type { Endpoint, MissingUpdate } from "../src/types.js";
import { Logger } from "../src/logger.js";
import { registerAction1Tools } from "../src/tools/registerTools.js";

const endpoint: Endpoint = { id: "ep-1", name: "Test PC", groups: ["Lab"] };
const wanted: MissingUpdate = { id: "wanted", name: "Wanted update", securitySeverity: "Critical" };
const clients: Client[] = [];
afterEach(async () => {
  await Promise.all(clients.splice(0).map((client) => client.close()));
});

async function search(
  endpoints: Endpoint[],
  updates: MissingUpdate[],
  args: Record<string, unknown> = {},
) {
  const getEndpointMissingUpdates = vi.fn(async (_org: string, _id: string, limit: number) =>
    updates.slice(0, limit),
  );
  const api = {
    endpointInventory: vi.fn(async () => ({
      items: endpoints,
      offset: 0,
      total: null,
      nextOffset: endpoints.length === 2000 ? 2000 : null,
    })),
    getEndpointMissingUpdates,
  } as unknown as Action1Api;
  const server = new McpServer({ name: "group-search-test", version: "0.0.0" });
  registerAction1Tools(server, api, { organizationId: "org-1" }, new Logger("error"));
  const client = new Client({ name: "test-client", version: "0.0.0" });
  clients.push(client);
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
  const result = await client.callTool({
    name: "action1_search_updates_across_group",
    arguments: { groupName: "Lab", updateQuery: "Wanted", ...args },
  });
  const content = result.content as { type: string; text: string }[];
  const envelope = JSON.parse(content[0]!.text);
  expect(envelope.ok).toBe(true);
  return { ...envelope, getEndpointMissingUpdates };
}

describe("group update search completeness", () => {
  it.each(["All", "Critical"])(
    "scans unknown summary counts for %s severity",
    async (minSeverity) => {
      const result = await search([endpoint], [wanted], { minSeverity });
      expect(result.getEndpointMissingUpdates).toHaveBeenCalledOnce();
      expect(result.data.summary.endpointsWithMatches).toBe(1);
      expect(result.data.summary.endpointsSkippedNoUpdates).toBe(0);
      expect(result.warnings).toEqual([]);
    },
  );

  it("scans a partially unknown summary but skips two explicit zero counts", async () => {
    const result = await search(
      [
        { ...endpoint, missingCriticalUpdates: 0 },
        { ...endpoint, id: "empty", missingCriticalUpdates: 0, missingOtherUpdates: 0 },
      ],
      [wanted],
    );
    expect(result.getEndpointMissingUpdates).toHaveBeenCalledExactlyOnceWith("org-1", "ep-1", 25);
    expect(result.data.summary.endpointsSkippedNoUpdates).toBe(1);
  });

  it("skips explicit zero critical counts for a critical-only search", async () => {
    const result = await search([{ ...endpoint, missingCriticalUpdates: 0 }], [wanted], {
      minSeverity: "Critical",
    });
    expect(result.getEndpointMissingUpdates).not.toHaveBeenCalled();
    expect(result.data.summary.endpointsSkippedNoUpdates).toBe(1);
  });

  it("warns about hidden matches beyond the default limit before severity filtering", async () => {
    const updates = [
      ...Array.from({ length: 25 }, (_, i) => ({
        id: `other-${i}`,
        name: "Other",
        securitySeverity: "Unspecified",
      })),
      wanted,
    ];
    const endpoints = [{ ...endpoint, missingCriticalUpdates: 1, missingOtherUpdates: 25 }];
    const result = await search(endpoints, updates, { minSeverity: "Critical" });
    expect(result.data.summary).toMatchObject({
      endpointsWithMatches: 0,
      hasMore: false,
      missingUpdatesMayBeTruncated: true,
    });
    expect(result.warnings).toEqual([
      expect.stringContaining("Test PC (ep-1) reached the per-endpoint limit of 25"),
    ]);
    const expanded = await search(endpoints, updates, {
      minSeverity: "Critical",
      missingUpdateLimitPerEndpoint: 100,
    });
    expect(expanded.data.summary).toMatchObject({
      endpointsWithMatches: 1,
      missingUpdatesMayBeTruncated: false,
    });
    expect(expanded.warnings).toEqual([]);
  });

  it("warns at the maximum update limit even when some matches are returned", async () => {
    const result = await search(
      [endpoint],
      Array.from({ length: 100 }, (_, i) => ({ ...wanted, id: `u-${i}` })),
      { missingUpdateLimitPerEndpoint: 100 },
    );
    expect(result.data.summary).toMatchObject({
      endpointsWithMatches: 1,
      missingUpdatesMayBeTruncated: true,
    });
    expect(result.warnings).toHaveLength(1);
  });

  it("distinguishes capped organization inventory from group endpoint paging", async () => {
    const endpoints = Array.from({ length: 2000 }, (_, i) => ({
      ...endpoint,
      id: `ep-${i}`,
      groups: i === 0 ? ["Lab"] : [],
      missingCriticalUpdates: 0,
      missingOtherUpdates: 0,
    }));
    const result = await search(endpoints, []);
    expect(result.data.summary).toMatchObject({
      groupEndpointsTotal: 1,
      hasMore: false,
      endpointInventoryMayBeTruncated: true,
      missingUpdatesMayBeTruncated: false,
    });
    expect(result.warnings).toEqual([expect.stringContaining("2000-endpoint limit")]);
  });
});
