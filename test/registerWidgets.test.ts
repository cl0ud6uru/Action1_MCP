import { beforeAll, describe, expect, it } from "vitest";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import type { Action1Api } from "../src/action1/api.js";
import { Logger } from "../src/logger.js";
import { registerAction1Tools } from "../src/tools/registerTools.js";
import { WIDGET_MIME, WIDGET_URIS } from "../src/tools/registerWidgets.js";

const WIDGET_TOOLS: Record<string, string> = {
  action1_search_endpoints: WIDGET_URIS.endpointInventory,
  action1_list_devices_missing_critical_updates: WIDGET_URIS.endpointInventory,
  action1_list_stale_or_disconnected_endpoints: WIDGET_URIS.endpointInventory,
  action1_get_endpoint_missing_updates: WIDGET_URIS.missingUpdates,
  action1_get_automation_history: WIDGET_URIS.automationHistory,
  action1_report_group_critical_updates: WIDGET_URIS.groupReport,
};

const stubApi = {
  listOrganizations: async () => [{ id: "org-1", name: "Test Org" }],
  endpointInventory: async () => ({
    items: [
      {
        id: "ep-1",
        name: "PC-1",
        status: "Connected",
        lastSeen: "2026-07-01T00:00:00Z",
        missingCriticalUpdates: 2,
        missingOtherUpdates: 1,
        groups: ["Workstations"],
      },
    ],
    offset: 0,
    total: 1,
    nextOffset: null,
  }),
  updatePage: async () => ({
    updates: [{ id: "u-1", name: "KB500001", securitySeverity: "Critical" }],
    complete: true,
    warnings: [],
  }),
  listAutomationHistory: async () => ({
    runs: [
      {
        automationName: "Patch Tuesday",
        startedAt: "2026-07-01T00:00:00Z",
        targetEndpoints: ["PC-1"],
      },
    ],
    warnings: [],
  }),
} as unknown as Action1Api;

async function connectedClient(api: Action1Api = stubApi): Promise<Client> {
  const server = new McpServer({ name: "action1-mcp-test", version: "0.0.0" });
  registerAction1Tools(server, api, { organizationId: "org-1" }, new Logger("error"));
  const client = new Client({ name: "test-client", version: "0.0.0" });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
  return client;
}

describe("widget-enabled tools", () => {
  let client: Client;

  beforeAll(async () => {
    process.env.ACTION1_WIDGETS_ENABLED = "true";
    client = await connectedClient();
    delete process.env.ACTION1_WIDGETS_ENABLED;
  });

  it("attaches _meta.ui to exactly the widget-enabled tools", async () => {
    const { tools } = await client.listTools();
    const withUi = new Map(
      tools
        .map((tool) => {
          const ui = (tool._meta as { ui?: { resourceUri?: string } } | undefined)?.ui;
          return [tool.name, ui?.resourceUri] as const;
        })
        .filter(([, uri]) => uri !== undefined),
    );
    expect(Object.fromEntries(withUi)).toEqual(WIDGET_TOOLS);
    for (const tool of tools) {
      const meta = tool._meta as Record<string, unknown> | undefined;
      if (WIDGET_TOOLS[tool.name]) {
        expect(meta?.["openai/outputTemplate"]).toBe(WIDGET_TOOLS[tool.name]);
      } else {
        expect(meta?.ui).toBeUndefined();
      }
    }
  });

  it("returns concise model text and richer structuredContent for widget tools", async () => {
    const result = await client.callTool({
      name: "action1_search_endpoints",
      arguments: {},
    });
    const structured = result.structuredContent as {
      ok: boolean;
      data: { organizationId: string; endpoints: Array<{ name: string }> };
    };
    expect(structured.ok).toBe(true);
    expect(structured.data.organizationId).toBe("org-1");
    expect(structured.data.endpoints).toHaveLength(1);
    const content = result.content as Array<{ type: string; text: string }>;
    const summary = JSON.parse(content[0]!.text) as {
      data: {
        totalReturned: number;
        identifierUsage: string;
        endpoints: Array<Record<string, unknown>>;
      };
    };
    expect(summary.data.totalReturned).toBe(1);
    expect(summary.data.identifierUsage).toMatch(/endpoint\.id values/);
    expect(summary.data.endpoints[0]).not.toHaveProperty("os");
    expect(content[0]!.text).not.toContain("\n");
  });

  it("returns the full text envelope when explicitly requested", async () => {
    const result = await client.callTool({
      name: "action1_search_endpoints",
      arguments: { responseMode: "full" },
    });
    const content = result.content as Array<{ type: string; text: string }>;
    expect(JSON.parse(content[0]!.text)).toEqual(result.structuredContent);
  });

  it("keeps a 100-endpoint model summary within the response budget", async () => {
    const endpoints = Array.from({ length: 100 }, (_, index) => ({
      id: `ep-${index}`,
      name: `WORKSTATION-${index}`,
      status: "Connected",
      ipAddress: `192.0.2.${index + 1}`,
      lastSeen: "2026-07-01T00:00:00Z",
      missingCriticalUpdates: index % 3,
      missingOtherUpdates: index % 5,
      updateStatus: "WARNING",
      rebootRequired: false,
      groups: ["Workstations"],
      os: "Windows 11 Enterprise",
      user: `user-${index}`,
    }));
    const api = {
      ...stubApi,
      endpointInventory: async () => ({
        items: endpoints,
        offset: 0,
        total: endpoints.length,
        nextOffset: null,
      }),
    } as unknown as Action1Api;
    const largeClient = await connectedClient(api);
    const result = await largeClient.callTool({
      name: "action1_search_endpoints",
      arguments: { limit: 100 },
    });
    const content = result.content as Array<{ type: string; text: string }>;
    expect(Buffer.byteLength(content[0]!.text)).toBeLessThanOrEqual(8192);
    expect(JSON.parse(content[0]!.text).data).toMatchObject({
      totalReturned: 100,
      modelRowsTruncated: true,
    });
    expect(
      (result.structuredContent as { data: { endpoints: unknown[] } }).data.endpoints,
    ).toHaveLength(100);
    await largeClient.close();
  });

  it("returns structuredContent on the error path too", async () => {
    const result = await client.callTool({
      name: "action1_get_endpoint_missing_updates",
      arguments: { endpointIdOrName: "does-not-exist" },
    });
    const structured = result.structuredContent as {
      ok: boolean;
      error?: { code: string };
    };
    expect(structured.ok).toBe(false);
    expect(structured.error?.code).toBe("ACTION1_NOT_FOUND");
  });

  it("omits structuredContent for text-only tools", async () => {
    const result = await client.callTool({
      name: "action1_list_organizations",
      arguments: {},
    });
    expect(result.structuredContent).toBeUndefined();
    const content = result.content as Array<{ type: string; text: string }>;
    expect(JSON.parse(content[0]!.text).ok).toBe(true);
  });

  it("disables widget metadata and resources by default while retaining structuredContent", async () => {
    const defaultClient = await connectedClient();
    const { tools } = await defaultClient.listTools();
    expect(tools.every((tool) => tool._meta?.ui === undefined)).toBe(true);
    await expect(defaultClient.listResources()).rejects.toThrow("Method not found");

    const result = await defaultClient.callTool({
      name: "action1_search_endpoints",
      arguments: {},
    });
    expect(result.structuredContent).toMatchObject({ ok: true });
    await defaultClient.close();
  });

  it("lists the four ui:// widget resources with the mcp-app mime type", async () => {
    const { resources } = await client.listResources();
    const uris = resources.map((resource) => resource.uri).sort();
    expect(uris).toEqual(Object.values(WIDGET_URIS).slice().sort());
    for (const resource of resources) {
      expect(resource.mimeType).toBe(WIDGET_MIME);
    }
  });
});
