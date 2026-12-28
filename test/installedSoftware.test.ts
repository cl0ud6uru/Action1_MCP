import { expect, it, vi } from "vitest";
import { Action1Api } from "../src/action1/api.js";
import type { Action1Client } from "../src/action1/client.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { Logger } from "../src/logger.js";
import { registerAction1Tools } from "../src/tools/registerTools.js";

it("pages exact endpoint software through read-only MCP and projects only inventory fields", async () => {
  const getAllPages = vi
    .fn()
    .mockResolvedValue([
      { fields: { Name: "Application", Version: "1.0", "Installed For": "private username" } },
      { fields: { Name: "Next item" } },
    ]);
  const server = new McpServer({ name: "test", version: "1" });
  registerAction1Tools(
    server,
    new Action1Api({ getAllPages } as unknown as Action1Client),
    { organizationId: "org" },
    new Logger("error"),
  );
  const client = new Client({ name: "test", version: "1" });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([client.connect(a), server.connect(b)]);
  try {
    const result = await client.callTool({
      name: "action1_get_endpoint_installed_software",
      arguments: { endpointId: "ep-1", limit: 1, offset: 3 },
    });
    expect(getAllPages).toHaveBeenCalledExactlyOnceWith(
      "installed-software/org/data/ep-1",
      { from: 3, limit: 2 },
      2,
      true,
    );
    const [content] = result.content as { text: string }[];
    expect(JSON.parse(content!.text)).toMatchObject({
      ok: true,
      data: { hasMore: true, software: [{ Name: "Application", Version: "1.0" }] },
    });
    expect(content!.text).not.toContain("private username");
  } finally {
    await client.close();
    await server.close();
  }
});
