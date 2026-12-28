import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { expect, it, vi } from "vitest";
import { Action1Api } from "../src/action1/api.js";
import type { Action1Client } from "../src/action1/client.js";
import { Action1Error } from "../src/errors.js";
import { Logger } from "../src/logger.js";
import { registerAction1Tools } from "../src/tools/registerTools.js";

it("advertises exact-scope read-only CVE lookup and preserves complete zero evidence over MCP", async () => {
  const organizationId = "11111111-2222-abcd-eeee-000000000001";
  const cveId = "CVE-2026-142748";
  const get = vi
    .fn()
    .mockResolvedValueOnce({ cve_id: cveId, base_severity: "High", cvss_score: "8.1" })
    .mockResolvedValueOnce({ items: [], from: "0", limit: "50", total_items: "0" });
  const server = new McpServer({ name: "test", version: "1" });
  registerAction1Tools(
    server,
    new Action1Api({ get } as unknown as Action1Client),
    {},
    new Logger("error"),
  );
  const client = new Client({ name: "test", version: "1" });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([client.connect(a), server.connect(b)]);
  const name = "action1_get_cve_exposure";
  try {
    const tool = (await client.listTools()).tools.find((t) => t.name === name);
    expect(tool?.annotations).toMatchObject({ readOnlyHint: true, destructiveHint: false });
    for (const args of [
      { cveId },
      { organizationId: "all", cveId },
      { organizationId, cveId: "*" },
    ]) {
      const bad = await client.callTool({ name, arguments: args });
      expect(bad.isError).toBe(true);
    }
    expect(get).not.toHaveBeenCalled();
    const result = await client.callTool({ name, arguments: { organizationId, cveId } });
    expect(result.isError).not.toBe(true);
    expect(result.structuredContent).toMatchObject({
      ok: true,
      data: { organizationId, cveId, complete: true, affectedEndpointCount: 0, endpoints: [] },
    });
    expect(get.mock.calls.map(([path]) => path)).toEqual([
      `vulnerabilities/${organizationId}/${cveId}`,
      `vulnerabilities/${organizationId}/${cveId}/endpoints`,
    ]);
    get.mockRejectedValueOnce(new Action1Error("ACTION1_RATE_LIMITED", "Slow down", true, 429, 90));
    const limited = await client.callTool({ name, arguments: { organizationId, cveId } });
    expect(limited.isError).toBe(true);
    expect(limited.structuredContent).toMatchObject({
      ok: false,
      error: { code: "ACTION1_RATE_LIMITED", retryable: true },
      data: {
        status: "rate_limited",
        complete: false,
        affectedEndpointCount: null,
        retryAfterSeconds: 90,
      },
    });
  } finally {
    await client.close();
    await server.close();
  }
});
