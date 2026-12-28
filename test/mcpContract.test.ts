import { randomUUID } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { ExecutionRejection } from "../src/execution/rejections.js";
import { Logger } from "../src/logger.js";
import { ACTION1_SERVER_INSTRUCTIONS, publicPatchRejection } from "../src/mcp/contract.js";
import { registerPatchTools } from "../src/patch/tools.js";
import type { PatchService } from "../src/patch/service.js";

async function freshClient(error?: Error) {
  const service = {
    plan: async () => {
      if (error) throw error;
      throw new ExecutionRejection(
        "endpoint_scope_mismatch",
        "Pilot targets must use exact Action1 endpoint IDs",
        { invalidEndpointIds: ["PC-1.example.test"] },
      );
    },
  } as unknown as PatchService;
  const server = new McpServer(
    { name: "action1-mcp-test", version: "0.0.0" },
    { instructions: ACTION1_SERVER_INSTRUCTIONS },
  );
  registerPatchTools(server, service, "test-client", new Logger("warn"));
  const client = new Client({ name: "fresh-client", version: "0.0.0" });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
  return { client, server };
}

describe("fresh-client MCP contract", () => {
  it("advertises the cross-tool operating contract during initialization", async () => {
    const { client, server } = await freshClient();
    expect(client.getInstructions()).toContain(
      "endpointIds accepts only values from the id field returned by action1_search_endpoints",
    );
    expect(client.getInstructions()).toContain("recommendedPollAfterSeconds");
    expect(client.getInstructions()).toContain("dispatchWindowMinutes");
    expect(client.getInstructions()).toContain("preflightFailure");
    await client.close();
    await server.close();
  });

  it("describes exact endpoint IDs and publishes an output schema", async () => {
    const { client, server } = await freshClient();
    const { tools } = await client.listTools();
    const plan = tools.find((tool) => tool.name === "action1_plan_patch_job")!;
    const endpointIds = plan.inputSchema.properties?.endpointIds as {
      description?: string;
      items?: { description?: string };
    };
    expect(endpointIds.description).toMatch(/never pass names, hostnames, or FQDNs/i);
    expect(endpointIds.items?.description).toMatch(/never an endpoint name/i);
    expect(plan.outputSchema).toMatchObject({ type: "object" });
    expect(plan.description).toContain("executionWindowMinutes");
    expect(tools.find((tool) => tool.name === "action1_get_patch_job")?.description).toContain(
      "monitoring=true",
    );
    await client.close();
    await server.close();
  });

  it("returns a stable corrective error instead of inviting identifier guesses", async () => {
    const { client, server } = await freshClient();
    const result = await client.callTool({
      name: "action1_plan_patch_job",
      arguments: {
        profileId: "patch-critical",
        groupName: "Demo Workstations",
        endpointIds: ["PC-1.example.test"],
        requestId: randomUUID(),
      },
    });
    expect(result.isError).toBe(true);
    expect(result.structuredContent).toMatchObject({
      ok: false,
      error: {
        code: "endpoint_scope_mismatch",
        field: "endpointIds",
        retryable: false,
        nextAction: {
          tool: "action1_search_endpoints",
        },
      },
    });
    await client.close();
    await server.close();
  });
});

describe("patch planning rejection diagnostics", () => {
  it.each([
    ["patch_profile_unavailable", "profileId"],
    ["patch_scripts_review_required", "scriptsReviewedNoRebootOrExcludedProducts"],
    ["browser_closure_review_required", "browserProcessClosureApproved"],
    ["browser_catalog_approval_incompatible", "requireCatalogApproval"],
    ["patch_action_scope_mismatch", "endpointIds"],
    ["patch_target_limit", "endpointIds"],
  ])("returns corrective guidance for %s", (code, field) => {
    const result = publicPatchRejection(
      new ExecutionRejection(code, "Internal cause", { profileId: "profile", actionId: "chrome" }),
    );
    expect(result.error).toMatchObject({
      code,
      field,
      retryable: false,
      details: { actionId: "chrome" },
      nextAction: { tool: expect.any(String), instruction: expect.any(String) },
    });
    expect(result.error.message).not.toContain("Internal cause");
  });
  it("logs the planning request ID and original cause with credentials redacted", async () => {
    const spy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const { client, server } = await freshClient(
      new Error("upstream failure authorization=Bearer private-token api_key=private-key"),
    );
    try {
      const requestId = randomUUID();
      const result = await client.callTool({
        name: "action1_plan_patch_job",
        arguments: { profileId: "patch-critical", groupName: "Demo Workstations", requestId },
      });
      expect(result.isError).toBe(true);
      const output = spy.mock.calls.map(([line]) => String(line)).join("");
      expect(output).toContain(requestId);
      expect(output).toContain("action1_plan_patch_job");
      expect(output).toContain("upstream failure");
      expect(output).not.toContain("private-token");
      expect(output).not.toContain("private-key");
      expect(JSON.stringify(result)).not.toContain("private-token");
    } finally {
      spy.mockRestore();
      await client.close();
      await server.close();
    }
  });
});
