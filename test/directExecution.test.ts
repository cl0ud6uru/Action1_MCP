import { describe, expect, it } from "vitest";
import { fixture } from "./executionFixtures.js";
import { ExecutionService } from "../src/execution/service.js";
import { httpSchema } from "../src/execution/http.js";

describe("administrator-enabled direct execution", () => {
  it("requires explicit agent mode and keeps human mode the default", async () => {
    const f = await fixture();
    await expect(f.service.execute(f.input, "mcp-client")).rejects.toThrow("Human approval");
    expect(f.applyAutomation).not.toHaveBeenCalled();
    const config = {
      MCP_BEARER_TOKEN: "x".repeat(40),
      ACTION1_EXECUTION_ENABLED: "true",
      ACTION1_EXECUTION_POLICY: "/policy",
      ACTION1_EXECUTION_STATE_DIR: "/state",
    };
    expect(() => httpSchema.parse(config)).toThrow();
    expect(
      httpSchema.parse({ ...config, ACTION1_EXECUTION_APPROVAL_MODE: "agent" })
        .ACTION1_EXECUTION_APPROVAL_MODE,
    ).toBe("agent");
    expect(() =>
      httpSchema.parse({ ...config, ACTION1_EXECUTION_APPROVAL_MODE: "typo" }),
    ).toThrow();
  });
  it("dispatches once for concurrent retries, omits approval links and records agent attribution", async () => {
    const f = await fixture("agent");
    const [a, b] = (await Promise.all([
      f.service.execute(f.input, "mcp-client"),
      f.service.execute(f.input, "mcp-client"),
    ])) as { id: string }[];
    expect(a!.id).toBe(b!.id);
    expect(f.applyAutomation).toHaveBeenCalledTimes(1);
    expect(a).toMatchObject({ state: "submitted", approvalMode: "agent" });
    expect(a).not.toHaveProperty("approvalUrl");
    expect(f.service.get(a!.id).events.some((e) => e.event.includes("Human approved"))).toBe(false);
    expect(f.service.get(a!.id).events.some((e) => e.actor === "mcp-client")).toBe(true);
    await expect(f.service.prepare(f.input, "mcp-client")).rejects.toThrow();
    await expect(f.service.decide(a!.id, true, "admin")).rejects.toThrow();
  });
  it.each(["scope", "parameters", "hash", "disabled"])("still rejects invalid %s", async (kind) => {
    const f = await fixture("agent");
    if (kind === "scope") f.input.endpointIds = ["outside"];
    if (kind === "parameters") f.input.parameters.Service = "unsafe";
    if (kind === "hash") f.script.script_text = "Restart-Computer";
    if (kind === "disabled") f.policy.enabled = false;
    await expect(f.service.execute(f.input, "mcp-client")).rejects.toThrow();
    expect(f.applyAutomation).not.toHaveBeenCalled();
  });
  it("rechecks group membership before dispatch", async () => {
    const f = await fixture("agent");
    f.policy.actions[0]!.allowedEndpointIds = [];
    f.policy.actions[0]!.allowedGroupNames = ["IT"];
    let reads = 0;
    f.client.getAllPages = async <T>() =>
      (++reads === 1 ? [{ id: "endpoint-1", group_membership: ["IT"] }] : []) as T[];
    const result = await f.service.execute(f.input, "mcp-client");
    expect(result).toMatchObject({ state: "blocked" });
    expect(f.applyAutomation).not.toHaveBeenCalled();
  });
  it("does not turn old pending human requests into direct runs", async () => {
    const f = await fixture();
    await f.service.prepare(f.input, "mcp-client");
    const direct = new ExecutionService(
      f.client,
      () => f.policy,
      f.store,
      "http://127.0.0.1:3000",
      Date.now,
      "agent",
    );
    await expect(direct.execute(f.input, "mcp-client")).rejects.toThrow("Request ID");
    expect(f.applyAutomation).not.toHaveBeenCalled();
  });
  it("never resubmits unknown outcomes after retry or restart", async () => {
    const f = await fixture("agent");
    f.applyAutomation.mockRejectedValue(new Error("Timeout"));
    expect(await f.service.execute(f.input, "mcp-client")).toMatchObject({ state: "unknown" });
    const restarted = new ExecutionService(
      f.client,
      () => f.policy,
      f.store,
      "http://127.0.0.1:3000",
      Date.now,
      "agent",
    );
    expect(await restarted.execute(f.input, "mcp-client")).toMatchObject({ state: "unknown" });
    expect(f.applyAutomation).toHaveBeenCalledTimes(1);
  });
});
