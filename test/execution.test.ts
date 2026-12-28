import { describe, expect, it, vi } from "vitest";
import { mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ExecutionService } from "../src/execution/service.js";
import { RunStore } from "../src/execution/store.js";
import { fixture } from "./executionFixtures.js";

describe("approved execution", () => {
  it("prepares without dispatching, deduplicates retries, and submits exactly once after human approval", async () => {
    const f = await fixture();
    const [first, second] = (await Promise.all([
      f.service.prepare(f.input, "mcp-client"),
      f.service.prepare(f.input, "mcp-client"),
    ])) as { id: string }[];
    expect(first!.id).toBe(second!.id);
    expect(f.applyAutomation).not.toHaveBeenCalled();
    const decisions = await Promise.allSettled([
      f.service.decide(first!.id, true, "admin"),
      f.service.decide(first!.id, true, "admin"),
    ]);
    expect(decisions.map((d) => d.status).sort()).toEqual(["fulfilled", "rejected"]);
    expect(f.applyAutomation).toHaveBeenCalledTimes(1);
    expect(f.applyAutomation).toHaveBeenCalledWith(
      "org-1",
      expect.objectContaining({
        retry_minutes: "30",
        endpoints: [{ id: "endpoint-1", type: "Endpoint" }],
        actions: [
          expect.objectContaining({
            params: expect.objectContaining({
              run_script_text: f.script.script_text,
              run_script_params: [{ name: "Service", type: "String", default: "Spooler" }],
            }),
          }),
        ],
      }),
      expect.any(Function),
    );
    const run = f.service.get(first!.id);
    expect(run.state).toBe("submitted");
    expect(run.events.some((e) => e.actor === "admin")).toBe(true);
    expect(JSON.stringify(await f.service.status(run.id, "mcp-client"))).toContain(
      "endpointResults",
    );
  });
  it.each([
    { endpointIds: ["outside-policy"] },
    { endpointIds: ["endpoint-1", "endpoint-1"] },
    { parameters: { Service: "Spooler; Remove-Item C:\\*" } },
    { parameters: {} },
    { parameters: { Service: "Spooler", Unexpected: "value" } },
    { actionId: "unknown" },
    { scriptText: "anything" },
  ])("rejects unsafe or unknown inputs %j", async (changes) => {
    const f = await fixture();
    await expect(f.service.prepare({ ...f.input, ...changes }, "mcp-client")).rejects.toThrow();
    expect(f.applyAutomation).not.toHaveBeenCalled();
  });
  it("does not reuse a request ID for changed inputs or another requester", async () => {
    const f = await fixture();
    await f.service.prepare(f.input, "mcp-client");
    await expect(f.service.prepare({ ...f.input, parameters: {} }, "mcp-client")).rejects.toThrow(
      "Request ID",
    );
    await expect(f.service.prepare(f.input, "someone-else")).rejects.toThrow("Request ID");
  });
  it.each(["definition", "policy", "disabled", "endpoint", "expired"])(
    "blocks %s changes after preview",
    async (change) => {
      const f = await fixture();
      const view = (await f.service.prepare(f.input, "mcp-client")) as { id: string };
      if (change === "definition") f.script.script_text = "Restart-Computer";
      if (change === "policy") f.policy.actions[0]!.maxEndpoints = 1;
      if (change === "disabled") f.policy.enabled = false;
      if (change === "endpoint") f.get.mockRejectedValue(new Error("Gone"));
      if (change === "expired") f.advance(16 * 60_000);
      await f.service.decide(view.id, true, "admin").catch(() => undefined);
      expect(f.applyAutomation).not.toHaveBeenCalled();
    },
  );
  it("rejects definitions that changed before preparation", async () => {
    const f = await fixture();
    f.script.script_text = "Restart-Computer";
    await expect(f.service.prepare(f.input, "mcp-client")).rejects.toThrow("Definition changed");
  });
  it("rejection is durable and cannot later be approved", async () => {
    const f = await fixture();
    const view = (await f.service.prepare(f.input, "mcp-client")) as { id: string };
    await f.service.decide(view.id, false, "admin");
    await expect(f.service.decide(view.id, true, "admin")).rejects.toThrow();
    expect(f.store.all()[0]!.state).toBe("rejected");
    expect(f.applyAutomation).not.toHaveBeenCalled();
  });
  it("persists an uncertain outcome without retrying after timeouts or restart", async () => {
    const f = await fixture();
    f.applyAutomation.mockRejectedValue(new Error("timeout"));
    const view = (await f.service.prepare(f.input, "mcp-client")) as { id: string };
    await f.service.decide(view.id, true, "admin");
    expect(f.service.get(view.id).state).toBe("unknown");
    const resumed = new ExecutionService(
      f.client,
      () => f.policy,
      f.store,
      "http://127.0.0.1:3000",
    );
    await expect(resumed.decide(view.id, true, "admin")).rejects.toThrow();
    expect(f.applyAutomation).toHaveBeenCalledTimes(1);
  });
  it("blocks dispatch if the durable reservation cannot be written", async () => {
    const f = await fixture();
    const view = (await f.service.prepare(f.input, "mcp-client")) as { id: string };
    const save = f.store.save.getMockImplementation()!;
    f.store.save.mockImplementation((run) => {
      if (run.state === "dispatching") throw new Error("disk full");
      save(run);
    });
    await expect(f.service.decide(view.id, true, "admin")).rejects.toThrow("disk full");
    expect(f.applyAutomation).not.toHaveBeenCalled();
  });
  it("recovers a crash during dispatch as unknown and retains attribution", async () => {
    const f = await fixture();
    const view = (await f.service.prepare(f.input, "mcp-client")) as { id: string };
    const run = f.service.get(view.id);
    run.state = "dispatching";
    f.store.save(run);
    const resumed = new ExecutionService(
      f.client,
      () => f.policy,
      f.store,
      "http://127.0.0.1:3000",
    );
    expect(resumed.get(view.id).state).toBe("unknown");
    expect(resumed.get(view.id).requester).toBe("mcp-client");
    expect(f.applyAutomation).not.toHaveBeenCalled();
  });
  it("uses a private durable directory and refuses a second execution owner", async () => {
    const dir = mkdtempSync(join(tmpdir(), "a1-store-"));
    try {
      const store = new RunStore(dir);
      try {
        expect(() => new RunStore(dir)).toThrow();
        const f = await fixture();
        const view = (await f.service.prepare(f.input, "mcp-client")) as { id: string };
        store.save(f.service.get(view.id));
        expect(statSync(join(dir, `${view.id}.json`)).mode & 0o777).toBe(0o600);
        expect(store.all()[0]!.id).toBe(view.id);
      } finally {
        store.close();
      }
      const reopened = new RunStore(dir);
      expect(reopened.all()).toHaveLength(1);
      reopened.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
  it("recovers concise run status from the original request ID", async () => {
    const f = await fixture();
    const view = (await f.service.prepare(f.input, "mcp-client")) as { id: string };
    expect(f.service.summaryByRequestId(f.input.requestId, "mcp-client")).toMatchObject({
      id: view.id,
      state: "pending",
    });
    expect(() => f.service.summaryByRequestId(f.input.requestId, "another-user")).toThrow(
      "Run not found",
    );
  });
  it("never exposes an approval or raw execution tool", async () => {
    const { registerExecutionTools } = await import("../src/execution/tools.js");
    const f = await fixture();
    const registerTool = vi.fn();
    registerExecutionTools({ registerTool } as never, f.service, "mcp-client");
    expect(registerTool.mock.calls.map((c) => c[0])).toEqual([
      "action1_list_approved_actions",
      "action1_prepare_approved_run",
      "action1_get_approved_run_by_request_id",
      "action1_get_approved_run",
    ]);
  });
});

it("returns redacted script output only for endpoints belonging to the approved run", async () => {
  const f = await fixture();
  const view = (await f.service.prepare(f.input, "mcp-client")) as { id: string };
  await f.service.decide(view.id, true, "admin");
  vi.mocked(f.client.getAllPages).mockResolvedValue([{ output: 'password="do-not-expose"' }]);
  const result = await f.service.status(view.id, "mcp-client", "endpoint-1");
  expect(JSON.stringify(result)).toContain("resultDetails");
  expect(JSON.stringify(result)).not.toContain("do-not-expose");
  expect(f.client.getAllPages).toHaveBeenCalledWith(
    "automations/instances/org-1/instance-1/endpoint-results/endpoint-1/details",
    { limit: 100 },
    100,
    false,
  );
  await expect(f.service.status(view.id, "mcp-client", "outside")).rejects.toThrow("outside");
});
