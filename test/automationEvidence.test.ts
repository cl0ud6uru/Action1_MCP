import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { Action1Client } from "../src/action1/client.js";
import { Logger } from "../src/logger.js";
import { registerAutomationTools } from "../src/tools/automationTools.js";

const schedules = "action1_list_automation_schedules";
const statuses = "action1_get_automation_deployment_statuses";
const instance = "action1_get_automation_instance_status";
const results = "action1_get_automation_instance_results";
const steps = "action1_get_automation_endpoint_details";
const get = vi.fn();
const automationId = "schedule-1";
const instanceId = "instance-1";
const endpointId = "endpoint-1";
const runPath = "automations/instances/org/instance-1";
let server: McpServer;
let client: Client;

beforeEach(async () => {
  get.mockReset();
  server = new McpServer({ name: "test", version: "1" });
  const api = { get, isSameApiOrigin: (u: URL) => u.origin === "https://local.test" };
  registerAutomationTools(
    server,
    api as unknown as Action1Client,
    async (id) => id ?? "org",
    new Logger("error"),
  );
  client = new Client({ name: "test", version: "1" });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([client.connect(a), server.connect(b)]);
});
afterEach(async () => {
  await client.close();
  await server.close();
});
function call(name: string, args: Record<string, unknown>) {
  return client.callTool({ name, arguments: args });
}

it("advertises only read-only tools and validates scope before reading", async () => {
  const { tools } = await client.listTools();
  expect(tools.map((t) => t.name).sort()).toEqual(
    [schedules, statuses, instance, results, steps].sort(),
  );
  for (const tool of tools) {
    expect(tool.annotations).toMatchObject({ readOnlyHint: true, destructiveHint: false });
  }
  expect((await call(schedules, { organizationId: "all" })).isError).toBe(true);
  expect((await call(statuses, { automationId: "../other" })).isError).toBe(true);
  expect((await call(instance, { instanceId, command: "anything" })).isError).toBe(true);
  expect((await call(results, { instanceId, status: "any" })).isError).toBe(true);
  expect((await call(steps, { instanceId })).isError).toBe(true);
  expect(get).not.toHaveBeenCalled();
});

it("exposes schedule IDs and the scoped last-instance ID without following links or returning configuration", async () => {
  const row = {
    id: automationId,
    name: "Patch",
    last_run: "2026-11-01_11-22-33",
    actions: [{ params: "hidden-command" }],
  };
  get.mockResolvedValueOnce({
    total_items: "1",
    items: [{ ...row, last_instance: "https://local.test/api/4.0/" + runPath }],
  });
  const response = await call(schedules, { query: " Patch " });
  expect(get).toHaveBeenCalledExactlyOnceWith(
    "automations/schedules/org",
    expect.objectContaining({ filter: "Patch", from: 0, limit: 25 }),
  );
  expect(response.structuredContent).toMatchObject({
    data: {
      schedules: [
        { automationId, name: "Patch", lastInstanceId: instanceId, lastRun: row.last_run },
      ],
    },
  });
  expect(JSON.stringify(response)).not.toContain("hidden-command");
  for (const ref of [
    "https://other.test/" + runPath,
    "/automations/instances/elsewhere/run",
    "/automations/schedules/org/run",
  ]) {
    get.mockResolvedValueOnce({ items: [{ ...row, last_instance: ref }] });
    expect((await call(schedules, {})).isError).toBe(true);
  }
  expect(get).toHaveBeenCalledTimes(4);
});

it("returns only validated per-package deployment statistics for one schedule", async () => {
  const row = {
    id: "pkg-1",
    name: "Package",
    version: "2.1",
    success_rate: 75,
    deployment_count: 4,
    failure_count: 1,
  };
  get.mockResolvedValueOnce({ items: [row], total_items: 1 });
  expect((await call(statuses, { automationId })).structuredContent).toMatchObject({
    data: {
      automationId,
      totalItems: 1,
      complete: true,
      statuses: [
        { updateId: "pkg-1", version: "2.1", successRate: 75, deploymentCount: 4, failureCount: 1 },
      ],
    },
  });
  expect(get).toHaveBeenCalledWith(
    "automations/schedules/org/schedule-1/deployment-statuses",
    expect.any(Object),
  );
  for (const bad of [{ success_rate: 101 }, { failure_count: -1 }, { schedule_id: "other" }]) {
    get.mockResolvedValueOnce({ items: [{ ...row, ...bad }] });
    expect((await call(statuses, { automationId })).isError).toBe(true);
  }
});

it("matches exact instance IDs and bounds progress", async () => {
  const row = {
    id: instanceId,
    name: "Patch",
    status: "Running",
    percent_completed: "53.1",
    actions: [{ script_text: "hidden" }],
  };
  get.mockResolvedValueOnce(row);
  const response = await call(instance, { instanceId });
  expect(get).toHaveBeenCalledExactlyOnceWith(runPath);
  expect(response.structuredContent).toMatchObject({
    data: {
      instanceId,
      state: "pending",
      upstreamStatus: "Running",
      percentCompleted: 53.1,
      endTime: null,
    },
  });
  expect(JSON.stringify(response)).not.toContain("hidden");
  for (const bad of [
    { id: "other" },
    { organization_id: "another" },
    { organization_ids: ["org", "another"] },
    { scope: { organization_id: "another" } },
    { percent_completed: "125" },
  ]) {
    get.mockResolvedValueOnce({ ...row, ...bad });
    expect((await call(instance, { instanceId })).isError).toBe(true);
  }
});

it("keeps endpoint continuations scoped and never returns raw action evidence", async () => {
  get
    .mockResolvedValueOnce({ total_items: "2", items: [{ id: "ep0", status: "Success" }] })
    .mockResolvedValueOnce({
      total_items: "2",
      from: 1,
      items: [
        {
          id: endpointId,
          status: "Error",
          description: "MSI hidden-description",
          details: "hidden-details",
          exit_code: 1618,
        },
      ],
    });
  const args = { instanceId, status: "Error", limit: 1 };
  const first = (await call(results, args)).structuredContent?.data as { nextCursor: string };
  expect(first).toMatchObject({
    complete: false,
    nextCursor: expect.any(String),
    results: [],
    totalItems: null,
  });
  expect(
    (await call(results, { ...args, instanceId: "other", cursor: first.nextCursor })).isError,
  ).toBe(true);
  expect(get).toHaveBeenCalledTimes(1);
  const last = await call(results, { ...args, cursor: first.nextCursor });
  expect(get).toHaveBeenLastCalledWith(
    runPath + "/endpoint-results",
    expect.objectContaining({ last_status: "Error", from: 1 }),
  );
  expect(last.structuredContent).toMatchObject({
    data: {
      complete: false,
      nextCursor: null,
      results: [{ endpointId, state: "failure", failureCategory: "install", exitCode: 1618 }],
    },
  });
  expect(JSON.stringify(last)).not.toContain("hidden-");
});

it("keeps offline, successful and unknown steps distinct and rejects conflicting endpoint IDs", async () => {
  get.mockResolvedValueOnce({
    items: [
      {
        action_name: "Update",
        action_id: "",
        status: "Pending",
        description: "Endpoint disconnected hidden-output",
      },
      { action_id: "act", status: "Success", exit_code: "0", script_text: "hidden-script" },
      { status: "Warning", output: "hidden-result" },
    ],
  });
  const result = await call(steps, { instanceId, endpointId });
  expect(get).toHaveBeenCalledExactlyOnceWith(
    runPath + "/endpoint-results/endpoint-1/details",
    expect.any(Object),
  );
  expect(result.structuredContent).toMatchObject({
    data: {
      instanceId,
      endpointId,
      steps: [
        { state: "offline_deferred", failureCategory: "offline", actionId: null },
        { state: "success", actionId: "act", exitCode: 0 },
        { state: "unknown", upstreamStatus: "Warning" },
      ],
    },
  });
  expect(JSON.stringify(result)).not.toContain("hidden-");
  get.mockResolvedValueOnce({ items: [{ action_id: "../other", status: "Success" }] });
  expect((await call(steps, { instanceId, endpointId })).isError).toBe(true);
  get.mockResolvedValueOnce({ items: [{ endpoint_id: "other", status: "Success" }] });
  expect((await call(steps, { instanceId, endpointId })).isError).toBe(true);
  get.mockResolvedValueOnce({ items: [{ output: "hidden-unstructured" }] });
  expect((await call(steps, { instanceId, endpointId })).isError).toBe(true);
});
