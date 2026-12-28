import { vi } from "vitest";
import type { Action1Client } from "../src/action1/client.js";
import { policySchema } from "../src/execution/policy.js";
import { snapshot } from "../src/execution/snapshot.js";
import { ExecutionService, type Run } from "../src/execution/service.js";

export async function fixture(approvalMode: "human" | "agent" = "human") {
  const script = {
    id: "script-1",
    name: "Service status",
    script_text: "Get-Service -Name $Service",
    language: "PowerShell",
    platform: "Windows",
    params: [{ name: "Service", type: "String", default: "Spooler" }],
  };
  const get = vi.fn(async (path: string) =>
    path.startsWith("scripts/")
      ? structuredClone(script)
      : path.startsWith("automations/instances/")
        ? { id: "instance-1", name: "Run", status: "Running" }
        : { id: "endpoint-1", name: "Test workstation" },
  );
  const applyAutomation = vi.fn(async () => ({ id: "instance-1" }));
  const client = {
    get,
    applyAutomation,
    getAllPages: vi.fn(async () => [{ id: "endpoint-1", status: "Success" }]),
  } as unknown as Action1Client;
  const source = { kind: "script" as const, sourceId: "script-1", organizationId: "org-1" };
  const definition = await snapshot(client, source);
  const policy = policySchema.parse({
    version: 1,
    enabled: true,
    actions: [
      {
        ...source,
        id: "service-status",
        name: "Service status",
        definitionHash: definition.definitionHash,
        allowedEndpointIds: ["endpoint-1"],
        parameters: { Service: ["Spooler"] },
      },
    ],
  });
  const records = new Map<string, Run>();
  const store = {
    all: () => [...records.values()].map((r) => structuredClone(r)),
    save: vi.fn((r: Run) => {
      records.set(r.id, structuredClone(r));
    }),
  };
  let now = Date.now();
  const service = new ExecutionService(
    client,
    () => policy,
    store,
    "http://127.0.0.1:3000",
    () => now,
    approvalMode,
  );
  const input = {
    actionId: "service-status",
    endpointIds: ["endpoint-1"],
    parameters: { Service: "Spooler" },
    requestId: "aaaaaaaa-aaaa-4aaa-8aaa-000000000014",
  };
  return {
    service,
    client,
    get,
    applyAutomation,
    policy,
    script,
    store,
    records,
    input,
    advance: (ms: number) => {
      now += ms;
    },
  };
}
