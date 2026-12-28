import { randomUUID } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { ExecutionService } from "../src/execution/service.js";
import { snapshot } from "../src/execution/snapshot.js";
import { fixture } from "./executionFixtures.js";

async function rebootFixture(embedded = false) {
  const f = await fixture("agent");
  const endpoint = {
    id: "endpoint-1",
    name: "Test workstation",
    os: "Windows 11",
    status: "Connected",
    reboot_required: "Yes",
    group_membership: ["IT"],
    last_seen: "2026-09-10T10:01:00Z",
  };
  const prompt = { show_message: "yes", message_text: "Please save work", timeout: 10 };
  const schedule = {
    id: "schedule-1",
    name: "Prompted reboot",
    settings: "DISABLED",
    retry_minutes: "30",
    endpoints: [],
    actions: [
      embedded
        ? {
            name: "Update with a prompted reboot",
            template_id: "deploy_update",
            params: {
              scope: "Specified",
              packages: [{ app: "1.2.3" }],
              reboot_options: { auto_reboot: "yes", ...prompt },
            },
          }
        : {
            name: "Reboot",
            template_id: "reboot",
            params: { ...prompt, reboot_options: { auto_reboot: "yes", ...prompt } },
          },
    ],
  };
  const source = { kind: "automation" as const, organizationId: "org-1", sourceId: schedule.id };
  f.get.mockImplementation(async (path) => {
    if (path.includes("/schedules/")) return schedule;
    if (path.includes("/instances/"))
      return {
        id: "instance-1",
        name: schedule.name,
        status: "Success",
        end_time: "2026-09-10T10:00:00Z",
      };
    return endpoint;
  });
  const read = vi.mocked(f.client.getAllPages);
  read.mockImplementation(async (path) =>
    path.endsWith("/endpoint-results") ? [{ id: endpoint.id, status: "Success" }] : [endpoint],
  );
  const entry = f.policy.actions[0]!;
  Object.assign(entry, source, {
    id: "reboot",
    maxEndpoints: 1,
    parameters: {},
    allowedEndpointIds: [],
    allowedGroupNames: ["IT"],
    definitionHash: (await snapshot(f.client, source)).definitionHash,
  });
  const execute = () =>
    f.service.execute(
      {
        actionId: entry.id,
        endpointIds: [endpoint.id],
        requestId: randomUUID(),
        parameters: {},
      },
      "user",
    ) as Promise<{ id: string }>;
  return { ...f, endpoint, read, execute };
}

describe("reboot authorization", () => {
  it("applies single-workstation reboot limits to embedded prompted reboot options", async () => {
    const f = await rebootFixture(true);
    f.policy.actions[0]!.maxEndpoints = 2;
    await expect(f.execute()).rejects.toThrow("exactly one workstation");
    expect(f.applyAutomation).not.toHaveBeenCalled();
    f.policy.actions[0]!.maxEndpoints = 1;
    const run = await f.execute();
    expect(f.service.get(run.id).reboot).toMatchObject({ verificationState: "pending" });
    await expect(f.execute()).rejects.toThrow("unsettled");
  });

  it.each([
    [["Other"], "endpoint_scope_mismatch"],
    [["IT", "Protected"], "endpoint_protected"],
  ] as const)("checks the newest inventory after reconciliation for %j", async (groups, code) => {
    const f = await rebootFixture();
    f.policy.globalTargetExclusions = [
      { organizationId: "org-1", endpointIds: [], groupNames: ["Protected"] },
    ];
    f.read
      .mockResolvedValueOnce([f.endpoint])
      .mockResolvedValueOnce([f.endpoint])
      .mockResolvedValueOnce([f.endpoint])
      .mockResolvedValueOnce([{ ...f.endpoint, group_membership: groups }]);
    expect(await f.execute()).toMatchObject({ state: "blocked", preflightFailure: { code } });
    expect(f.applyAutomation).not.toHaveBeenCalled();
  });

  it("honors a lowered concurrency limit at the last dispatch guard", async () => {
    const f = await rebootFixture();
    await f.execute();
    f.endpoint.id = "endpoint-2";
    const submit = vi.fn();
    f.client.applyAutomation = async (_org, _payload, guard) => {
      f.policy.rebootConcurrency = 1;
      guard?.();
      submit();
      return { id: "instance-2" };
    };
    expect(await f.execute()).toMatchObject({
      state: "blocked",
      preflightFailure: { stage: "dispatch", code: "execution_unresolved" },
    });
    expect(submit).not.toHaveBeenCalled();
  });
});

describe("reboot reconciliation", () => {
  it("keeps verified evidence intact on a later status read", async () => {
    const f = await rebootFixture();
    const { id } = await f.execute();
    f.endpoint.reboot_required = "No";
    await f.service.status(id, "user");
    const confirmed = f.service.get(id);
    expect(confirmed.reboot?.verificationState).toBe("verified");
    f.advance(31 * 60_000);
    await f.service.status(id, "user");
    expect(f.service.get(id).reboot).toEqual(confirmed.reboot);
  });

  it("releases an unconfirmed slot when a successful reboot target disappears", async () => {
    const f = await rebootFixture();
    const { id } = await f.execute();
    await f.service.status(id, "user");
    f.read.mockResolvedValue([]);
    f.advance(31 * 60_000);
    await f.service.reconcile();
    expect(f.service.get(id).reboot?.verificationState).toBe("unconfirmed");
    expect(f.service.availableRebootSlots("org-1")).toBe(f.policy.rebootConcurrency);
    f.service.observeReboot(id, { ...f.endpoint, reboot_required: "No" });
    expect(f.service.get(id).reboot).not.toHaveProperty("verifiedAt");
  });

  it("rotates bounded reconciliation across runs even if the first three remain unresolved", async () => {
    const f = await rebootFixture();
    const { id } = await f.execute();
    const original = f.service.get(id);
    for (let n = 2; n <= 4; n++) {
      f.store.save({
        ...original,
        id: randomUUID(),
        requestId: randomUUID(),
        instanceId: "instance-" + n,
      });
    }
    const resumed = new ExecutionService(f.client, () => f.policy, f.store, f.service.publicUrl);
    const get = f.get.getMockImplementation()!;
    f.get.mockImplementation(async (path) => {
      if (!path.endsWith("/instance-4")) throw new Error("Not available");
      return { ...(await get(path)), id: "instance-4" };
    });
    f.get.mockClear();
    await resumed.reconcile();
    expect(f.get).toHaveBeenCalledTimes(3);
    await resumed.reconcile();
    expect(resumed.allRuns().find((run) => run.instanceId === "instance-4")?.state).toBe(
      "succeeded",
    );
  });
});
