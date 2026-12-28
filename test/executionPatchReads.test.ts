import { describe, expect, it, vi } from "vitest";
import type { PatchHooks } from "../src/execution/service.js";
import { fixture } from "./executionFixtures.js";

const context = { jobId: "job", stepId: "step" };
const workstation = {
  id: "endpoint-1",
  group_membership: ["Workstations"],
  status: "Connected",
  os: "Windows 11",
};

async function patchFixture(mode: "human" | "agent", reboot = false) {
  const f = await fixture(mode);
  const validate = vi.fn<PatchHooks["validate"]>(async () => undefined);
  f.service.setPatchHooks({
    actions: (_context, _entry, actions) =>
      reboot ? [{ template_id: "reboot", params: {} }] : actions,
    validate,
    guard: () => undefined,
    standaloneGuard: () => undefined,
  });
  const entry = f.policy.actions[0]!;
  entry.maxEndpoints = 1;
  entry.allowedEndpointIds = [];
  entry.allowedGroupNames = ["Workstations"];
  const read = vi.mocked(f.client.getAllPages);
  read.mockResolvedValue([workstation]);
  return { ...f, entry, read, validate };
}

describe("patch dispatch inventory", () => {
  it.each(["human", "agent"] as const)(
    "passes only the complete final %s preflight inventory and never journals fleet rows",
    async (mode) => {
      const f = await patchFixture(mode);
      const current = [workstation, { id: "other-workstation", status: "Disconnected" }];
      f.read.mockResolvedValueOnce([workstation]).mockResolvedValueOnce(current);
      const run = (await f.service.patchRun(f.input, "client", context)) as { id: string };
      if (mode === "human") {
        expect(f.validate).not.toHaveBeenCalled();
        await f.service.decide(run.id, true, "admin");
      }
      expect(f.read).toHaveBeenCalledTimes(2);
      expect(f.read).toHaveBeenLastCalledWith(
        "endpoints/managed/org-1",
        { fields: "*", limit: 100 },
        2000,
        true,
      );
      expect(f.validate).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({ id: run.id }),
        current,
      );
      expect(f.applyAutomation).toHaveBeenCalledTimes(1);
      expect(JSON.stringify(f.store.all())).not.toContain("other-workstation");
    },
  );

  it("leaves the patch hook responsible for inventory when only endpoint IDs are checked", async () => {
    const f = await patchFixture("agent");
    f.entry.allowedEndpointIds = ["endpoint-1"];
    await f.service.patchRun(f.input, "client", context);
    expect(f.read).not.toHaveBeenCalled();
    expect(f.validate).toHaveBeenCalledExactlyOnceWith(expect.anything(), undefined);
  });

  it("blocks a newly protected endpoint before patch validation", async () => {
    const f = await patchFixture("human");
    f.entry.allowedEndpointIds = ["endpoint-1"];
    f.policy.globalTargetExclusions = [
      { organizationId: "org-1", endpointIds: [], groupNames: ["Protected"] },
    ];
    const run = (await f.service.patchRun(f.input, "client", context)) as { id: string };
    f.read.mockResolvedValue([{ ...workstation, group_membership: ["Protected"] }]);
    await f.service.decide(run.id, true, "admin");
    expect(f.service.get(run.id).preflightFailure).toMatchObject({
      stage: "targets",
      code: "endpoint_protected",
    });
    expect(f.validate).not.toHaveBeenCalled();
    expect(f.applyAutomation).not.toHaveBeenCalled();
  });

  it("fails closed when the final inventory is truncated", async () => {
    const f = await patchFixture("agent");
    f.read
      .mockResolvedValueOnce([workstation])
      .mockResolvedValueOnce(Array(2000).fill(workstation));
    const run = await f.service.patchRun(f.input, "client", context);
    expect(run).toMatchObject({
      state: "blocked",
      preflightFailure: { stage: "targets", code: "inventory_incomplete" },
    });
    expect(f.validate).not.toHaveBeenCalled();
    expect(f.applyAutomation).not.toHaveBeenCalled();
  });

  it("uses the newer reboot eligibility inventory after reconciliation", async () => {
    const f = await patchFixture("agent", true);
    const reboot = { ...workstation, reboot_required: "Yes" };
    const latest = [{ ...reboot, name: "Current name" }];
    f.read
      .mockResolvedValueOnce([reboot])
      .mockResolvedValueOnce([reboot])
      .mockResolvedValueOnce([reboot])
      .mockResolvedValueOnce(latest);
    await f.service.patchRun(f.input, "client", context);
    expect(f.validate).toHaveBeenCalledExactlyOnceWith(expect.anything(), latest);
    expect(f.applyAutomation).toHaveBeenCalledTimes(1);
  });
});
