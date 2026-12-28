import { describe, expect, it } from "vitest";
import { fixture } from "./executionFixtures.js";
import { policySchema } from "../src/execution/policy.js";

describe("Action1 execution window", () => {
  it.each(["human", "agent"] as const)("uses a nonzero deadline in %s mode", async (mode) => {
    const f = await fixture(mode);
    const view = (await (mode === "agent"
      ? f.service.execute(f.input, "mcp-client")
      : f.service.prepare(f.input, "mcp-client"))) as { id: string };
    if (mode === "human") await f.service.decide(view.id, true, "admin");
    expect(f.service.get(view.id).payload.retry_minutes).toBe("30");
    expect(f.service.view(view.id)).toMatchObject({ executionWindowMinutes: 30 });
    expect(f.applyAutomation).toHaveBeenCalledTimes(1);
  });
  it("uses the administrator's deadline and rejects agent overrides", async () => {
    const f = await fixture("agent");
    f.policy.actions[0]!.executionWindowMinutes = 10;
    const view = (await f.service.execute(f.input, "mcp-client")) as { id: string };
    expect(f.service.get(view.id).payload.retry_minutes).toBe("10");
    await expect(
      f.service.execute(
        { ...f.input, executionWindowMinutes: 1440 } as typeof f.input,
        "mcp-client",
      ),
    ).rejects.toThrow();
  });
  it.each([0, -1, 1.5, 1441, "30"])("rejects invalid policy deadline %j", async (value) => {
    const f = await fixture();
    expect(() =>
      policySchema.parse({
        ...f.policy,
        actions: [{ ...f.policy.actions[0], executionWindowMinutes: value }],
      }),
    ).toThrow();
  });
  it("blocks a pending plan if its deadline changes", async () => {
    const f = await fixture();
    const view = (await f.service.prepare(f.input, "mcp-client")) as { id: string };
    f.policy.actions[0]!.executionWindowMinutes = 60;
    await f.service.decide(view.id, true, "admin");
    expect(f.service.get(view.id).state).toBe("blocked");
    expect(f.applyAutomation).not.toHaveBeenCalled();
  });
});
