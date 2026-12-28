import { describe, expect, it, vi } from "vitest";
import { Action1Error } from "../src/errors.js";
import { ExecutionRejection, preflightFailure } from "../src/execution/rejections.js";
import { ExecutionService } from "../src/execution/service.js";
import { fixture } from "./executionFixtures.js";

describe("execution preflight diagnostics", () => {
  it.each([
    [10, 10],
    [45, 30],
  ])(
    "bounds the human patch preview at the action limit for a %i-minute step",
    async (minutes, expected) => {
      const f = await fixture();
      f.service.setPatchHooks({
        actions: (_context, _entry, actions) => actions,
        validate: async () => undefined,
        guard: () => undefined,
        standaloneGuard: () => undefined,
      });
      const view = await f.service.patchRun(f.input, "client", {
        jobId: "job",
        stepId: "step",
        executionWindowMinutes: minutes,
      });
      expect(view).toMatchObject({ state: "pending", executionWindowMinutes: expected });
      expect(f.store.all()[0]!.payload.retry_minutes).toBe(String(expected));
      expect(f.applyAutomation).not.toHaveBeenCalled();
    },
  );

  it.each([
    ["policy", "policy_changed"],
    ["definition", "definition_changed"],
    ["targets", "endpoint_scope_mismatch"],
  ])("identifies the failing %s check without dispatching", async (stage, code) => {
    const f = await fixture();
    const { id } = (await f.service.prepare(f.input, "client")) as { id: string };
    if (stage === "policy") f.policy.enabled = false;
    if (stage === "definition") f.script.script_text = "changed";
    if (stage === "targets") {
      const get = f.get.getMockImplementation()!;
      f.get.mockImplementation(async (path) =>
        path.startsWith("endpoints/") ? { id: "another", name: "Other" } : get(path),
      );
    }
    await f.service.decide(id, true, "admin");
    expect(f.service.view(id, "client")).toMatchObject({
      state: "blocked",
      preflightFailure: { stage, code },
    });
    expect(f.applyAutomation).not.toHaveBeenCalled();
  });

  it("persists only safe provider evidence across restart and request-ID recovery", async () => {
    const f = await fixture();
    const { id } = (await f.service.prepare(f.input, "client")) as { id: string };
    f.get.mockRejectedValueOnce(
      new Action1Error("ACTION1_RATE_LIMITED", "private response body", true, 429),
    );
    await f.service.decide(id, true, "admin");
    expect(JSON.stringify(f.store.all())).not.toContain("private response body");
    const restarted = new ExecutionService(f.client, () => f.policy, f.store, f.service.publicUrl);
    const expected = {
      state: "blocked",
      executionWindowMinutes: 30,
      preflightFailure: {
        stage: "definition",
        code: "ACTION1_RATE_LIMITED",
        httpStatus: 429,
        providerRetryable: true,
      },
    };
    expect(restarted.summaryByRequestId(f.input.requestId, "client")).toMatchObject(expected);
    expect(await restarted.status(id, "client")).toMatchObject(expected);
    await expect(restarted.decide(id, true, "admin")).rejects.toThrow("no longer pending");
    expect(f.applyAutomation).not.toHaveBeenCalled();
  });

  it("does not expose arbitrary exception text, codes, or details", () => {
    for (const error of [
      new Error("private response body"),
      new ExecutionRejection("private code", "private response body"),
      new ExecutionRejection("constructor", "private response body"),
      new ExecutionRejection("inventory_conflict", "private response body", { script: "private" }),
    ]) {
      const failure = preflightFailure(error);
      expect(failure.stage).toBe("preparation");
      expect(failure.code).toBe(
        error instanceof ExecutionRejection && error.code === "inventory_conflict"
          ? "inventory_conflict"
          : "request_rejected",
      );
      expect(JSON.stringify(failure)).not.toContain("private");
    }
  });

  it("distinguishes a final local veto from an uncertain submission after the guard", async () => {
    for (const expire of [true, false]) {
      const f = await fixture("agent");
      const submit = vi.fn();
      f.client.applyAutomation = async (_org, _payload, guard) => {
        if (expire) f.advance(16 * 60_000);
        guard?.();
        submit();
        throw new Action1Error("ACTION1_API_ERROR", "private response body", true, 503);
      };
      const view = await f.service.execute(f.input, "client");
      expect(view).toMatchObject(
        expire
          ? {
              state: "blocked",
              preflightFailure: { stage: "dispatch", code: "approval_expired" },
            }
          : { state: "unknown" },
      );
      if (!expire) expect(f.store.all()[0]).not.toHaveProperty("preflightFailure");
      await f.service.execute(f.input, "client");
      expect(submit).toHaveBeenCalledTimes(expire ? 0 : 1);
      expect(JSON.stringify(f.store.all())).not.toContain("private response body");
    }
  });
});
