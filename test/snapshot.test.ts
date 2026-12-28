import { describe, expect, it } from "vitest";
import { snapshot } from "../src/execution/snapshot.js";
import { policySchema } from "../src/execution/policy.js";
import { fixture } from "./executionFixtures.js";

describe("review snapshots", () => {
  it("defaults execution policy reboot concurrency to three", () => {
    expect(policySchema.parse({ version: 1, enabled: false, actions: [] }).rebootConcurrency).toBe(
      3,
    );
    expect(() =>
      policySchema.parse({ version: 1, enabled: false, rebootConcurrency: 11, actions: [] }),
    ).toThrow();
  });
  it("returns the Action1 display name without disturbing the pinned hash", async () => {
    const f = await fixture();
    const result = await snapshot(f.client, {
      kind: "script",
      organizationId: "org-1",
      sourceId: "script-1",
    });
    expect(result.sourceName).toBe("Service status");
    // sourceName is return-only metadata for the admin UI and must never become a
    // fingerprint input: this literal is the hash pinned before it was added, so a
    // change here means every hash already stored in an execution policy is stale.
    expect(result.definitionHash).toBe(
      "ada3147346f4854f1ef7910af957ed0732dc93c97801fda18d67916719f3cd3e",
    );
  });
  it("includes a valid language even for the empty script condition", async () => {
    const f = await fixture();
    const result = await snapshot(f.client, {
      kind: "script",
      organizationId: "org-1",
      sourceId: "script-1",
    });
    expect(result.actions[0]!.params).toMatchObject({
      condition_script_text: "",
      condition_script_language: "PowerShell",
    });
  });
  const source = { kind: "automation" as const, organizationId: "org-1", sourceId: "automation-1" };
  function schedule(actions: unknown[]) {
    return {
      id: "automation-1",
      name: "Example",
      settings: "DISABLED",
      retry_minutes: "1440",
      endpoints: [{ id: "all", type: "EndpointGroup" }],
      actions,
    };
  }
  it("inlines library dependencies and detects edits without relying on names or tags", async () => {
    const f = await fixture();
    const automation = schedule([
      {
        name: "Service",
        template_id: "run_script",
        params: {
          run_script_id: "script-1",
          run_script_params: f.script.params,
          reboot_options: { auto_reboot: "no" },
        },
      },
    ]);
    f.get.mockImplementation(
      async (path) => structuredClone(path.startsWith("scripts/") ? f.script : automation) as never,
    );
    const first = await snapshot(f.client, source);
    expect(first.actions[0]!.params).toMatchObject({
      condition_script_text: "",
      condition_script_language: "PowerShell",
    });
    expect(JSON.stringify(first.actions)).not.toContain("run_script_id");
    expect(JSON.stringify(first.actions)).toContain("Get-Service");
    f.script.script_text = "Restart-Computer";
    expect((await snapshot(f.client, source)).definitionHash).not.toBe(first.definitionHash);
    expect(JSON.stringify(first.actions)).not.toContain("Restart-Computer");
  });
  it.each(["deploy_package", "uninstall_program", "update_ring", "unknown"])(
    "rejects unsupported action %s",
    async (template_id) => {
      const f = await fixture();
      f.get.mockResolvedValue(schedule([{ name: "Unsafe", template_id, params: {} }]) as never);
      await expect(snapshot(f.client, source)).rejects.toThrow();
    },
  );
  it.each(["All", "MatchingFilters"])("rejects broad patch scope %s", async (scope) => {
    const f = await fixture();
    f.get.mockResolvedValue(
      schedule([
        {
          name: "Updates",
          template_id: "deploy_update",
          params: { scope, reboot_options: { auto_reboot: "no" } },
        },
      ]) as never,
    );
    await expect(snapshot(f.client, source)).rejects.toThrow();
  });
  it("requires exact patch versions and preserves Action1 update approval", async () => {
    const f = await fixture();
    const params = {
      scope: "Specified",
      packages: [{ "package-1": "1.2.3" }],
      reboot_options: { auto_reboot: "no" },
    };
    f.get.mockResolvedValue(
      schedule([{ name: "Updates", template_id: "deploy_update", params }]) as never,
    );
    const result = await snapshot(f.client, source);
    expect(result.actions[0]!.params).toMatchObject({
      require_update_approval: "yes",
      automatic_approve_updates: "no",
    });
    params.packages[0]!["package-1"] = "latest";
    await expect(snapshot(f.client, source)).rejects.toThrow();
  });
  it("accepts only prompted native reboot actions with consistent prompt fields", async () => {
    const f = await fixture();
    const rebootOptions = {
      auto_reboot: "yes",
      show_message: "yes",
      message_text: "Please save your work before this computer restarts.",
      timeout: 30,
    };
    const params = {
      display_summary: "show message and give users time to finish work",
      show_message: "yes",
      message_text: rebootOptions.message_text,
      timeout: rebootOptions.timeout,
      reboot_options: rebootOptions,
    };
    f.get.mockResolvedValue(schedule([{ name: "Reboot", template_id: "reboot", params }]) as never);
    const result = await snapshot(f.client, source);
    expect(result.actions[0]!.params).toEqual(params);

    params.message_text = "Conflicting prompt";
    await expect(snapshot(f.client, source)).rejects.toThrow("Reboot prompt fields must agree");
    params.message_text = rebootOptions.message_text;
    params.show_message = "no";
    await expect(snapshot(f.client, source)).rejects.toThrow();
  });
  it("rejects duplicate entries and credential parameters", async () => {
    const f = await fixture();
    expect(() =>
      policySchema.parse({ ...f.policy, actions: [...f.policy.actions, ...f.policy.actions] }),
    ).toThrow();
    f.policy.actions[0]!.parameters = { Password: ["secret"] };
    expect(() => policySchema.parse(f.policy)).toThrow();
  });
});
