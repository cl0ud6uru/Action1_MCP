import { describe, expect, it, vi } from "vitest";
import { policySchema } from "../src/execution/policy.js";
import { fixture } from "./executionFixtures.js";

async function groupFixture() {
  const f = await fixture();
  f.policy.actions[0]!.allowedEndpointIds = [];
  f.policy.actions[0]!.allowedGroupNames = ["MCP Diagnostics"];
  const inventory: Record<string, unknown>[] = [
    { id: "endpoint-1", group_membership: [{ name: "MCP Diagnostics" }] },
  ];
  vi.mocked(f.client.getAllPages).mockImplementation(async () => structuredClone(inventory));
  return { ...f, inventory };
}

describe("execution group authorization", () => {
  it("accepts group-only policy and preserves endpoint-only policy", async () => {
    const f = await groupFixture();
    expect(policySchema.parse(f.policy).actions[0]!.allowedGroupNames).toEqual(["MCP Diagnostics"]);
    const action = { ...f.policy.actions[0], allowedEndpointIds: ["endpoint-1"] };
    delete (action as Record<string, unknown>).allowedGroupNames;
    expect(
      policySchema.parse({ ...f.policy, actions: [action] }).actions[0]!.allowedGroupNames,
    ).toEqual([]);
    expect(() =>
      policySchema.parse({ ...f.policy, actions: [{ ...action, allowedEndpointIds: [] }] }),
    ).toThrow();
  });

  it.each(["*", "Servers?", "all", "ALL", " MCP Diagnostics", "", "Group\nName"])(
    "rejects ambiguous group scope %j",
    async (name) => {
      const f = await groupFixture();
      f.policy.actions[0]!.allowedGroupNames = [name];
      expect(() => policySchema.parse(f.policy)).toThrow();
    },
  );

  it.each([[{ name: "MCP Diagnostics" }], ["MCP Diagnostics"]])(
    "authorizes native membership %j and pins exact targets",
    async (...memberships) => {
      const f = await groupFixture();
      f.inventory[0]!.group_membership = memberships;
      expect(f.service.list()).toMatchObject({
        actions: [{ allowedGroupNames: ["MCP Diagnostics"] }],
      });
      const run = (await f.service.prepare(f.input, "mcp-client")) as { id: string };
      expect(f.applyAutomation).not.toHaveBeenCalled();
      // New members after preparation must not expand the approved payload.
      f.inventory.push({ id: "endpoint-2", group_membership: ["MCP Diagnostics"] });
      await f.service.decide(run.id, true, "admin");
      expect(f.service.get(run.id).state).toBe("submitted");
      expect(f.service.get(run.id).payload.endpoints).toEqual([
        { id: "endpoint-1", type: "Endpoint" },
      ]);
      expect(f.client.getAllPages).toHaveBeenCalledTimes(2);
      expect(f.client.getAllPages).toHaveBeenCalledWith(
        "endpoints/managed/org-1",
        { fields: "*", limit: 100 },
        2000,
        true,
      );
    },
  );

  it.each([
    {},
    { group_membership: [] },
    { group_membership: ["mcp diagnostics"] },
    { group_membership: [{ id: "MCP Diagnostics" }] },
    { group_membership: "MCP Diagnostics" },
    { AD_security_groups: ["MCP Diagnostics"] },
    { group_membership: ["Other Group"], AD_security_groups: ["MCP Diagnostics"] },
  ])("fails closed for absent, malformed or nonmatching native membership %j", async (fields) => {
    const f = await groupFixture();
    f.inventory[0] = { id: "endpoint-1", ...fields };
    await expect(f.service.prepare(f.input, "mcp-client")).rejects.toThrow();
    expect(f.applyAutomation).not.toHaveBeenCalled();
  });

  it.each(["removed", "missing", "unavailable", "policy"])(
    "blocks %s at approval",
    async (change) => {
      const f = await groupFixture();
      const run = (await f.service.prepare(f.input, "mcp-client")) as { id: string };
      if (change === "removed") f.inventory[0]!.group_membership = [];
      if (change === "missing") f.inventory.length = 0;
      if (change === "unavailable")
        vi.mocked(f.client.getAllPages).mockRejectedValue(new Error("Unavailable"));
      if (change === "policy") f.policy.actions[0]!.allowedGroupNames = ["Other Group"];
      await f.service.decide(run.id, true, "admin");
      expect(f.service.get(run.id).state).toBe("blocked");
      expect(f.applyAutomation).not.toHaveBeenCalled();
    },
  );

  it("rejects duplicate and potentially truncated inventory", async () => {
    const f = await groupFixture();
    f.inventory.push({ ...f.inventory[0] });
    await expect(f.service.prepare(f.input, "mcp-client")).rejects.toThrow("Duplicate");
    f.inventory.splice(1);
    for (let i = 1; i < 2000; i++) f.inventory.push({ id: `endpoint-${i + 1}` });
    await expect(f.service.prepare(f.input, "mcp-client")).rejects.toThrow("truncated");
    expect(f.applyAutomation).not.toHaveBeenCalled();
  });

  it("allows an explicit endpoint independently of group membership", async () => {
    const f = await groupFixture();
    f.policy.actions[0]!.allowedEndpointIds = ["endpoint-1"];
    f.inventory.length = 0;
    const run = (await f.service.prepare(f.input, "mcp-client")) as { id: string };
    await f.service.decide(run.id, true, "admin");
    expect(f.service.get(run.id).state).toBe("submitted");
    expect(f.client.getAllPages).not.toHaveBeenCalled();
  });

  it("blocks globally protected endpoint IDs and group members", async () => {
    const endpoint = await fixture();
    endpoint.policy.globalTargetExclusions = [
      { organizationId: "org-1", endpointIds: ["endpoint-1"], groupNames: [] },
    ];
    await expect(endpoint.service.prepare(endpoint.input, "mcp-client")).rejects.toThrow(
      "global endpoint exclusion",
    );

    const group = await fixture();
    group.policy.globalTargetExclusions = [
      { organizationId: "org-1", endpointIds: [], groupNames: ["Protected"] },
    ];
    vi.mocked(group.client.getAllPages).mockResolvedValue([
      { id: "endpoint-1", group_membership: ["Protected"] },
    ]);
    await expect(group.service.prepare(group.input, "mcp-client")).rejects.toThrow(
      "global group exclusion",
    );
    expect(group.applyAutomation).not.toHaveBeenCalled();
  });

  it("blocks approval when a target becomes globally protected", async () => {
    const f = await fixture();
    const run = (await f.service.prepare(f.input, "mcp-client")) as { id: string };
    f.policy.globalTargetExclusions = [
      { organizationId: "org-1", endpointIds: ["endpoint-1"], groupNames: [] },
    ];
    await f.service.decide(run.id, true, "admin");
    expect(f.service.get(run.id).state).toBe("blocked");
    expect(f.applyAutomation).not.toHaveBeenCalled();
  });

  it("still checks endpoint identity and the per-run target bound", async () => {
    const f = await groupFixture();
    f.policy.actions[0]!.maxEndpoints = 1;
    await expect(
      f.service.prepare({ ...f.input, endpointIds: ["endpoint-1", "endpoint-2"] }, "mcp-client"),
    ).rejects.toThrow("scope");
    await expect(
      f.service.prepare({ ...f.input, endpointIds: ["endpoint-1", "endpoint-1"] }, "mcp-client"),
    ).rejects.toThrow("scope");
    f.get.mockResolvedValue({ id: "wrong-endpoint", name: "Wrong endpoint" });
    await expect(f.service.prepare(f.input, "mcp-client")).rejects.toThrow("identity");
    expect(f.applyAutomation).not.toHaveBeenCalled();
  });
});

it.each([
  { organization_id: "other" },
  { scope: { organization_id: "other" } },
  { endpoint_id: "other" },
  { ok: false },
])("blocks approval if updated inventory contradicts target scope %j", async (fields) => {
  const f = await groupFixture();
  const run = (await f.service.prepare(f.input, "mcp-client")) as { id: string };
  Object.assign(f.inventory[0]!, fields);
  await f.service.decide(run.id, true, "admin");
  expect(f.service.get(run.id).state).toBe("blocked");
  expect(f.applyAutomation).not.toHaveBeenCalled();
});
