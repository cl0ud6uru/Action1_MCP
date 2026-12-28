import { expect, it, vi } from "vitest";
import type { Action1Client } from "../src/action1/client.js";
import { getPatchReadiness, readinessSchema } from "../src/action1/patchReadiness.js";
import { Action1Error } from "../src/errors.js";

const input = readinessSchema.parse({
  groupIds: ["a", "b"],
  deadline: "2099-02-01T00:00:00+02:00",
});
const group = { id: "a", name: "A" };
const workstation = {
  id: "workstation",
  name: "PC",
  OS: "Windows 11",
  reboot_required: "No",
  status: "Connected",
};
const server = {
  id: "server",
  name: "Server",
  OS: "Windows Server 2025",
  reboot_required: "Yes",
  status: "Disconnected",
};
const other = { id: "outside", name: "PC", user: "private" };
const update = (id: string, deadline: string | null, changes: Record<string, unknown> = {}) => ({
  id,
  name: id + " package",
  reboot_needed: "Never",
  versions: [
    {
      id: "v1",
      version: "1",
      security_severity: "Critical",
      approval_status: "Approved",
      update_sla_deadline: deadline,
      ...changes,
    },
  ],
});
const setup = (
  updates: unknown[],
  endpoints: (id: string) => unknown,
  members: unknown[] = [server, workstation],
) => {
  const get = vi.fn(async (path: string) => {
    if (path === "endpoints/groups/org/a") return group;
    if (path === "endpoints/groups/org/b") return { id: "b", name: "B" };
    if (path.endsWith("/contents")) return { items: members };
    if (path === "updates/org") return { items: updates };
    if (path.endsWith("/endpoints")) return endpoints(path.split("/")[2]!);
    throw new Error("Unexpected route");
  });
  return { get, client: { get } as unknown as Action1Client };
};

it("joins multiple groups by endpoint ID and prioritizes exact severity by SLA with separate risk signals", async () => {
  const { client, get } = setup(
    [
      update("later", "2099-02-01T00:00:00Z"),
      update("declined", "2000-01-01_01-00-00", {
        scoped_approvals: [{ type: "Enterprise", status: "Declined" }],
      }),
      update("soon", "2099-01-31T22:00:00Z", {
        approval_status: "New",
        scoped_approvals: [
          { type: "Organization", organization_id: "org", status: "Approved" },
          { type: "Organization", organization_id: "other", status: "Declined" },
        ],
        security_CVE: "CVE-2026-0001",
      }),
      update("no-target", "2099-01-31"),
    ],
    (id) => ({
      items: id === "soon" ? [server, other] : id === "no-target" ? [other] : [workstation],
    }),
  );
  const result = await getPatchReadiness(client, "org", input);
  expect(get).toHaveBeenCalledWith("updates/org", {
    security_severity: "Critical",
    only_latest: "yes",
    from: 0,
    limit: 100,
  });
  expect(result).toMatchObject({
    complete: true,
    targetCount: 2,
    scan: { checked: 4, scanned: 4 },
    candidates: [
      { packageId: "declined", decisionState: "blocked", deadlineRisk: "overdue" },
      {
        packageId: "soon",
        versionId: "v1",
        decisionState: "review",
        effectiveApproval: "Approved",
        deadlineRisk: "due_by_deadline",
        securityCves: ["CVE-2026-0001"],
        targets: {
          affectedCount: 1,
          offlineIds: ["server"],
          serverIds: ["server"],
          rebootIds: ["server"],
        },
      },
      { packageId: "later", decisionState: "ready", deadlineRisk: "after_deadline" },
    ],
  });
  expect(JSON.stringify(result)).not.toContain("outside");
});

it("retains unknown group impact when an affected-endpoint page is incomplete or fails", async () => {
  const { client } = setup([update("partial", null), update("failed", null)], (id) => {
    if (id === "failed") throw new Error("private upstream body");
    return { items: [other], total_items: 2 };
  });
  const result = await getPatchReadiness(client, "org", input);
  expect(result).toMatchObject({
    complete: false,
    issues: [{ source: "affectedEndpoints", id: "failed" }],
    candidates: [
      {
        packageId: "partial",
        decisionState: "unknown",
        targets: { affectedCount: null, observedAffectedCount: 0 },
      },
      {
        packageId: "failed",
        deadlineRisk: "unknown",
        targets: { complete: false, affectedCount: null },
      },
    ],
  });
  expect(JSON.stringify(result)).not.toContain("private");
  const filtered = await getPatchReadiness(client, "org", { ...input, includeUnknown: false });
  expect(filtered.complete).toBe(false);
  expect(filtered.candidates.map((c) => c.packageId)).toEqual(["failed"]);
});

it("bounds membership pages, treats counts as lower bounds and prevents a false zero on unresolved groups", async () => {
  const get = vi
    .fn()
    .mockResolvedValueOnce(group)
    .mockResolvedValueOnce({ items: [server], total_items: 4 })
    .mockResolvedValueOnce({ items: [workstation], total_items: 4 })
    .mockResolvedValueOnce({ items: [other], total_items: 4 })
    .mockResolvedValueOnce({ id: "not-b", name: "Other group" })
    .mockResolvedValueOnce({ items: [update("p", "2099-01-01")] })
    .mockResolvedValueOnce({ items: [workstation] });
  const result = await getPatchReadiness({ get } as unknown as Action1Client, "org", input);
  expect(get).toHaveBeenCalledTimes(7);
  expect(result).toMatchObject({
    complete: false,
    targetCount: null,
    observedTargetCount: 3,
    groupComplete: false,
    candidates: [
      { targets: { affectedCount: null, observedAffectedCount: 1 }, decisionState: "unknown" },
    ],
  });
});

it("limits impact reads to five earliest valid candidates and skips mismatched IDs and ambiguous versions", async () => {
  const base = update("bad", null);
  const { client, get } = setup(
    [
      { ...base, organization_id: "different-org" },
      { ...base, versions: [...base.versions, ...base.versions] },
      update("wrong-severity", "2000-01-01", { security_severity: "Important" }),
      ...Array.from({ length: 8 }, (_, i) => update("p" + i, `2099-01-0${8 - i}`)),
    ],
    () => ({ items: [workstation] }),
  );
  const result = await getPatchReadiness(client, "org", input);
  expect(result).toMatchObject({
    complete: false,
    scan: { checked: 5, scanned: 11 },
    issues: [{ code: "inconsistent_rows" }],
  });
  expect(result.candidates.map((c) => c.packageId)).toEqual(["p7", "p6", "p5", "p4", "p3"]);
  expect(get).toHaveBeenCalledTimes(10);
});

it("stops after throttling and keeps valid evidence from earlier reads", async () => {
  const { client, get } = setup(
    ["p1", "p2", "p3"].map((id) => update(id, "2099-01-01")),
    (id) => {
      if (id === "p2") throw new Action1Error("ACTION1_RATE_LIMITED", "retry", true, 429);
      return { items: [workstation] };
    },
  );
  const result = await getPatchReadiness(client, "org", input);
  expect(get).toHaveBeenCalledTimes(7);
  expect(result).toMatchObject({
    complete: false,
    candidates: [
      { packageId: "p1", targets: { affectedCount: 1 } },
      { packageId: "p2", targets: { affectedCount: null } },
    ],
    issues: [{ source: "affectedEndpoints", code: "ACTION1_RATE_LIMITED" }],
  });
});

it("validates distinct group IDs, exact severity and time zone before any reads", () => {
  for (const change of [
    { groupIds: [] },
    { groupIds: ["a", "a"] },
    { groupIds: ["all"] },
    { deadline: "2030-01-01T00:00:00" },
    { severity: "All" },
    { allowReboots: true },
  ])
    expect(readinessSchema.safeParse({ ...input, ...change }).success).toBe(false);
});
it("accepts an untyped organization approval only with its exact ID and keeps ambiguous state unknown", async () => {
  const { client } = setup(
    [
      update("exact", "2099-01-01", {
        approval_status: "New",
        scoped_approvals: [{ organization_id: "org", status: "Approved" }],
      }),
      update("unscoped", "2099-01-01", { scoped_approvals: [{ status: "Approved" }] }),
      update("ambiguous", "2099-01-01", {
        scoped_approvals: [
          { organization_id: "org", status: "Approved" },
          { organization_id: "org", status: "Declined" },
        ],
      }),
      update("unknown", "2099-01-01", {
        scoped_approvals: [{ organization_id: "org", status: "Unknown" }],
      }),
    ],
    () => ({ items: [workstation] }),
  );
  const observed = await getPatchReadiness(client, "org", input);
  expect(observed.candidates.map((c) => c.effectiveApproval)).toEqual([
    "Approved",
    null,
    null,
    null,
  ]);
  const filtered = await getPatchReadiness(client, "org", { ...input, includeUnknown: false });
  expect(filtered.candidates.map((c) => c.packageId)).toEqual(["exact"]);
  expect(filtered.complete).toBe(false);
});

it("never turns an unknown connection state into a ready or complete response", async () => {
  const { client } = setup([update("p", "2099-01-01")], () => ({ items: [workstation] }), [
    { ...workstation, status: "Unknown" },
  ]);
  const result = await getPatchReadiness(client, "org", input);
  expect(result).toMatchObject({
    complete: false,
    candidates: [{ decisionState: "unknown", targets: { unknownCount: 1 } }],
  });
  const filtered = await getPatchReadiness(client, "org", { ...input, includeUnknown: false });
  expect(filtered).toMatchObject({ complete: false, candidates: [] });
});

it("retains completed evidence and stops new lookups after the 30 second budget", async () => {
  vi.useFakeTimers();
  try {
    const { client } = setup(
      ["first", "second", "third"].map((id) => update(id, "2099-01-01")),
      (id) => {
        vi.advanceTimersByTime(id === "first" ? 21_000 : 10_000);
        return { items: [workstation] };
      },
    );
    const result = await getPatchReadiness(client, "org", input);
    expect(result).toMatchObject({
      complete: false,
      scan: { checked: 2 },
      issues: [{ source: "affectedEndpoints", code: "time_budget" }],
    });
  } finally {
    vi.useRealTimers();
  }
});
