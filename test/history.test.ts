import { expect, it, vi } from "vitest";
import type { Action1Client } from "../src/action1/client.js";
import { listAutomationHistory } from "../src/action1/history.js";
import { Action1Error } from "../src/errors.js";

const run = {
  id: "instance",
  name: "Patch",
  start_time: "2026-01-01_01-02-03",
  status: "Success",
  endpoints: [{ type: "Endpoint", id: "e1", name: "PC.example.test", secret: "hidden" }],
  actions: [{ script_text: "hidden" }],
};
function setup(...rows: unknown[]) {
  const get = vi.fn().mockResolvedValue({ items: rows, total_items: rows.length });
  const client = {
    get,
    isSameApiOrigin: (url: URL) => url.origin === "https://local.test",
  } as unknown as Action1Client;
  return { get, client };
}

it.each([
  "/API/automations/schedules/org/s",
  "https://local.test/api/4.0/automations/schedules/org/s",
])("matches schedule references and projects paired target evidence from %s", async (schedule) => {
  const { get, client } = setup({ ...run, schedule });
  const result = await listAutomationHistory(client, "org", {
    automationId: "s",
    endpointId: "e1",
    endpointName: "pc",
    startedAfter: "2026-01-01T00:00:00Z",
    startedBefore: "2026-01-02T00:00:00Z",
  });
  expect(result).toMatchObject({
    available: true,
    complete: true,
    runs: [
      {
        automationId: "s",
        runId: "instance",
        targetEndpoints: ["PC.example.test"],
        targetDetails: [{ id: "e1", name: "PC.example.test" }],
      },
    ],
  });
  expect(get).toHaveBeenCalledExactlyOnceWith("/automations/instances/org", {
    endpoint_id: "e1",
    from: 0,
    limit: 100,
  });
  expect(JSON.stringify(result)).not.toMatch(/hidden|local\.test|script_text|\/schedules\//);
});

it("requires IDs to be exact and both filters to match the same device", async () => {
  const { client } = setup({ ...run, endpoints: [...run.endpoints, { id: "e2", name: "Other" }] });
  for (const query of [
    { endpointId: "e1.local" },
    { endpointName: "pc.another.test" },
    { endpointId: "e1", endpointName: "Other" },
  ]) {
    expect(await listAutomationHistory(client, "org", query)).toMatchObject({
      complete: true,
      runs: [],
    });
  }
});

it.each([
  { schedule: "https://other.test/api/4.0/automations/schedules/org/s" },
  { schedule: "/API/automations/schedules/wrong/s" },
  { schedule: "/API/automations/schedules/org/s?secret=hidden" },
  { schedule: "/API/automations/schedules/org/%2F" },
  { schedule: "/API/automations/schedules/org/ALL" },
  { schedule: "/API/automations/schedules/org/s", schedule_id: "conflict" },
  { organization_id: "other" },
])(
  "rejects invalid scope or conflicting schedule references without exposing source data",
  async (bad) => {
    const { client, get } = setup({ ...run, ...bad });
    const result = await listAutomationHistory(client, "org", {});
    expect(result).toMatchObject({ available: false, complete: false, runs: [] });
    expect(JSON.stringify(result)).not.toMatch(/hidden|other\.test|\/schedules\//);
    expect(get).toHaveBeenCalledTimes(1);
  },
);

it("marks missing matching evidence as partial and never equates group IDs to endpoint IDs", async () => {
  const { client } = setup({
    ...run,
    endpoints: [
      { id: "e1", type: "EndpointGroup" },
      { id: "e1", name: "hidden", organization_id: "other" },
      { id: "e1", name: "hidden", scope: { organization_id: "other" } },
      { id: "e1", name: "hidden", organization_ids: ["org", "other"] },
    ],
  });
  for (const query of [{ automationId: "s" }, { endpointId: "e1" }, { endpointName: "hidden" }]) {
    expect(await listAutomationHistory(client, "org", query)).toMatchObject({
      available: true,
      complete: false,
      runs: [],
      warnings: [expect.stringContaining("Excluded")],
    });
  }
});

it("resumes a filtered page, rejects a changed scope and keeps confirmed rows after a later failure", async () => {
  const { client, get } = setup();
  get
    .mockResolvedValueOnce({ items: [run], total_items: 2 })
    .mockResolvedValueOnce({ items: [{ ...run, id: "run-2", status: "Error" }], total_items: 2 });
  const first = await listAutomationHistory(client, "org", { status: "Error" }, 1);
  expect(first).toMatchObject({ runs: [], complete: false, nextCursor: expect.any(String) });
  await expect(
    listAutomationHistory(client, "org", { status: "Success" }, 1, first.nextCursor!),
  ).rejects.toThrow(/cursor/i);
  const next = await listAutomationHistory(
    client,
    "org",
    { status: "Error" },
    1,
    first.nextCursor!,
  );
  expect(next).toMatchObject({ offset: 1, nextCursor: null, runs: [{ runId: "run-2" }] });
  get
    .mockResolvedValueOnce({ items: [run], total_items: 2 })
    .mockRejectedValueOnce(new Action1Error("ACTION1_API_ERROR", "hidden body"));
  const partial = await listAutomationHistory(client, "org", {});
  expect(partial).toMatchObject({
    complete: false,
    nextCursor: expect.any(String),
    runs: [{ runId: "instance" }],
  });
  expect(JSON.stringify(partial)).not.toContain("hidden");
});
