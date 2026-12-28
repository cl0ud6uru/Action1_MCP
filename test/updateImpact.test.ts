import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { expect, it, vi } from "vitest";
import type { Action1Client } from "../src/action1/client.js";
import { getGroupMembers, getUpdateImpact, impactSchema } from "../src/action1/updateImpact.js";
import { Action1Error } from "../src/errors.js";
import { Logger } from "../src/logger.js";
import { registerUpdateTools } from "../src/tools/updateTools.js";

const query = impactSchema.parse({ packageId: "Browser, (64 bit)", versionId: "v1" });
const repository = {
  id: query.packageId,
  name: "Browser",
  versions: [
    { id: "v0", version: "1" },
    {
      id: "v1",
      organization_id: "all",
      configuration: { version: "2", release_date: "2027-01-01" },
      security_CVE: "CVE-2027-1234,CVE-2027-1235",
      notes: "untrusted",
    },
  ],
};
const device = { id: "dev-1", name: "Server", installed_version: "1", user: "someone private" };
const asClient = (get: unknown) => ({ get }) as Action1Client;

it("registers strict, read-only tools and projects exact v4 update impact through MCP", async () => {
  const get = vi
    .fn()
    .mockResolvedValueOnce(repository)
    .mockResolvedValueOnce({ items: [device] });
  const server = new McpServer({ name: "test", version: "1" });
  registerUpdateTools(server, asClient(get), async () => "org", new Logger("error"));
  const client = new Client({ name: "test", version: "1" });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([client.connect(a), server.connect(b)]);
  try {
    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name)).toEqual([
      "action1_get_update_impact",
      "action1_get_patch_readiness",
    ]);
    for (const tool of tools) {
      expect(tool.annotations?.readOnlyHint).toBe(true);
      expect(tool.inputSchema.additionalProperties).toBe(false);
      expect(tool.outputSchema?.type).toBe("object");
    }
    for (const args of [
      { ...query, packageId: "../route" },
      { ...query, script: "irrelevant" },
      { ...query, versionId: "all" },
    ]) {
      const rejected = await client.callTool({
        name: "action1_get_update_impact",
        arguments: args,
      });
      expect(rejected.isError).toBe(true);
    }
    expect(get).not.toHaveBeenCalled();
    const result = await client.callTool({ name: "action1_get_update_impact", arguments: query });
    expect(result.structuredContent).toMatchObject({
      ok: true,
      data: {
        complete: true,
        affectedEndpointCount: 1,
        update: {
          packageId: query.packageId,
          versionId: "v1",
          version: "2",
          securityCves: ["CVE-2027-1234", "CVE-2027-1235"],
        },
        affectedEndpoints: [{ id: "dev-1", installedVersion: "1" }],
      },
    });
    expect(JSON.stringify(result)).not.toMatch(/untrusted|someone private/);
    expect(get.mock.calls).toEqual([
      ["software-repository/org/Browser%2C%20(64%20bit)", { fields: "versions" }],
      ["updates/org/Browser%2C%20(64%20bit)/versions/v1/endpoints", { from: 0, limit: 50 }],
    ]);
  } finally {
    await client.close();
    await server.close();
  }
});

it("uses native IDs for group membership, continues across empty filtered pages and binds the cursor to scope", async () => {
  const get = vi.fn(async (path: string, q?: { from: number }) => {
    if (path === "endpoints/groups/org/g") return { id: "g", name: "Group" };
    if (path.endsWith("/contents")) return { items: [device] };
    if (path.startsWith("software-repository")) return repository;
    return {
      items: q?.from
        ? [device]
        : [{ id: "other", name: device.name, installed_version: "private" }],
      total_items: "2",
    };
  });
  const client = asClient(get);
  const input = { ...query, groupId: "g", limit: 1 };
  const first = await getUpdateImpact(client, "org", input);
  expect(first).toMatchObject({
    complete: false,
    affectedEndpoints: [],
    affectedEndpointCount: null,
    nextCursor: expect.any(String),
  });
  expect(JSON.stringify(first)).not.toContain("private");
  const next = { ...input, cursor: first.nextCursor! };
  await expect(getUpdateImpact(client, "other", next)).rejects.toThrow(/cursor/);
  await expect(getUpdateImpact(client, "org", { ...next, groupId: "other" })).rejects.toThrow(
    /cursor/,
  );
  await expect(getUpdateImpact(client, "org", { ...next, versionId: "v2" })).rejects.toThrow(
    /cursor/,
  );
  expect(get).toHaveBeenCalledTimes(4);
  const second = await getUpdateImpact(client, "org", next);
  expect(second).toMatchObject({
    affectedEndpoints: [{ id: "dev-1" }],
    nextCursor: null,
    observedEndpointCount: 1,
    affectedEndpointCount: null,
  });
});

it("bounds large CVE evidence and rejects continuation if it changed", async () => {
  const cves = Array.from({ length: 105 }, (_, i) => "CVE-2027-" + (i + 1000));
  const client = asClient(async (path: string) =>
    path.startsWith("software-repository")
      ? { id: query.packageId, versions: [{ id: "v1", security_CVE: cves.join(",") }] }
      : { items: [] },
  );
  const first = await getUpdateImpact(client, "org", query);
  expect(first.update.securityCves).toHaveLength(100);
  const input = { ...query, cveCursor: first.nextCveCursor! };
  expect((await getUpdateImpact(client, "org", input)).update.securityCves).toEqual(
    cves.slice(100),
  );
  cves.reverse();
  await expect(getUpdateImpact(client, "org", input)).rejects.toThrow(/cursor/);
});

it.each([
  { ...repository, id: "other" },
  { ...repository, scope: { organization_id: "other" } },
  { ...repository, versions: [{ id: "v1", package_id: "other" }] },
  { ...repository, versions: [{ id: "v1", configuration: { organization_id: "other" } }] },
  { ...repository, versions: [{ id: "v1" }, { id: "v1" }] },
  { ...repository, versions: [{ id: "v1", configuration: { id: "v2" } }] },
])("keeps independent endpoint evidence when a repository row is ambiguous", async (invalid) => {
  const get = vi
    .fn()
    .mockResolvedValueOnce(invalid)
    .mockResolvedValueOnce({ items: [device] });
  const result = await getUpdateImpact(asClient(get), "org", query);
  expect(result).toMatchObject({
    complete: false,
    completeEndpoints: true,
    affectedEndpointCount: 1,
    issues: [{ source: "repository" }],
  });
  expect(result.update.version).toBeUndefined();
});

it("rejects path traversal and malformed update identifiers before looking up evidence", async () => {
  const get = vi.fn();
  for (const bad of [".", "..", "all", "a*b", "a/b", "a\\b", "a%2Fb", "a?b", "a#b", "a\n"]) {
    await expect(
      getUpdateImpact(asClient(get), "org", { ...query, versionId: bad }),
    ).rejects.toThrow();
    await expect(
      getUpdateImpact(asClient(get), "org", { ...query, packageId: bad }),
    ).rejects.toThrow();
  }
  expect(get).not.toHaveBeenCalled();
});

it("discards cross-organization and wrong-version rows from the exact endpoint route", async () => {
  for (const mismatch of [
    { organization_ids: ["org", "other"] },
    { version_id: "different" },
    { package_id: "different" },
  ]) {
    const get = vi
      .fn()
      .mockResolvedValueOnce(repository)
      .mockResolvedValueOnce({ items: [{ ...device, ...mismatch }] });
    const result = await getUpdateImpact(asClient(get), "org", query);
    expect(result).toMatchObject({
      complete: false,
      affectedEndpointCount: null,
      affectedEndpoints: [],
    });
  }
});

it("rejects mismatched organizations, never exposes unknown group membership and keeps errors value-free", async () => {
  const get = vi
    .fn()
    .mockResolvedValueOnce({ id: "not-g", name: "unexpected" })
    .mockResolvedValueOnce(repository);
  const result = await getUpdateImpact(asClient(get), "org", { ...query, groupId: "g" });
  expect(result).toMatchObject({
    groupComplete: false,
    affectedEndpoints: [],
    affectedEndpointCount: null,
  });
  expect(get.mock.calls.some(([path]) => path.endsWith("/endpoints"))).toBe(false);
  get
    .mockResolvedValueOnce({ id: "g", name: "Group" })
    .mockResolvedValueOnce({ items: [{ ...device, organization_id: "other" }] });
  await expect(getGroupMembers(asClient(get), "org", "g", 0, 50)).rejects.toThrow();
  get
    .mockResolvedValueOnce(repository)
    .mockRejectedValueOnce(
      new Action1Error("ACTION1_PERMISSION_DENIED", "upstream private data", false, 403),
    );
  const denied = await getUpdateImpact(asClient(get), "org", query);
  expect(denied).toMatchObject({
    complete: false,
    affectedEndpointCount: null,
    issues: [{ code: "ACTION1_PERMISSION_DENIED" }],
  });
  expect(JSON.stringify(denied)).not.toContain("private");
});
