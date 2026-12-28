import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { Action1Client } from "../src/action1/client.js";
import { Action1Error } from "../src/errors.js";
import { Logger } from "../src/logger.js";
import { registerVulnerabilityTools } from "../src/tools/vulnerabilityTools.js";

const list = "action1_list_vulnerabilities";
const controls = "action1_list_vulnerability_remediations";
const cveId = "CVE-2026-12345";
const organizationId = "11111111-2222-3333-4444-555555555555";
const get = vi.fn();
let server: McpServer;
let client: Client;

beforeEach(async () => {
  get.mockReset();
  server = new McpServer({ name: "test", version: "1" });
  registerVulnerabilityTools(
    server,
    { get } as unknown as Action1Client,
    async (id) => id ?? organizationId,
    new Logger("error"),
  );
  client = new Client({ name: "test", version: "1" });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([client.connect(a), server.connect(b)]);
});
afterEach(async () => {
  await client.close();
  await server.close();
});

function call(args: Record<string, unknown>, name = list) {
  return client.callTool({ name, arguments: args });
}

it("restricts both tools to scoped reads and rejects invalid parameters before the API call", async () => {
  const { tools } = await client.listTools();
  expect(tools.map((tool) => tool.name).sort()).toEqual([list, controls].sort());
  for (const tool of tools) {
    expect(tool.annotations).toMatchObject({ readOnlyHint: true, destructiveHint: false });
    expect(tool.outputSchema).toBeDefined();
  }
  for (const args of [
    { severity: "All" },
    { cisaKev: "Unknown" },
    { remediable: "false" },
    { remediationDaysMin: 4, remediationDaysMax: 2 },
    { organizationId: "all" },
    { endpointId: "*" },
    { cveIds: [cveId, cveId] },
    { cveIds: ["CVE-*"] },
    { limit: 101 },
    { reset_cache: true },
  ])
    expect((await call(args)).isError).toBe(true);
  for (const args of [{}, { cveId: "../other" }, { cveId, comment: "write" }]) {
    expect((await call(args, controls)).isError).toBe(true);
  }
  expect(get).not.toHaveBeenCalled();
});

it("scopes upstream filters and retains product, version and package identities", async () => {
  get.mockResolvedValue({
    total_items: "1",
    from: "0",
    limit: "25",
    items: [
      {
        cve_id: cveId,
        organization_id: organizationId,
        cvss_score: "9.6",
        remediation_status: "Due soon",
        cisa_kev: "Yes",
        endpoints_count: "2",
        remediation_deadline: "2026-12-31",
        published_date: "N/A",
        software: [
          {
            product_name: "Demo",
            platform: "Linux",
            endpoints_count: "2",
            versions: [{ version: "1.0", install_type: ["DEB"] }],
            available_updates: [{ package_id: "pkg", version_id: "v2", version: "2.0" }],
          },
        ],
      },
    ],
  });
  const result = await call({
    endpointId: "ep1",
    severity: "Critical",
    cveIds: [cveId, "CVE-2026-9834"],
    cisaKev: "Yes",
    remediationDaysMin: 0,
    remediationDaysMax: 7,
    remediationStatus: "Due_soon",
    remediable: true,
  });
  expect(get).toHaveBeenCalledExactlyOnceWith(`vulnerabilities/${organizationId}`, {
    endpoint_id: "ep1",
    score: "Critical",
    CVEIDs: cveId + ",CVE-2026-9834",
    filter: "Yes",
    remediation_required_start_day: 0,
    remediation_required_end_day: 7,
    remediation_status: "Due_soon",
    from: 0,
    limit: 25,
  });
  expect(result.structuredContent).toMatchObject({
    ok: true,
    data: {
      organizationId,
      observedCount: 1,
      totalItems: null,
      sourceFreshness: "unknown",
      complete: true,
      vulnerabilities: [
        {
          cveId,
          cvssScore: 9.6,
          cisaKev: "Yes",
          affectedEndpointCount: 2,
          publishedDate: null,
          remediationStatus: "Due_soon",
          remediationDeadline: "2026-12-31",
          remediable: true,
          affectedProducts: [
            {
              productName: "Demo",
              platform: "Linux",
              endpointCount: 2,
              vulnerableVersions: ["1.0"],
              availableUpdates: [{ packageId: "pkg", versionId: "v2", version: "2.0" }],
            },
          ],
        },
      ],
    },
  });
});

it("distinguishes unknown availability from explicit absence and preserves null evidence", async () => {
  get.mockResolvedValue({
    total_items: 3,
    items: [
      { cve_id: cveId, cvss_score: "N/A", remediation_status: "N/A" },
      {
        cve_id: "CVE-2026-9876",
        cisa_kev: "No",
        software: [{ product_name: "A", available_updates: [] }],
      },
      {
        cve_id: "CVE-2026-9877",
        software: [{ product_name: "B", available_updates: [] }, { product_name: "C" }],
      },
    ],
  });
  expect((await call({})).structuredContent).toMatchObject({
    data: {
      totalItems: 3,
      vulnerabilities: [
        { cisaKev: null, cvssScore: null, remediationStatus: null, remediable: null },
        { cisaKev: "No", remediable: false },
        { remediable: null },
      ],
    },
  });
  expect((await call({ remediable: false })).structuredContent).toMatchObject({
    data: {
      totalItems: null,
      observedCount: 1,
      vulnerabilities: [{ cveId: "CVE-2026-9876" }],
    },
  });
});

it("continues beyond empty filtered pages with a cursor bound to all filters and scope", async () => {
  get
    .mockResolvedValueOnce({
      total_items: "3",
      items: [{ cve_id: cveId, cisa_kev: "No" }, { cve_id: "CVE-2026-9000" }],
    })
    .mockResolvedValueOnce({
      total_items: "3",
      from: "2",
      items: [{ cve_id: "CVE-2026-9001", cisa_kev: "Yes" }],
    });
  const result = await call({ cisaKev: "Yes", limit: 2 });
  const first = result.structuredContent?.data as { nextCursor: string };
  expect(first).toMatchObject({
    complete: false,
    totalItems: null,
    nextCursor: expect.any(String),
    vulnerabilities: [],
  });
  const cursor = first.nextCursor;
  expect((await call({ cisaKev: "No", cursor })).isError).toBe(true);
  expect((await call({ cisaKev: "Yes", organizationId: "elsewhere", cursor })).isError).toBe(true);
  expect((await call({ cveId, cursor }, controls)).isError).toBe(true);
  expect(get).toHaveBeenCalledTimes(1);
  expect((await call({ cursor, cisaKev: "Yes" })).structuredContent).toMatchObject({
    data: {
      offset: 2,
      complete: false,
      nextCursor: null,
      vulnerabilities: [{ cveId: "CVE-2026-9001" }],
    },
  });
});

it("calculates availability across all products even when nested evidence is capped", async () => {
  const software = Array.from({ length: 25 }, () => ({ product_name: "A", available_updates: [] }));
  get.mockResolvedValue({
    items: [
      {
        cve_id: cveId,
        software: [
          ...software,
          {
            product_name: "B",
            available_updates: [{ package_id: "pkg", version_id: "V" }],
          },
        ],
      },
    ],
  });
  expect((await call({ remediable: true })).structuredContent).toMatchObject({
    data: {
      complete: false,
      nextCursor: null,
      vulnerabilities: [{ remediable: true, nestedEvidencePartial: true }],
    },
  });
});

it("continues at the first omitted control when a page exceeds the byte budget", async () => {
  const rows = Array.from({ length: 60 }, (_, i) => ({
    remediation_id: "r" + i,
    product_name: "Demo",
    comment: "x".repeat(950),
  }));
  get.mockImplementation(async (_path, { from }) => ({
    from,
    total_items: rows.length,
    items: rows.slice(from),
  }));
  const ids: string[] = [];
  let cursor: string | null = null;
  for (let i = 0; i < 2; i++) {
    const result = await call({ cveId, limit: 60, ...(cursor ? { cursor } : {}) }, controls);
    const data = result.structuredContent?.data as {
      nextCursor: string | null;
      remediations: { remediationId: string }[];
    };
    cursor = data.nextCursor;
    ids.push(...data.remediations.map((row) => row.remediationId));
  }
  expect(cursor).toBeNull();
  expect(ids).toEqual(rows.map((row) => row.remediation_id));
});

it("omits unapproved fields and redacts secrets from control comments before truncation", async () => {
  get.mockResolvedValue({
    items: [
      {
        remediation_id: "r1",
        cve_id: cveId,
        product_name: "Demo",
        comment: "api_key=private-value " + "x".repeat(1024),
        remediated_by: { id: "u1", display_name: "Analyst", email: "private-email" },
        script_text: "private-script",
      },
    ],
    total_items: 1,
  });
  const result = await call({ cveId }, controls);
  expect(get).toHaveBeenCalledExactlyOnceWith(
    `vulnerabilities/${organizationId}/${cveId}/remediations`,
    { from: 0, limit: 25 },
  );
  expect(result.structuredContent).toMatchObject({
    data: {
      cveId,
      complete: false,
      totalItems: 1,
      remediations: [
        {
          remediationId: "r1",
          productName: "Demo",
          actorName: "Analyst",
          actorId: "u1",
          commentTruncated: true,
        },
      ],
    },
  });
  expect(JSON.stringify(result)).not.toContain("private-");
});

it("does not expose mismatched or malformed evidence, error bodies, or false zero counts", async () => {
  for (const item of [
    { organization_id: "other" },
    { organization_ids: [organizationId, "other"] },
    { scope: { organization_id: "other" } },
    { cvss_score: "11" },
    { endpoints_count: "1.5" },
    { cve_id: "CVE-2026-9000" },
    { endpoint_id: "other" },
    { remediation_status: "Control applied" },
    { software: [{ product_name: "private-label", endpoints_count: -1 }] },
  ]) {
    get.mockResolvedValueOnce({ items: [{ cve_id: cveId, ...item }] });
    const result = await call({
      endpointId: "ep1",
      cveIds: [cveId],
      remediationStatus: "Overdue_due_soon",
    });
    expect(result.isError).toBe(true);
    expect(result.structuredContent?.data).toBeUndefined();
    expect(JSON.stringify(result)).not.toContain("private-label");
  }
  get.mockResolvedValueOnce({
    items: [{ remediation_id: "r", product_name: "Demo", cve_id: "CVE-2026-9876" }],
  });
  expect((await call({ cveId }, controls)).isError).toBe(true);
  get.mockRejectedValueOnce(
    new Action1Error("ACTION1_RATE_LIMITED", "private-body", true, 429, 23),
  );
  const limited = await call({});
  expect(limited.structuredContent).toMatchObject({
    ok: false,
    retryAfterSeconds: 23,
    error: { code: "ACTION1_RATE_LIMITED", retryable: true },
  });
  expect(JSON.stringify(limited)).not.toContain("private-body");
});
