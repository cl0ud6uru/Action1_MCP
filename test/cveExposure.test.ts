import { describe, expect, it, vi } from "vitest";
import { Action1Client } from "../src/action1/client.js";
import { getCveExposure } from "../src/action1/cveExposure.js";

const org = "00000000-0000-4000-8000-000000000001";
const otherOrg = "00000000-0000-4000-8000-000000000002";
const cve = "CVE-2026-142748";
const path = `/api/3.0/vulnerabilities/${org}/${cve}`;
const detail = {
  cve_id: cve,
  cvss_score: "7.1",
  base_severity: "High",
  published_date: "2010-01-01_00-00-00",
};

function row(id: string, product: string, versions: string[]) {
  return {
    endpoint_id: id,
    endpoint_name: `host-${id}`,
    organization_id: org,
    user: "not-needed-for-exposure",
    software: [
      {
        product_name: product,
        versions: versions.map((version) => ({ version })),
        available_updates: [{ package_id: "update", version: "99.9" }],
      },
    ],
  };
}

function page(from: number, limit: number, total: number, items: unknown[]) {
  return { from: String(from), limit: String(limit), total_items: String(total), items };
}

function json(value: unknown, status = 200, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

// Route by exact method, path and native page offset. Any additional inventory call fails.
function fixture(endpoints: (from: number) => Response, describeCve = () => json(detail)) {
  const calls: string[] = [];
  const offsets: number[] = [];
  const fetchFn = vi.fn<typeof fetch>(async (input, init) => {
    const url = new URL(String(input));
    if (url.pathname === "/api/3.0/oauth2/token" && init?.method === "POST") {
      return json({ access_token: "mock", token_type: "Bearer", expires_in: 3600 });
    }
    calls.push(`${init?.method} ${url.pathname}`);
    if (init?.method === "GET" && url.pathname === path) return describeCve();
    if (init?.method === "GET" && url.pathname === path + "/endpoints") {
      const from = Number(url.searchParams.get("from"));
      offsets.push(from);
      return endpoints(from);
    }
    throw new Error("Unexpected route");
  });
  const client = new Action1Client({
    baseUrl: "https://action1.example.invalid/api/3.0",
    clientId: "mock-client",
    clientSecret: "mock-secret",
    maxRpm: 25,
    fetchFn,
    sleepFn: async () => undefined,
  });
  return { client, calls, offsets };
}

describe("exact organization CVE exposure evidence", () => {
  it("uses only the two CVE GET routes, projects installed versions, and leaves scan freshness unknown", async () => {
    const f = fixture(() => json(page(0, 50, 1, [row("ep-a", "Example product", ["1.2"])])));
    const result = await getCveExposure(f.client, org, cve);
    expect(f.calls).toEqual([`GET ${path}`, `GET ${path}/endpoints`]);
    expect(result).toMatchObject({
      organizationId: org,
      cveId: cve,
      complete: true,
      affectedEndpointCount: 1,
      observedEndpointCount: 1,
      endpoints: [
        {
          endpointId: "ep-a",
          endpointName: "host-ep-a",
          products: [{ name: "Example product", versions: ["1.2"] }],
        },
      ],
      evidence: { freshness: "unknown", observedAt: null },
    });
    expect(JSON.stringify(result)).not.toContain("not-needed-for-exposure");
    expect(JSON.stringify(result)).not.toContain("99.9");
  });

  it("separates stale scan evidence from a recently connected endpoint", async () => {
    const lastSeen = new Date().toISOString();
    const lastScan = "2020-01-02T03:04:05.000Z";
    const f = fixture(() =>
      json(
        page(0, 2, 2, [
          { ...row("old-scan", "Product", ["1.2"]), last_seen: lastSeen, last_scan: lastScan },
          { ...row("unknown-scan", "Product", ["1.3"]), last_seen: lastSeen },
        ]),
      ),
    );
    const result = await getCveExposure(f.client, org, cve);
    expect(result.endpoints).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          endpointId: "old-scan",
          lastScanAt: lastScan,
          freshness: "stale",
        }),
        expect.objectContaining({
          endpointId: "unknown-scan",
          lastScanAt: null,
          freshness: "unknown",
        }),
      ]),
    );
    expect(result.complete).toBe(true);
  });

  it("follows numeric-string abridged pages and merges repeated IDs, products and versions", async () => {
    const f = fixture((from) =>
      from === 0
        ? json(page(0, 2, 3, [row("ep-a", "First", ["1.0"]), row("ep-b", "Other", ["4"])]))
        : json(
            page(2, 2, 3, [
              {
                ...row("ep-a", "First", ["1.0", "2.0"]),
                software: [
                  ...row("ep-a", "First", ["1.0", "2.0"]).software,
                  ...row("ep-a", "Second", ["3.0"]).software,
                ],
              },
            ]),
          ),
    );
    const result = await getCveExposure(f.client, org, cve);
    expect(f.offsets).toEqual([0, 2]);
    expect(result.observedEndpointCount).toBe(2);
    expect(result.endpoints).toHaveLength(2);
    expect(result.endpoints.find((e) => e.endpointId === "ep-a")?.products).toEqual(
      expect.arrayContaining([
        { name: "First", versions: ["1.0", "2.0"] },
        { name: "Second", versions: ["3.0"] },
      ]),
    );
    expect(result.complete).toBe(true);
    expect(result.affectedEndpointCount).toBe(2);
    expect(result.reportedItemCount).toBe(3);
  });

  it("returns a verified zero only after a known CVE and a valid empty endpoint page", async () => {
    const f = fixture(() => json(page(0, 100, 0, [])));
    expect(await getCveExposure(f.client, org, cve)).toMatchObject({
      status: "no_affected_endpoints",
      complete: true,
      affectedEndpointCount: 0,
      endpoints: [],
    });
  });

  it.each([
    [403, "forbidden"],
    [404, "not_found"],
  ] as const)("reports detail HTTP %i without inventing zero exposure", async (code, status) => {
    const f = fixture(
      () => json(page(0, 100, 0, [])),
      () => json({}, code),
    );
    expect(await getCveExposure(f.client, org, cve)).toMatchObject({
      status,
      complete: false,
      affectedEndpointCount: null,
    });
    expect(f.offsets).toEqual([]);
  });

  it("reports a rate limit and Retry-After on the endpoint route", async () => {
    const f = fixture(() => json({}, 429, { "retry-after": "120" }));
    const result = await getCveExposure(f.client, org, cve);
    expect(result).toMatchObject({
      status: "rate_limited",
      complete: false,
      affectedEndpointCount: null,
      retryAfterSeconds: 120,
    });
    expect(f.offsets).toEqual([0]);
  });

  it("retains first-page evidence when access to the next page is denied", async () => {
    const f = fixture((from) =>
      from === 0 ? json(page(0, 1, 2, [row("ep-a", "Product", ["1"])])) : json({}, 403),
    );
    const result = await getCveExposure(f.client, org, cve);
    expect(result).toMatchObject({
      status: "partial",
      complete: false,
      observedEndpointCount: 1,
      affectedEndpointCount: null,
    });
    expect(result.endpoints.map((e) => e.endpointId)).toEqual(["ep-a"]);
  });

  it("treats changing totals as partial rather than a current console count", async () => {
    const f = fixture((from) =>
      from === 0
        ? json(page(0, 1, 2, [row("ep-a", "Product", ["1"])]))
        : json(page(1, 1, 3, [row("ep-b", "Product", ["2"])])),
    );
    expect(await getCveExposure(f.client, org, cve)).toMatchObject({
      status: "partial",
      complete: false,
      affectedEndpointCount: null,
    });
    expect(f.offsets).toEqual([0, 1]);
  });

  it("does not report zero exposure for an incomplete native response envelope", async () => {
    const f = fixture(() => json({ items: [] }));
    const result = await getCveExposure(f.client, org, cve);
    expect(result.complete).toBe(false);
    expect(result.affectedEndpointCount).toBeNull();
  });

  it("rejects a description belonging to another CVE", async () => {
    const f = fixture(
      () => json(page(0, 100, 0, [])),
      () => json({ ...detail, cve_id: "CVE-2025-0001" }),
    );
    const result = await getCveExposure(f.client, org, cve);
    expect(result.complete).toBe(false);
    expect(result.affectedEndpointCount).toBeNull();
    expect(f.offsets).toEqual([]);
  });

  it("never reports a row from another organization", async () => {
    const f = fixture(() =>
      json(page(0, 1, 1, [{ ...row("foreign", "Product", ["1"]), organization_id: otherOrg }])),
    );
    const result = await getCveExposure(f.client, org, cve);
    expect(result.complete).toBe(false);
    expect(result.affectedEndpointCount).toBeNull();
    expect(JSON.stringify(result)).not.toContain("host-foreign");
  });

  it.each([
    [org, "CVE-*"],
    [org, "CVE-2026-1234/endpoints"],
    ["all", cve],
    [otherOrg + "/" + org, cve],
  ])("rejects nonexact lookup %s %s before network access", async (organizationId, cveId) => {
    const f = fixture(() => json({}));
    await expect(getCveExposure(f.client, organizationId, cveId)).rejects.toThrow();
    expect(f.calls).toEqual([]);
  });
});
