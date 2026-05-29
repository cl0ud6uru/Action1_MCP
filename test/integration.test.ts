import { beforeAll, describe, expect, it } from "vitest";
import "dotenv/config";
import { Action1Client } from "../src/action1/client.js";
import { Action1Api } from "../src/action1/api.js";

const hasCredentials = Boolean(process.env.ACTION1_CLIENT_ID && process.env.ACTION1_CLIENT_SECRET);

describe.skipIf(!hasCredentials)("Action1 live integration", () => {
  const client = new Action1Client({
    baseUrl: process.env.ACTION1_BASE_URL ?? "https://app.action1.com/api/3.0",
    clientId: process.env.ACTION1_CLIENT_ID ?? "",
    clientSecret: process.env.ACTION1_CLIENT_SECRET ?? "",
    maxRpm: 25,
    longRateLimitRetry: false,
  });
  const api = new Action1Api(client);
  let orgId: string;

  beforeAll(async () => {
    const orgs = await api.listOrganizations();
    orgId = process.env.ACTION1_DEFAULT_ORG_ID || orgs[0]?.id || "";
  }, 15_000);

  it("authenticates and lists organizations", async () => {
    const orgs = await api.listOrganizations();
    expect(Array.isArray(orgs)).toBe(true);
    expect(orgs.length).toBeGreaterThan(0);
    for (const org of orgs) {
      expect(typeof org.id).toBe("string");
      expect(org.id.length).toBeGreaterThan(0);
      expect(typeof org.name).toBe("string");
    }
  }, 15_000);

  it("lists endpoints for the first organization", async () => {
    expect(orgId).toBeTruthy();
    const endpoints = await api.listEndpoints(orgId, 50);
    expect(Array.isArray(endpoints)).toBe(true);
    // Every endpoint must have an id
    for (const ep of endpoints) {
      expect(typeof ep.id).toBe("string");
      expect(ep.id.length).toBeGreaterThan(0);
    }
  }, 30_000);

  it("searches audit trail with a bounded time window", async () => {
    const now = new Date();
    const twoHoursAgo = new Date(now.getTime() - 2 * 60 * 60_000);
    const events = await api.searchAuditEvents({
      startedAfter: twoHoursAgo.toISOString(),
      startedBefore: now.toISOString(),
      maxScan: 200,
    });

    expect(Array.isArray(events)).toBe(true);
    // All returned events must have a timestamp string
    for (const evt of events) {
      expect(typeof evt.timestamp).toBe("string");
      expect(evt.timestamp.length).toBeGreaterThan(0);
    }
  }, 60_000);
});
