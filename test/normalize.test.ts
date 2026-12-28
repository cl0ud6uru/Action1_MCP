import { describe, expect, it } from "vitest";
import { normalizeEndpoint } from "../src/services/normalize.js";

// Synthetic example of GET /endpoints/managed/{org}?fields=*
const rawEndpoint = {
  id: "ep-1",
  name: "server-01.example.test",
  status: "Connected",
  platform: "Windows",
  OS: "Windows Server 2022",
  last_seen: "2026-01-01_08-00-00",
  user: "EXAMPLE\\test-user",
  missing_updates: { critical: 0, other: 1 },
  vulnerabilities: { critical: 5, other: 100 },
  update_status: "ERROR",
  vulnerability_status: "OK",
  reboot_required: "no",
  group_membership: [{ name: "Application Servers" }],
};

describe("normalizeEndpoint", () => {
  it("reads only the managed endpoint's trimmed IPv4 address", () => {
    const raw = { ...rawEndpoint, address: " 192.0.2.8 ", external_address: "203.0.113.4" };
    expect(normalizeEndpoint(raw).ipAddress).toBe("192.0.2.8");
  });

  it.each([
    undefined,
    null,
    "0.0.0.0",
    "192.0.2.300",
    "192.0.2.8, 192.0.2.9",
    "2001:db8::1",
    { ip: "192.0.2.8" },
  ])("leaves IP unknown for address %j without substituting other fields", (address) => {
    const raw = {
      ...rawEndpoint,
      address,
      external_address: "203.0.113.4",
      current_ip: "192.0.2.1",
    };
    expect(normalizeEndpoint(raw).ipAddress).toBeUndefined();
  });

  it("maps missing-update and vulnerability counts from nested objects", () => {
    const endpoint = normalizeEndpoint(rawEndpoint);
    expect(endpoint.missingCriticalUpdates).toBe(0);
    expect(endpoint.missingOtherUpdates).toBe(1);
    expect(endpoint.criticalVulnerabilities).toBe(5);
    expect(endpoint.otherVulnerabilities).toBe(100);
    expect(endpoint.updateStatus).toBe("ERROR");
    expect(endpoint.vulnerabilityStatus).toBe("OK");
    expect(endpoint.rebootRequired).toBe(false);
    expect(endpoint.groups).toEqual(["Application Servers"]);
  });

  it("leaves vulnerability fields undefined when absent", () => {
    const endpoint = normalizeEndpoint({ id: "ep-2", name: "PC-1" });
    expect(endpoint.criticalVulnerabilities).toBeUndefined();
    expect(endpoint.otherVulnerabilities).toBeUndefined();
    expect(endpoint.updateStatus).toBeUndefined();
    expect(endpoint.vulnerabilityStatus).toBeUndefined();
  });
});
