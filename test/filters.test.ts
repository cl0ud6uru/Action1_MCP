import { describe, expect, it } from "vitest";
import { isStale, parseDateInput } from "../src/services/time.js";
import {
  normalizeAuditEvent,
  normalizeEndpoint,
  normalizeMissingUpdate,
} from "../src/services/normalize.js";

describe("endpoint filtering helpers", () => {
  it("normalizes missing update fields", () => {
    const endpoint = normalizeEndpoint({
      endpoint_id: "pc-1",
      endpoint_name: "PC-001",
      missing_updates: {
        critical: "2",
        other: 5,
      },
      reboot_required: "Yes",
      group_membership: [{ name: "Application Servers" }],
    });

    expect(endpoint).toMatchObject({
      id: "pc-1",
      name: "PC-001",
      missingCriticalUpdates: 2,
      missingOtherUpdates: 5,
      rebootRequired: true,
      groups: ["Application Servers"],
    });
  });

  it("detects stale endpoints", () => {
    expect(isStale("2026-05-01T00:00:00Z", 14, new Date("2026-05-22T00:00:00Z"))).toBe(true);
    expect(isStale("2026-05-20T00:00:00Z", 14, new Date("2026-05-22T00:00:00Z"))).toBe(false);
  });

  it("normalizes Action1 audit event fields", () => {
    const event = normalizeAuditEvent({
      timestamp: "2026-05-18_01-52-53",
      event: "POST",
      description: "/automations/instances/org-1",
      details: { name: "Deploy Updates: VMware Tools" },
      object_name: "API",
      user_name: "user@example.test",
      id: "2799990311",
    });

    expect(event).toMatchObject({
      timestamp: "2026-05-18_01-52-53",
      user: "user@example.test",
      event: "POST",
      objectName: "API",
      objectId: "2799990311",
    });
    expect(event.details).toContain("VMware Tools");
  });

  it("normalizes detailed missing update records", () => {
    const update = normalizeMissingUpdate(
      {
        id: "VMware__VMware_tools_1632064377943_builtin",
        name: "VMware Tools",
        vendor: "VMware",
        classification: "Tools",
        update_type: "App",
        reboot_needed: "Unknown",
        status: "Published",
        versions: [
          {
            version: "13.1.0.0",
            security_severity: "Unspecified",
            approval_status: "Approved",
            release_date: "2026-05-13",
            update_sla_status: "Due later",
            version_outdated: "13.0.0.0",
            reboot_exit_codes: "1641,3010",
            scoped_approvals: [{ organization_id: "org-1", status: "Approved" }],
          },
        ],
      },
      "org-1",
    );

    expect(update).toMatchObject({
      name: "VMware Tools",
      vendor: "VMware",
      version: "13.1.0.0",
      organizationApprovalStatus: "Approved",
      rebootExitCodes: "1641,3010",
      versionOutdated: "13.0.0.0",
    });
  });

  it("parses Action1 and relative date inputs", () => {
    expect(parseDateInput("2026-05-18_01-52-53").toISOString()).toBe("2026-05-18T01:52:53.000Z");
    expect(parseDateInput("last sunday", new Date("2026-05-22T12:00:00Z")).getDay()).toBe(0);
  });
});
