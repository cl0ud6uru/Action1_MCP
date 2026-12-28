import { describe, expect, it } from "vitest";
import {
  aggregateCriticalUpdates,
  classifyEndpoint,
  criticalMissingEndpoints,
  endpointMatchesGroup,
  failedUpdateRunsForEndpoint,
  unrelatedFailedRunsForEndpoint,
} from "../src/services/groupCriticalUpdates.js";
import type { AutomationRun, Endpoint, MissingUpdate } from "../src/types.js";

// lastSeen must stay inside the 14-day stale window at test runtime — a
// hardcoded date silently expires and flips classifyEndpoint to disconnected.
const recentLastSeen = new Date(Date.now() - 2 * 24 * 60 * 60 * 1000).toISOString();

const endpoint: Endpoint = {
  id: "pc-1",
  name: "PC-001",
  status: "Connected",
  lastSeen: recentLastSeen,
  groups: ["Demo Workstations"],
  missingCriticalUpdates: 2,
};

const chrome: MissingUpdate = {
  id: "chrome",
  name: "Google Chrome Enterprise",
  vendor: "Google",
  version: "148.0.7778.179",
  securitySeverity: "Critical",
  organizationApprovalStatus: "New",
};

describe("group critical update report helpers", () => {
  it("matches exact group names and sorts critical-missing endpoints", () => {
    expect(endpointMatchesGroup(endpoint, "Demo Workstations")).toBe(true);
    expect(endpointMatchesGroup(endpoint, "DemoWorkstations")).toBe(false);

    expect(
      criticalMissingEndpoints([
        { ...endpoint, name: "PC-002", missingCriticalUpdates: 1 },
        endpoint,
        { ...endpoint, name: "PC-003", missingCriticalUpdates: 0 },
      ]).map((item) => item.name),
    ).toEqual(["PC-001", "PC-002"]);
  });

  it("separates failed patch runs from unrelated failed maintenance runs", () => {
    const runs: AutomationRun[] = [
      {
        automationName: "Deploy Updates: All",
        status: "Error",
        startedAt: "2026-05-22T10:00:00Z",
        targetEndpoints: ["PC-001"],
      },
      {
        automationName: "gpupdate Demo Workstation",
        status: "Error",
        startedAt: "2026-05-22T11:00:00Z",
        targetEndpoints: ["PC-001"],
      },
    ];

    expect(failedUpdateRunsForEndpoint(endpoint, runs)).toHaveLength(1);
    expect(unrelatedFailedRunsForEndpoint(endpoint, runs)).toHaveLength(1);
  });

  it("flags manual troubleshooting only for disconnected or failed update deployments", () => {
    expect(classifyEndpoint(endpoint, [chrome], [], [], 14).sort()).toEqual([
      "needs_approval",
      "needs_normal_deployment",
    ]);

    expect(
      classifyEndpoint(
        { ...endpoint, status: "Disconnected", lastSeen: "2026-04-01T00:00:00Z" },
        [chrome],
        [],
        [],
        14,
      ),
    ).toContain("manual_troubleshooting_candidate");

    expect(
      classifyEndpoint(
        endpoint,
        [chrome],
        [
          {
            automationName: "Deploy Updates: All",
            status: "Error",
            startedAt: "2026-05-22T10:00:00Z",
            targetEndpoints: ["PC-001"],
          },
        ],
        [],
        14,
      ),
    ).toContain("failed_deployment");
  });

  it("matches FQDN targetEndpoints to short-name endpoint and vice versa", () => {
    const fqdnRun: AutomationRun = {
      automationName: "Deploy Updates: All",
      status: "Error",
      startedAt: "2026-05-22T10:00:00Z",
      targetEndpoints: ["PC-001.corp.local"], // FQDN in automation run
    };
    const shortRun: AutomationRun = {
      automationName: "Deploy Updates: All",
      status: "Error",
      startedAt: "2026-05-22T10:00:00Z",
      targetEndpoints: ["PC-001"], // short name in automation run
    };
    const fqdnEndpoint: Endpoint = {
      ...endpoint,
      name: "PC-001.corp.local", // FQDN as endpoint name
    };

    // Short-name endpoint matched by FQDN in run
    expect(failedUpdateRunsForEndpoint(endpoint, [fqdnRun])).toHaveLength(1);
    // FQDN endpoint matched by short name in run
    expect(failedUpdateRunsForEndpoint(fqdnEndpoint, [shortRun])).toHaveLength(1);
    // Prevent false positive: PC-010 must not match PC-001
    const wrongRun: AutomationRun = {
      automationName: "Deploy Updates: All",
      status: "Error",
      startedAt: "2026-05-22T10:00:00Z",
      targetEndpoints: ["PC-010", "PC-0010.corp.local"],
    };
    expect(failedUpdateRunsForEndpoint(endpoint, [wrongRun])).toHaveLength(0);
  });

  it("aggregates critical update packages across detailed endpoints", () => {
    expect(
      aggregateCriticalUpdates([
        {
          endpoint,
          criticalUpdates: [chrome],
          statuses: ["needs_approval"],
          failedUpdateRuns: [],
          unrelatedFailedRuns: [],
        },
        {
          endpoint: { ...endpoint, id: "pc-2", name: "PC-002" },
          criticalUpdates: [chrome],
          statuses: ["needs_approval"],
          failedUpdateRuns: [],
          unrelatedFailedRuns: [],
        },
      ]),
    ).toMatchObject([
      {
        name: "Google Chrome Enterprise",
        version: "148.0.7778.179",
        affectedEndpointCount: 2,
        affectedEndpoints: ["PC-001", "PC-002"],
      },
    ]);
  });

  it("counts each endpoint once per package version and flags conflicting approvals", () => {
    const approved = { ...chrome, organizationApprovalStatus: "Approved" };
    const detail = {
      endpoint,
      criticalUpdates: [approved, approved, { ...approved, id: "other" }],
      statuses: [],
      failedUpdateRuns: [],
      unrelatedFailedRuns: [],
    };
    expect(
      aggregateCriticalUpdates([
        detail,
        { ...detail, criticalUpdates: [chrome] },
        { ...detail, endpoint: { ...endpoint, id: "pc-2" }, criticalUpdates: [chrome] },
      ]),
    ).toMatchObject([
      { id: "chrome", affectedEndpointCount: 2, approvalStatus: "Unknown" },
      { id: "other", affectedEndpointCount: 1, approvalStatus: "Approved" },
    ]);
  });

  it("uses the target ID before the hostname and never infers targets from the run title", () => {
    const run: AutomationRun = {
      automationName: "Deploy Updates to PC-001",
      status: "Error",
      startedAt: "2026-05-22T10:00:00Z",
      targetEndpoints: ["PC-001.other.test"],
    };
    const pc = { ...endpoint, name: "PC-001.corp.test" };
    expect(failedUpdateRunsForEndpoint(pc, [run])).toHaveLength(0);
    expect(
      failedUpdateRunsForEndpoint(endpoint, [
        { ...run, targetDetails: [{ id: "other", name: "PC-001" }] },
        { ...run, targetDetails: [{ id: null, name: null }] },
      ]),
    ).toHaveLength(0);
    expect(
      failedUpdateRunsForEndpoint(pc, [
        { ...run, targetDetails: [{ id: pc.id, name: "Old name" }] },
      ]),
    ).toHaveLength(1);
  });

  it("withholds deployment recommendations when evidence is unavailable", () => {
    expect(classifyEndpoint(endpoint, [], [], [], 14)).toEqual([]);
    expect(classifyEndpoint({ ...endpoint, lastSeen: "N/A" }, [chrome], [], [], 14)).toEqual([
      "needs_approval",
    ]);
  });
});
