import type { ToolEnvelope } from "../shared/envelope";

function ok<T>(data: T, warnings: string[] = []): ToolEnvelope<T> {
  return { ok: true, data, evidence: [], warnings };
}

export const SAMPLES = {
  endpointInventory: ok({
    organizationId: "org-demo",
    endpoints: [
      {
        id: "ep-1",
        name: "DEMO-LT01",
        status: "Connected",
        ipAddress: "192.0.2.8",
        os: "Windows 11 Pro 24H2",
        platform: "Windows",
        user: "Demo User 1",
        lastSeen: "2026-07-02T13:10:00Z",
        missingCriticalUpdates: 3,
        missingOtherUpdates: 9,
        criticalVulnerabilities: 6,
        otherVulnerabilities: 12,
        rebootRequired: true,
        groups: ["Demo Staff", "Laptops"],
      },
      {
        id: "ep-2",
        name: "DEMO-PC02",
        status: "Connected",
        os: "Windows 10 Enterprise 22H2",
        platform: "Windows",
        user: "Demo User 2",
        lastSeen: "2026-07-02T14:02:00Z",
        missingCriticalUpdates: 0,
        missingOtherUpdates: 2,
        rebootRequired: false,
        groups: ["Demo Staff", "Desktops"],
      },
      {
        id: "ep-3",
        name: "DEMO-SRV01",
        status: "Disconnected",
        os: "Windows Server 2022",
        platform: "Windows",
        lastSeen: "2026-06-11T03:45:00Z",
        missingCriticalUpdates: 7,
        missingOtherUpdates: 14,
        criticalVulnerabilities: 5,
        otherVulnerabilities: 100,
        rebootRequired: true,
        groups: ["Servers"],
      },
      {
        id: "ep-4",
        name: "DEMO-LT03",
        status: "Connected",
        os: "Windows 11 Pro 23H2",
        platform: "Windows",
        user: "Demo User 3",
        lastSeen: "2026-07-01T22:41:00Z",
        missingCriticalUpdates: 1,
        missingOtherUpdates: 0,
        rebootRequired: false,
        groups: ["Demo Staff", "Laptops"],
      },
    ],
  }),

  missingUpdates: ok(
    {
      organizationId: "org-demo",
      endpoint: {
        id: "ep-1",
        name: "DEMO-LT01",
        os: "Windows 11 Pro 24H2",
        user: "Demo User 1",
        lastSeen: "2026-07-02T13:10:00Z",
      },
      updates: [
        {
          id: "u-1",
          name: "2026-06 Cumulative Update for Windows 11 (KB5039212)",
          vendor: "Microsoft",
          kbNumber: "KB5039212",
          securitySeverity: "Critical",
          organizationApprovalStatus: "Approved",
          releaseDate: "2026-06-10",
          rebootNeeded: "Possibly",
          version: "24H2",
        },
        {
          id: "u-2",
          name: "Google Chrome 137.0.7151.104",
          vendor: "Google",
          securitySeverity: "Critical",
          approvalStatus: "Not approved",
          releaseDate: "2026-06-24",
          rebootNeeded: "No",
          version: "137.0.7151.104",
        },
        {
          id: "u-3",
          name: "Zoom Workplace 6.4.3",
          vendor: "Zoom",
          securitySeverity: "Important",
          approvalStatus: "Not approved",
          releaseDate: "2026-06-18",
          rebootNeeded: "No",
          version: "6.4.3",
        },
        {
          id: "u-4",
          name: ".NET 8.0.16 Security Update (KB5041022)",
          vendor: "Microsoft",
          kbNumber: "KB5041022",
          securitySeverity: "Moderate",
          organizationApprovalStatus: "Approved",
          releaseDate: "2026-05-13",
          rebootExitCodes: "3010",
        },
      ],
      summary: {
        totalMissingUpdates: 4,
        criticalUpdates: 2,
        approvedUpdates: 2,
        rebootMayBeNeeded: true,
      },
    },
    ["Missing update list was truncated at 25 entries."],
  ),

  automationHistory: ok({
    organizationId: "org-demo",
    runs: [
      {
        automationName: "Patch Tuesday — Workstations",
        automationId: "auto-101",
        runId: "run-9001",
        status: "Succeeded",
        startedAt: "2026-07-01T02:00:00Z",
        finishedAt: "2026-07-01T02:48:00Z",
        targetEndpoints: ["DEMO-LT01", "DEMO-PC02", "DEMO-LT03"],
      },
      {
        automationName: "Patch Tuesday — Servers",
        automationId: "auto-102",
        runId: "run-9002",
        status: "Failed",
        startedAt: "2026-07-01T03:00:00Z",
        finishedAt: "2026-07-01T03:07:00Z",
        targetEndpoints: ["DEMO-SRV01"],
      },
      {
        automationName: "Chrome Update Rollout",
        automationId: "auto-103",
        runId: "run-9003",
        status: "In progress",
        startedAt: "2026-07-02T14:00:00Z",
        targetEndpoints: ["DEMO-LT01", "DEMO-PC02", "DEMO-LT03", "DEMO-LT04", "DEMO-LT05"],
      },
    ],
  }),

  groupReport: ok(
    {
      organizationId: "org-demo",
      groupName: "Demo Staff",
      summary: {
        totalGroupEndpoints: 42,
        endpointsMissingCriticalUpdates: 6,
        detailedEndpoints: 3,
        manualTroubleshootingCandidates: 1,
        automationRunsScanned: 18,
      },
      updateAggregates: [
        {
          name: "Google Chrome 137.0.7151.104",
          vendor: "Google",
          approvalStatus: "Not approved",
          affectedEndpointCount: 5,
          affectedEndpoints: ["DEMO-LT01", "DEMO-PC02", "DEMO-LT03", "DEMO-LT04", "DEMO-LT05"],
        },
        {
          name: "2026-06 Cumulative Update for Windows 11 (KB5039212)",
          vendor: "Microsoft",
          approvalStatus: "Approved",
          affectedEndpointCount: 3,
          affectedEndpoints: ["DEMO-LT01", "DEMO-LT03", "DEMO-LT04"],
        },
      ],
      endpoints: [
        {
          endpoint: {
            id: "ep-1",
            name: "DEMO-LT01",
            status: "Connected",
            lastSeen: "2026-07-02T13:10:00Z",
            missingCriticalUpdates: 3,
          },
          criticalUpdates: [
            {
              id: "u-1",
              name: "2026-06 Cumulative Update for Windows 11 (KB5039212)",
              securitySeverity: "Critical",
              organizationApprovalStatus: "Approved",
              releaseDate: "2026-06-10",
            },
            {
              id: "u-2",
              name: "Google Chrome 137.0.7151.104",
              securitySeverity: "Critical",
              approvalStatus: "Not approved",
              releaseDate: "2026-06-24",
            },
          ],
          statuses: ["needs_approval", "needs_normal_deployment"],
          failedUpdateRuns: [],
          unrelatedFailedRuns: [],
        },
        {
          endpoint: {
            id: "ep-3",
            name: "DEMO-SRV01",
            status: "Disconnected",
            lastSeen: "2026-06-11T03:45:00Z",
            missingCriticalUpdates: 7,
            criticalVulnerabilities: 5,
            otherVulnerabilities: 100,
          },
          criticalUpdates: [
            {
              id: "u-5",
              name: "2026-06 Cumulative Update for Windows Server 2022 (KB5039217)",
              securitySeverity: "Critical",
              organizationApprovalStatus: "Approved",
              releaseDate: "2026-06-10",
            },
          ],
          statuses: ["disconnected", "failed_deployment", "manual_troubleshooting_candidate"],
          failedUpdateRuns: [
            {
              automationName: "Patch Tuesday — Servers",
              automationId: "auto-102",
              runId: "run-9002",
              status: "Failed",
              startedAt: "2026-07-01T03:00:00Z",
              finishedAt: "2026-07-01T03:07:00Z",
              targetEndpoints: ["DEMO-SRV01"],
            },
          ],
          unrelatedFailedRuns: [],
        },
      ],
      manualTroubleshootingCandidates: [],
      notDetailedEndpoints: [
        {
          endpoint: { id: "ep-9", name: "DEMO-LT04" },
          reason: "Detailed missing-update lookup was skipped by detailedEndpointLimit.",
        },
      ],
    },
    ["Detailed missing-update data was collected for 3 of 6 endpoints with missing updates."],
  ),

  errorEnvelope: {
    ok: false as const,
    error: {
      code: "ACTION1_RATE_LIMITED",
      message: "Action1 API rate limit reached. Retry after a short delay.",
      retryable: true,
    },
  },
};
