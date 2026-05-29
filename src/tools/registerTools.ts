import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { Action1Error } from "../errors.js";
import type { Logger } from "../logger.js";
import { correlateAutomationRunners, keyForRun } from "../services/correlation.js";
import {
  aggregateCriticalUpdates,
  classifyEndpoint,
  criticalMissingEndpoints,
  criticalUpdatesOnly,
  endpointMatchesGroup,
  failedUpdateRunsForEndpoint,
  isOffline,
  unrelatedFailedRunsForEndpoint,
} from "../services/groupCriticalUpdates.js";
import { defaultLast24Hours, isoMinutesFrom, isStale } from "../services/time.js";
import type { AuditTrailEvent, AutomationRun, Endpoint } from "../types.js";
import type { Action1Api } from "../action1/api.js";
import { asToolResult, fail, ok } from "./toolHelpers.js";

const organizationInput = z.object({ organizationId: z.string().optional() });
const limit100 = z.number().int().min(1).max(100).default(50);
const dateInput = z.string().min(1);

export function registerAction1Tools(
  server: McpServer,
  api: Action1Api,
  defaults: { organizationId?: string | undefined },
  logger: Logger,
): void {
  registerTool(
    server,
    logger,
    "action1_list_organizations",
    "List visible Action1 organizations.",
    z.object({}),
    async () => {
      const organizations = await api.listOrganizations();
      return ok({ organizations }, [{ source: "action1_api", details: "GET /organizations" }]);
    },
  );

  registerTool(
    server,
    logger,
    "action1_get_endpoint_missing_updates",
    "Get detailed missing updates for a single endpoint.",
    organizationInput.extend({
      endpointIdOrName: z.string(),
      limit: z.number().int().min(1).max(100).default(25),
    }),
    async (input) => {
      const organizationId = requireOrg(input.organizationId ?? defaults.organizationId);
      const endpoint = await findEndpoint(api, organizationId, input.endpointIdOrName);
      const updates = await api.getEndpointMissingUpdates(organizationId, endpoint.id, input.limit);
      return ok(
        {
          organizationId,
          endpoint,
          updates,
          summary: {
            totalMissingUpdates: updates.length,
            criticalUpdates: updates.filter((update) =>
              /critical/i.test(update.securitySeverity ?? ""),
            ).length,
            approvedUpdates: updates.filter(
              (update) =>
                update.organizationApprovalStatus === "Approved" ||
                update.approvalStatus === "Approved",
            ).length,
            rebootMayBeNeeded: updates.some(
              (update) =>
                /possibly|always|yes/i.test(update.rebootNeeded ?? "") ||
                /1641|3010/.test(update.rebootExitCodes ?? ""),
            ),
          },
        },
        [
          {
            source: "action1_api",
            details: "GET /endpoints/managed/{organization_id}/{endpoint_id}/missing-updates",
          },
        ],
      );
    },
  );

  registerTool(
    server,
    logger,
    "action1_search_endpoints",
    "Search managed endpoints by name, user, status, OS, or organization.",
    organizationInput.extend({
      query: z.string().optional(),
      status: z.string().optional(),
      limit: limit100,
    }),
    async (input) => {
      const organizationId = requireOrg(input.organizationId ?? defaults.organizationId);
      const query = input.query?.toLowerCase();
      const status = input.status?.toLowerCase();
      const endpoints = (await api.listEndpoints(organizationId, 500))
        .filter((endpoint) => !status || endpoint.status?.toLowerCase() === status)
        .filter(
          (endpoint) =>
            !query ||
            [
              endpoint.name,
              endpoint.user,
              endpoint.os,
              endpoint.platform,
              endpoint.status,
              ...(endpoint.groups ?? []),
            ]
              .filter(Boolean)
              .join(" ")
              .toLowerCase()
              .includes(query),
        )
        .slice(0, input.limit);
      return ok({ organizationId, endpoints }, [
        { source: "action1_api", details: "GET /endpoints/managed/{organization_id}?fields=*" },
      ]);
    },
  );

  registerTool(
    server,
    logger,
    "action1_get_endpoint_patch_status",
    "Get patch status for a single endpoint.",
    organizationInput.extend({ endpointIdOrName: z.string() }),
    async (input) => {
      const organizationId = requireOrg(input.organizationId ?? defaults.organizationId);
      const endpoint = await findEndpoint(api, organizationId, input.endpointIdOrName);
      return ok({
        endpoint,
        risk: endpointRisk(endpoint),
        recommendation: recommendationFor(endpoint),
      });
    },
  );

  registerTool(
    server,
    logger,
    "action1_list_devices_missing_critical_updates",
    "List devices with missing critical updates.",
    organizationInput.extend({
      minCriticalUpdates: z.number().int().min(1).default(1),
      includeOffline: z.boolean().default(true),
      limit: z.number().int().min(1).max(500).default(100),
    }),
    async (input) => {
      const organizationId = requireOrg(input.organizationId ?? defaults.organizationId);
      const endpoints = (await api.listEndpoints(organizationId, input.limit * 2))
        .filter((endpoint) => (endpoint.missingCriticalUpdates ?? 0) >= input.minCriticalUpdates)
        .filter((endpoint) => input.includeOffline || !isOffline(endpoint))
        .sort(
          (a, b) =>
            (b.missingCriticalUpdates ?? 0) - (a.missingCriticalUpdates ?? 0) ||
            String(a.lastSeen ?? "").localeCompare(String(b.lastSeen ?? "")),
        )
        .slice(0, input.limit);
      return ok({ organizationId, endpoints });
    },
  );

  registerTool(
    server,
    logger,
    "action1_report_group_critical_updates",
    "Report critical missing updates and Action1 update automation failures for an endpoint group.",
    organizationInput.extend({
      groupName: z.string().min(1),
      endpointLimit: z.number().int().min(1).max(1000).default(500),
      detailedEndpointLimit: z.number().int().min(0).max(100).default(25),
      missingUpdateLimitPerEndpoint: z.number().int().min(1).max(100).default(25),
      includeAutomationHistory: z.boolean().default(true),
      automationHistoryLimit: z.number().int().min(1).max(1000).default(500),
      staleDays: z.number().int().min(1).max(365).default(14),
    }),
    async (input) => {
      const organizationId = requireOrg(input.organizationId ?? defaults.organizationId);
      const allEndpoints = await api.listEndpoints(organizationId, input.endpointLimit);
      const groupEndpoints = allEndpoints.filter((endpoint) =>
        endpointMatchesGroup(endpoint, input.groupName),
      );
      const criticalEndpoints = criticalMissingEndpoints(groupEndpoints);
      const endpointsForDetails = criticalEndpoints.slice(0, input.detailedEndpointLimit);
      const warnings: string[] = [];
      const endpointDetails = [];

      for (const endpoint of endpointsForDetails) {
        try {
          const criticalUpdates = criticalUpdatesOnly(
            await api.getEndpointMissingUpdates(
              organizationId,
              endpoint.id,
              input.missingUpdateLimitPerEndpoint,
            ),
          );
          endpointDetails.push({ endpoint, criticalUpdates });
        } catch (error) {
          warnings.push(
            `Could not retrieve detailed missing updates for ${endpoint.name}: ${messageFor(error)}`,
          );
          endpointDetails.push({ endpoint, criticalUpdates: [] });
        }
      }

      if (criticalEndpoints.length > endpointsForDetails.length) {
        warnings.push(
          `Detailed missing-update data was collected for ${endpointsForDetails.length} of ${criticalEndpoints.length} critical-missing endpoints. Increase detailedEndpointLimit for a fuller export.`,
        );
      }

      const history = input.includeAutomationHistory
        ? await api.listAutomationHistory(
            organizationId,
            { ...defaultLast24Hours(), limit: input.automationHistoryLimit },
            input.automationHistoryLimit,
          )
        : { runs: [] as AutomationRun[], warnings: [] };
      warnings.push(...history.warnings);

      const reportDetails = endpointDetails.map((detail) => {
        const failedUpdateRuns = failedUpdateRunsForEndpoint(detail.endpoint, history.runs);
        const unrelatedFailedRuns = unrelatedFailedRunsForEndpoint(detail.endpoint, history.runs);
        return {
          endpoint: detail.endpoint,
          criticalUpdates: detail.criticalUpdates,
          statuses: classifyEndpoint(
            detail.endpoint,
            detail.criticalUpdates,
            failedUpdateRuns,
            unrelatedFailedRuns,
            input.staleDays,
          ),
          failedUpdateRuns,
          unrelatedFailedRuns,
        };
      });

      const manualTroubleshootingCandidates = reportDetails
        .filter((detail) => detail.statuses.includes("manual_troubleshooting_candidate"))
        .map((detail) => ({
          endpoint: detail.endpoint,
          statuses: detail.statuses,
          failedUpdateRuns: detail.failedUpdateRuns,
          unrelatedFailedRuns: detail.unrelatedFailedRuns,
        }));

      return ok(
        {
          organizationId,
          groupName: input.groupName,
          summary: {
            totalGroupEndpoints: groupEndpoints.length,
            endpointsMissingCriticalUpdates: criticalEndpoints.length,
            detailedEndpoints: reportDetails.length,
            manualTroubleshootingCandidates: manualTroubleshootingCandidates.length,
            automationRunsScanned: history.runs.length,
          },
          updateAggregates: aggregateCriticalUpdates(reportDetails),
          endpoints: reportDetails,
          manualTroubleshootingCandidates,
          notDetailedEndpoints: criticalEndpoints
            .slice(input.detailedEndpointLimit)
            .map((endpoint) => ({
              endpoint,
              reason: "Detailed missing-update lookup was skipped by detailedEndpointLimit.",
            })),
        },
        [
          { source: "action1_api", details: "GET /endpoints/managed/{organization_id}?fields=*" },
          {
            source: "action1_api",
            details: "GET /endpoints/managed/{organization_id}/{endpoint_id}/missing-updates",
          },
          { source: "automation_history", details: history.path ?? "Automation history disabled" },
        ],
        warnings,
      );
    },
  );

  registerTool(
    server,
    logger,
    "action1_get_automation_history",
    "Return automation execution sessions by automation, endpoint, status, or time window.",
    organizationInput.extend({
      automationName: z.string().optional(),
      automationId: z.string().optional(),
      endpointName: z.string().optional(),
      endpointId: z.string().optional(),
      startedAfter: dateInput.optional(),
      startedBefore: dateInput.optional(),
      status: z.string().optional(),
      limit: limit100,
    }),
    async (input) => {
      const organizationId = requireOrg(input.organizationId ?? defaults.organizationId);
      const window = input.startedAfter && input.startedBefore ? {} : defaultLast24Hours();
      const result = await api.listAutomationHistory(
        organizationId,
        { ...window, ...compact(input) },
        input.limit,
      );
      return ok({ organizationId, runs: result.runs }, [], result.warnings);
    },
  );

  registerTool(
    server,
    logger,
    "action1_search_audit_trail",
    "Search Action1 audit trail events by bounded time window, user, event type, or free text.",
    z.object({
      startedAfter: dateInput,
      startedBefore: dateInput,
      user: z.string().optional(),
      event: z.string().optional(),
      search: z.string().optional(),
      includeGetEvents: z.boolean().default(false),
      limit: z.number().int().min(1).max(500).default(100),
      maxScan: z.number().int().min(100).max(50000).default(10000),
    }),
    async (input) => {
      const events = await api.searchAuditEvents(input, input.limit);
      return ok({ events });
    },
  );

  registerTool(
    server,
    logger,
    "action1_find_automation_runner",
    "Correlate automation history and audit trail to identify the most likely runner.",
    organizationInput.extend({
      automationName: z.string().optional(),
      automationId: z.string().optional(),
      endpointName: z.string().optional(),
      endpointId: z.string().optional(),
      approximateStartedAt: dateInput.optional(),
      searchWindowMinutes: z.number().int().min(5).max(1440).default(60),
      limitCandidates: z.number().int().min(1).max(20).default(10),
    }),
    async (input) => {
      const organizationId = requireOrg(input.organizationId ?? defaults.organizationId);
      const window = input.approximateStartedAt
        ? {
            startedAfter: isoMinutesFrom(input.approximateStartedAt, -input.searchWindowMinutes),
            startedBefore: isoMinutesFrom(input.approximateStartedAt, input.searchWindowMinutes),
          }
        : defaultLast24Hours();
      const history = await api.listAutomationHistory(
        organizationId,
        { ...window, ...compact(input) },
        input.limitCandidates,
      );
      const eventsByRun = new Map<string, AuditTrailEvent[]>();
      for (const run of history.runs) {
        const runKey = keyForRun(run);
        const events = await api.searchAuditEvents(
          {
            startedAfter: isoMinutesFrom(run.startedAt, -15),
            startedBefore: isoMinutesFrom(run.startedAt, 15),
            search: [run.automationName, run.automationId, run.runId, ...run.targetEndpoints]
              .filter(Boolean)
              .join(" "),
            includeGetEvents: false,
            maxScan: 5000,
          },
          100,
        );
        eventsByRun.set(runKey, events);
      }
      return ok(
        { query: input, matches: correlateAutomationRunners(history.runs, eventsByRun) },
        [],
        history.warnings,
      );
    },
  );

  registerTool(
    server,
    logger,
    "action1_summarize_patch_risk",
    "Summarize patch risk for one organization.",
    organizationInput.extend({
      includeEndpoints: z.boolean().default(false),
      top: z.number().int().min(1).max(100).default(25),
    }),
    async (input) => {
      const organizationId = requireOrg(input.organizationId ?? defaults.organizationId);
      const endpoints = await api.listEndpoints(organizationId, 500);
      const highestRiskEndpoints = endpoints
        .filter((endpoint) => endpointRisk(endpoint) !== "low")
        .sort((a, b) => riskRank(endpointRisk(b)) - riskRank(endpointRisk(a)))
        .slice(0, input.top);
      return ok({
        organizationId,
        summary: {
          totalEndpoints: endpoints.length,
          endpointsMissingCriticalUpdates: endpoints.filter(
            (e) => (e.missingCriticalUpdates ?? 0) > 0,
          ).length,
          endpointsMissingOtherUpdates: endpoints.filter((e) => (e.missingOtherUpdates ?? 0) > 0)
            .length,
          offlineEndpoints: endpoints.filter(isOffline).length,
          highestRiskEndpoints: input.includeEndpoints ? highestRiskEndpoints : [],
        },
      });
    },
  );

  registerTool(
    server,
    logger,
    "action1_list_stale_or_disconnected_endpoints",
    "List endpoints that have not checked in recently or are disconnected.",
    organizationInput.extend({
      staleDays: z.number().int().min(1).max(365).default(14),
      limit: z.number().int().min(1).max(500).default(100),
    }),
    async (input) => {
      const organizationId = requireOrg(input.organizationId ?? defaults.organizationId);
      const endpoints = (await api.listEndpoints(organizationId, input.limit * 2))
        .filter((endpoint) => isOffline(endpoint) || isStale(endpoint.lastSeen, input.staleDays))
        .sort((a, b) => String(a.lastSeen ?? "").localeCompare(String(b.lastSeen ?? "")))
        .slice(0, input.limit);
      return ok({ organizationId, endpoints });
    },
  );
}

function registerTool<T extends z.ZodTypeAny>(
  server: McpServer,
  logger: Logger,
  name: string,
  description: string,
  inputSchema: T,
  handler: (input: z.infer<T>) => Promise<unknown>,
): void {
  const register = server.registerTool.bind(server) as any;
  register(name, { description, inputSchema }, async (input: unknown) => {
    const start = Date.now();
    try {
      const result = await handler(input as z.infer<T>);
      logger.info("mcp_tool_call", { name, ok: true, durationMs: Date.now() - start });
      return asToolResult(result);
    } catch (error) {
      const result = fail(error);
      logger.warn("mcp_tool_call", {
        name,
        ok: false,
        durationMs: Date.now() - start,
        code: result.ok ? undefined : result.error.code,
      });
      return asToolResult(result);
    }
  });
}

function requireOrg(organizationId?: string): string {
  if (!organizationId) {
    throw new Action1Error(
      "ACTION1_CONFIG_ERROR",
      "organizationId is required when ACTION1_DEFAULT_ORG_ID is not set",
      false,
    );
  }
  return organizationId;
}

async function findEndpoint(
  api: Action1Api,
  organizationId: string,
  endpointIdOrName: string,
): Promise<Endpoint> {
  const endpoints = await api.listEndpoints(organizationId, 500);
  const endpoint = endpoints.find(
    (item) =>
      item.id === endpointIdOrName || item.name.toLowerCase() === endpointIdOrName.toLowerCase(),
  );
  if (!endpoint) {
    throw new Action1Error("ACTION1_NOT_FOUND", "Endpoint was not found", false, 404);
  }
  return endpoint;
}

function endpointRisk(endpoint: Endpoint): "low" | "medium" | "high" | "unknown" {
  if ((endpoint.missingCriticalUpdates ?? 0) > 0) return "high";
  if ((endpoint.missingOtherUpdates ?? 0) > 0) return "medium";
  if (
    isOffline(endpoint) &&
    endpoint.missingCriticalUpdates === undefined &&
    endpoint.missingOtherUpdates === undefined
  )
    return "unknown";
  return "low";
}

function recommendationFor(endpoint: Endpoint): string {
  const risk = endpointRisk(endpoint);
  if (risk === "high") return "Review and patch critical updates.";
  if (risk === "medium") return "Review pending non-critical updates.";
  if (risk === "unknown") return "Restore endpoint check-in before judging patch status.";
  return "No missing updates reported.";
}

function riskRank(risk: ReturnType<typeof endpointRisk>): number {
  return { low: 0, unknown: 1, medium: 2, high: 3 }[risk];
}

function compact<T extends Record<string, unknown>>(
  value: T,
): Record<string, string | number | boolean> {
  const result: Record<string, string | number | boolean> = {};
  for (const [key, item] of Object.entries(value)) {
    if (typeof item === "string" || typeof item === "number" || typeof item === "boolean") {
      result[key] = item;
    }
  }
  return result;
}

function messageFor(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
