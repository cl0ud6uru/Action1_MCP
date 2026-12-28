import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { registerReportReads } from "./reportReads.js";
import { registerAutomationTools } from "./automationTools.js";
import { registerUpdateTools } from "./updateTools.js";
import { registerVulnerabilityTools } from "./vulnerabilityTools.js";
import {
  connected,
  inventoryCursor,
  inventoryWindow,
  patchRiskCounts,
  resultOffset,
  staleOrDisconnected,
} from "./inventory.js";
import {
  pageCursor,
  pageOffset,
  readWindow,
  safeSegment,
  scoped,
  verifyOrganization,
} from "../action1/readPage.js";
import { getGroupMembers } from "../action1/updateImpact.js";
import { sanitizeObject } from "../security/redact.js";
import { identifier } from "../execution/policy.js";
import { Action1Error } from "../errors.js";
import { cveIdSchema, organizationIdSchema } from "../action1/cveExposure.js";
import type { Logger } from "../logger.js";
import { correlateAutomationRunners, keyForRun } from "../services/correlation.js";
import {
  aggregateCriticalUpdates,
  classifyEndpoint,
  criticalMissingEndpoints,
  endpointMatchesGroup,
  failedUpdateRunsForEndpoint,
  unrelatedFailedRunsForEndpoint,
  updatesMeetingSeverity,
} from "../services/groupCriticalUpdates.js";
import { defaultLast24Hours, isoMinutesFrom, parseDateInput } from "../services/time.js";
import type { AuditTrailEvent, AutomationRun, Endpoint, MissingUpdate } from "../types.js";
import type { Action1Api } from "../action1/api.js";
import { asToolResult, fail, ok, readEvidence, readOnlyTool } from "./toolHelpers.js";
import {
  registerAction1Widgets,
  uiMeta,
  widgetsEnabled,
  WIDGET_URIS,
  type WidgetUri,
} from "./registerWidgets.js";
import {
  action1ToolOutputSchema,
  cveExposureDescription,
  endpointIdDescription,
  endpointIpDescription,
  endpointPatchStatusDescription,
  endpointSearchDescription,
  groupReadDescriptions,
  responseModeDescription,
} from "../mcp/contract.js";

const organizationInput = z.object({
  organizationId: safeSegment.describe("Exact Action1 organization ID").optional(),
});
const limit100 = z.number().int().min(1).max(100).default(50);
const dateInput = z.string().min(1);
const responseMode = z
  .enum(["summary", "full"])
  .default("summary")
  .describe(responseModeDescription);

class OrgResolver {
  private cachedAutoOrgId?: string;

  constructor(
    private readonly api: Action1Api,
    private readonly defaults: { organizationId?: string | undefined },
  ) {}

  async resolve(inputOrgId?: string): Promise<string> {
    const explicit = inputOrgId ?? this.defaults.organizationId;
    if (explicit) return safeSegment.parse(explicit);
    if (this.cachedAutoOrgId) return this.cachedAutoOrgId;

    const orgs = await this.api.listOrganizations();
    if (orgs.length === 1 && orgs[0]?.id) {
      // Cache is safe: single-org tenants don't change org count mid-session
      this.cachedAutoOrgId = safeSegment.parse(orgs[0].id);
      return this.cachedAutoOrgId;
    }
    throw new Action1Error(
      "ACTION1_CONFIG_ERROR",
      orgs.length === 0
        ? "No organizations found and ACTION1_DEFAULT_ORG_ID is not set"
        : `Multiple organizations found (${orgs.map((o) => o.name || o.id).join(", ")}). Set ACTION1_DEFAULT_ORG_ID or pass organizationId explicitly.`,
      false,
    );
  }
}

export function registerAction1Tools(
  server: McpServer,
  api: Action1Api,
  defaults: { organizationId?: string | undefined },
  logger: Logger,
): void {
  registerAction1Widgets(server);
  const resolver = new OrgResolver(api, defaults);
  const resolveOrg = resolver.resolve.bind(resolver);
  registerReportReads(server, api, resolveOrg, logger);
  registerAutomationTools(server, api.client, resolveOrg, logger);
  registerUpdateTools(server, api.client, resolveOrg, logger);
  registerVulnerabilityTools(server, api.client, resolveOrg, logger);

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

  server.registerTool(
    "action1_get_cve_exposure",
    {
      description: cveExposureDescription,
      inputSchema: z
        .object({
          organizationId: organizationIdSchema.describe(
            "Exact Action1 organization UUID; required",
          ),
          cveId: cveIdSchema.describe("Exact CVE identifier, for example CVE-2005-2300"),
        })
        .strict(),
      outputSchema: action1ToolOutputSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ organizationId, cveId }) => {
      try {
        const exposure = sanitizeObject(await api.getCveExposure(organizationId, cveId));
        logger.info("mcp_tool_call", {
          name: "action1_get_cve_exposure",
          status: exposure.status,
          complete: exposure.complete,
        });
        if (!exposure.complete && exposure.status !== "partial") {
          const issue = exposure.issues[0];
          return {
            ...asToolResult(
              {
                ok: false,
                data: exposure,
                error: {
                  code: issue?.apiCode ?? "ACTION1_API_ERROR",
                  message: issue?.message ?? "Action1 evidence could not be retrieved.",
                  retryable: issue?.retryable ?? false,
                },
              },
              { structured: true },
            ),
            isError: true,
          };
        }
        return asToolResult(
          ok(
            exposure,
            [
              {
                source: "action1_api",
                details: "Action1 organization CVE detail and affected-endpoint inventory",
              },
            ],
            [...exposure.limitations, ...exposure.issues.map((issue) => issue.message)],
          ),
          { structured: true },
        );
      } catch (error) {
        return { ...asToolResult(fail(error), { structured: true }), isError: true };
      }
    },
  );

  registerTool(
    server,
    logger,
    "action1_get_endpoint_installed_software",
    "Read cached installed software names, vendors and versions for one exact endpoint ID. Page using offset and limit. Inventory reads do not trigger a requery.",
    z
      .object({
        organizationId: identifier.optional(),
        endpointId: identifier,
        offset: z.number().int().min(0).max(100000).default(0),
        limit: limit100,
      })
      .strict(),
    async (input) =>
      ok(
        await api.installedSoftware(
          identifier.parse(await resolver.resolve(input.organizationId)),
          input.endpointId,
          input.offset,
          input.limit,
        ),
        [{ source: "action1_api", details: "GET /installed-software/{orgId}/data/{endpointId}" }],
      ),
  );

  registerTool(
    server,
    logger,
    "action1_get_endpoint_missing_updates",
    "Read one page of missing updates. Use id as packageId and versionId together with action1_get_update_impact. Follow nextCursor for more updates.",
    organizationInput.extend({
      endpointIdOrName: z.string(),
      cursor: inventoryCursor,
      limit: z.number().int().min(1).max(100).default(25),
      responseMode,
    }),
    async (input) => {
      const organizationId = await resolver.resolve(input.organizationId);
      const endpoint = await findEndpoint(api, organizationId, input.endpointIdOrName);
      const { updates, warnings, ...coverage } = await api.updatePage(
        organizationId,
        input.limit,
        input.cursor,
        endpoint.id,
      );
      return ok(
        {
          organizationId,
          endpoint,
          updates,
          ...coverage,
          summary: {
            totalMissingUpdates:
              coverage.sourceTotal ?? (coverage.complete ? updates.length : null),
            observedMissingUpdates: updates.length,
            criticalUpdates: updates.filter((update) =>
              /critical/i.test(update.securitySeverity ?? ""),
            ).length,
            approvedUpdates: updates.filter(
              (update) =>
                (update.organizationApprovalStatus ?? update.approvalStatus) === "Approved",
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
        warnings,
      );
    },
    WIDGET_URIS.missingUpdates,
  );

  registerTool(
    server,
    logger,
    "action1_search_endpoints",
    endpointSearchDescription,
    organizationInput.extend({
      query: z
        .string()
        .describe("Case-insensitive name, user, OS, status, or exact group search text")
        .optional(),
      status: z.string().describe("Optional endpoint connection status filter").optional(),
      offset: resultOffset,
      cursor: inventoryCursor,
      limit: z.number().int().min(1).max(100).default(25).describe("Page size, maximum 100"),
      responseMode,
    }),
    async (input) => {
      const organizationId = await resolver.resolve(input.organizationId);
      const query = input.query?.toLowerCase();
      const status = input.status?.toLowerCase();
      const {
        endpoints: inventory,
        pagination,
        coverage,
        warnings,
      } = await inventoryWindow(api, organizationId, "search", input);
      const matches = inventory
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
        );
      const endpoints = matches.slice(input.offset, input.offset + input.limit);
      return ok(
        {
          organizationId,
          endpoints,
          pagination: pagination(matches.length),
          coverage,
          nextCursor: coverage.nextCursor,
          identifierUsage:
            "Pass endpoint.id values to endpointIds. Never pass endpoint.name, a hostname, or an FQDN.",
          nextAction: {
            instruction:
              "Exhaust pagination.nextOffset, then use nextCursor as cursor with offset 0. Prefer action1_list_group_members for exact group membership. Copy endpoint IDs unchanged.",
          },
        },
        [{ source: "action1_api", details: "GET /endpoints/managed/{organization_id}?fields=*" }],
        warnings,
      );
    },
    WIDGET_URIS.endpointInventory,
  );

  server.registerTool(
    "action1_get_endpoint_ip",
    {
      ...readOnlyTool,
      description: endpointIpDescription,
      inputSchema: organizationInput
        .extend({ endpointId: safeSegment.describe(endpointIdDescription) })
        .strict(),
    },
    (input) =>
      readEvidence("action1_get_endpoint_ip", logger, async () => {
        const organizationId = await resolveOrg(input.organizationId);
        const endpoint = await api.exactEndpoint(organizationId, input.endpointId);
        const warnings: string[] = [];
        if (!endpoint.ipAddress) warnings.push("Action1 reported no usable IPv4 address.");
        else if (connected(endpoint) !== true)
          warnings.push("Connection unconfirmed. Treat this IP as last known only.");
        return {
          data: {
            organizationId,
            endpointId: endpoint.id,
            name: endpoint.name,
            status: endpoint.status ?? null,
            lastSeen: endpoint.lastSeen ?? null,
            ipAddress: endpoint.ipAddress ?? null,
            retrievedAt: new Date().toISOString(),
            sourceFreshness: "unknown",
          },
          details: "GET /endpoints/managed/{organization_id}/{endpoint_id}?fields=* (address)",
          warnings,
        };
      }),
  );

  registerTool(
    server,
    logger,
    "action1_get_endpoint_patch_status",
    endpointPatchStatusDescription,
    organizationInput.extend({ endpointIdOrName: z.string() }),
    async (input) => {
      const organizationId = await resolver.resolve(input.organizationId);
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
    "List devices with missing critical updates. Summary mode is bounded to model-relevant endpoint fields; set responseMode='full' for complete records.",
    organizationInput.extend({
      offset: resultOffset,
      cursor: inventoryCursor,
      minCriticalUpdates: z.number().int().min(1).default(1),
      includeOffline: z.boolean().default(true),
      limit: z.number().int().min(1).max(500).default(100),
      responseMode,
    }),
    async (input) => {
      const organizationId = await resolver.resolve(input.organizationId);
      const {
        endpoints: inventory,
        pagination,
        coverage,
        warnings,
      } = await inventoryWindow(api, organizationId, "critical", input);
      let unknownCount = 0;
      const matches = inventory
        .filter((endpoint) => {
          const count = endpoint.missingCriticalUpdates;
          const eligible = input.includeOffline || connected(endpoint);
          if (eligible === false || (count !== undefined && count < input.minCriticalUpdates))
            return false;
          if (eligible === null || count === undefined) {
            unknownCount++;
            return false;
          }
          return true;
        })
        .sort(
          (a, b) =>
            (b.missingCriticalUpdates ?? 0) - (a.missingCriticalUpdates ?? 0) ||
            String(a.lastSeen ?? "").localeCompare(String(b.lastSeen ?? "")),
        );
      if (unknownCount)
        warnings.push(
          `Missing update counts or connection status leave ${unknownCount} devices unclassified. Results are a lower bound.`,
        );
      const endpoints = matches.slice(input.offset, input.offset + input.limit);
      return ok(
        {
          organizationId,
          endpoints,
          coverage: { ...coverage, unknownCount, complete: coverage.complete && !unknownCount },
          nextCursor: coverage.nextCursor,
          pagination: pagination(matches.length, !unknownCount),
        },
        [],
        warnings,
      );
    },
    WIDGET_URIS.endpointInventory,
  );

  registerTool(
    server,
    logger,
    "action1_report_group_critical_updates",
    "Report missing updates and Action1 update automation failures for an endpoint group. Use minSeverity to broaden beyond Critical-only (default), and responseMode='full' only for package/run evidence.",
    organizationInput.extend({
      groupName: z.string().min(1),
      cursor: inventoryCursor,
      endpointLimit: z.number().int().min(1).max(10000).default(10000),
      detailedEndpointLimit: z.number().int().min(0).max(25).default(25),
      missingUpdateLimitPerEndpoint: z.number().int().min(1).max(25).default(25),
      includeAutomationHistory: z.boolean().default(true),
      automationHistoryLimit: z.number().int().min(1).max(1000).default(500),
      staleDays: z.number().int().min(1).max(365).default(14),
      minSeverity: z.enum(["Critical", "Important", "Unspecified", "All"]).default("Critical"),
      responseMode,
    }),
    async (input) => {
      const organizationId = await resolver.resolve(input.organizationId);
      const {
        endpoints: allEndpoints,
        coverage,
        warnings,
      } = await inventoryWindow(api, organizationId, "groupReport", input, input.endpointLimit);
      const groupEndpoints = allEndpoints.filter((endpoint) =>
        endpointMatchesGroup(endpoint, input.groupName),
      );
      const counts = patchRiskCounts(groupEndpoints, coverage.complete);
      if (
        counts.unknown.missingCriticalUpdates ||
        (input.minSeverity !== "Critical" && counts.unknown.missingOtherUpdates)
      )
        warnings.push(
          "One or more group members lack update counts. Matching devices are a lower bound.",
        );
      // When minSeverity is broader than Critical, the pre-computed missingCriticalUpdates
      // count is too narrow — include any endpoint with other missing updates too.
      const criticalEndpoints =
        input.minSeverity === "Critical"
          ? criticalMissingEndpoints(groupEndpoints)
          : groupEndpoints
              .filter(
                (e) => (e.missingCriticalUpdates ?? 0) > 0 || (e.missingOtherUpdates ?? 0) > 0,
              )
              .sort(
                (a, b) =>
                  (b.missingCriticalUpdates ?? 0) +
                    (b.missingOtherUpdates ?? 0) -
                    ((a.missingCriticalUpdates ?? 0) + (a.missingOtherUpdates ?? 0)) ||
                  String(a.lastSeen ?? "").localeCompare(String(b.lastSeen ?? "")) ||
                  a.name.localeCompare(b.name),
              );
      const endpointsForDetails = criticalEndpoints.slice(0, input.detailedEndpointLimit);
      const detailSettled = await Promise.allSettled(
        endpointsForDetails.map(async (endpoint) => {
          const page = await api.updatePage(
            organizationId,
            input.missingUpdateLimitPerEndpoint,
            undefined,
            endpoint.id,
          );
          return {
            endpoint,
            criticalUpdates: updatesMeetingSeverity(page.updates, input.minSeverity),
            updatesComplete: page.complete,
          };
        }),
      );

      const endpointDetails = detailSettled.map((outcome, i) => {
        if (outcome.status === "rejected") {
          warnings.push(
            `Could not retrieve detailed missing updates for ${endpointsForDetails[i]!.name}: ${messageFor(outcome.reason)}`,
          );
          return {
            endpoint: endpointsForDetails[i]!,
            criticalUpdates: [] as MissingUpdate[],
            updatesComplete: false,
          };
        }
        if (!outcome.value.updatesComplete)
          warnings.push(
            `Only part of the update list for ${outcome.value.endpoint.name} was checked. Page action1_get_endpoint_missing_updates for that endpoint.`,
          );
        return outcome.value;
      });

      if (criticalEndpoints.length > endpointsForDetails.length) {
        warnings.push(
          `Detailed missing-update data was collected for ${endpointsForDetails.length} of ${criticalEndpoints.length} endpoints with missing updates. Increase detailedEndpointLimit for a fuller export.`,
        );
      }

      const history = input.includeAutomationHistory
        ? await api.listAutomationHistory(
            organizationId,
            { ...defaultLast24Hours(), limit: input.automationHistoryLimit },
            input.automationHistoryLimit,
          )
        : {
            runs: [] as AutomationRun[],
            warnings: [],
            path: undefined,
            complete: null,
            available: null,
          };
      warnings.push(...history.warnings);

      const reportDetails = endpointDetails.map((detail) => {
        const failedUpdateRuns = failedUpdateRunsForEndpoint(detail.endpoint, history.runs);
        const unrelatedFailedRuns = unrelatedFailedRunsForEndpoint(detail.endpoint, history.runs);
        return {
          endpoint: detail.endpoint,
          criticalUpdates: detail.criticalUpdates,
          updatesComplete: detail.updatesComplete,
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
          coverage,
          nextCursor: coverage.nextCursor,
          summary: {
            totalGroupEndpoints: coverage.complete ? groupEndpoints.length : null,
            observedGroupEndpoints: groupEndpoints.length,
            endpointsMissingCriticalUpdates: counts.endpointsMissingCriticalUpdates,
            observedMissingCriticalUpdates: counts.observed.endpointsMissingCriticalUpdates,
            unknownCriticalUpdates: counts.unknown.missingCriticalUpdates,
            automationHistoryComplete: history.complete,
            automationHistoryAvailable: history.available,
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
    WIDGET_URIS.groupReport,
  );

  registerTool(
    server,
    logger,
    "action1_get_automation_history",
    "Page execution sessions by automation, endpoint, status, or time window. Use runId for per-instance status and results. Follow nextCursor even across empty filtered pages.",
    organizationInput.extend({
      cursor: inventoryCursor,
      automationName: z.string().optional(),
      automationId: z.string().optional(),
      endpointName: z.string().optional(),
      endpointId: z.string().optional(),
      startedAfter: dateInput.optional(),
      startedBefore: dateInput.optional(),
      status: z.string().optional(),
      limit: limit100,
      responseMode,
    }),
    async (input) => {
      const organizationId = await resolver.resolve(input.organizationId);
      const window = input.startedAfter && input.startedBefore ? {} : defaultLast24Hours();
      const filters = compact(input);
      delete filters.responseMode;
      delete filters.cursor;
      delete filters.limit;
      const result = await api.listAutomationHistory(
        organizationId,
        { ...window, ...filters },
        input.limit,
        input.cursor,
        filters,
      );
      return ok(
        {
          organizationId,
          runs: result.runs,
          complete: result.complete,
          nextCursor: result.nextCursor,
          observedCount: result.runs.length,
          available: result.available,
          offset: result.offset,
        },
        [],
        result.warnings,
      );
    },
    WIDGET_URIS.automationHistory,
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
      const { warnings, ...audit } = await api.scanAuditEvents(input, input.limit);
      return ok(audit, [], warnings);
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
      const organizationId = await resolver.resolve(input.organizationId);
      const window = input.approximateStartedAt
        ? {
            startedAfter: isoMinutesFrom(input.approximateStartedAt, -input.searchWindowMinutes),
            startedBefore: isoMinutesFrom(input.approximateStartedAt, input.searchWindowMinutes),
          }
        : defaultLast24Hours();
      const history = await api.listAutomationHistory(
        organizationId,
        { ...window, ...compact(input) },
        500,
      );
      // The history filters run locally. Cap candidates after filtering and scan
      // the shared enterprise audit feed only once across all candidate windows.
      const runs = history.runs.slice(0, input.limitCandidates);
      const warnings = [...history.warnings];
      if (runs.length < history.runs.length)
        warnings.push("More runs matched than limitCandidates. Narrow the history filters.");
      const eventsByRun = new Map<string, AuditTrailEvent[]>();
      if (runs.length) {
        const starts = runs.map((run) => parseDateInput(run.startedAt).getTime());
        const margin = 15 * 60_000;
        const audit = await api.scanAuditEvents(
          {
            organizationId,
            startedAfter: new Date(Math.min(...starts) - margin).toISOString(),
            startedBefore: new Date(Math.max(...starts) + margin).toISOString(),
            includeGetEvents: false,
            maxScan: 5000,
          },
          5000,
        );
        warnings.push(...audit.warnings);
        for (const [index, run] of runs.entries()) {
          const start = starts[index]!;
          eventsByRun.set(
            keyForRun(run),
            audit.events.filter((event) => {
              const at = parseDateInput(event.timestamp).getTime();
              return at >= start - margin && at < start + margin;
            }),
          );
        }
      }
      return ok(
        { query: input, matches: correlateAutomationRunners(runs, eventsByRun) },
        [],
        warnings,
      );
    },
  );

  registerTool(
    server,
    logger,
    "action1_summarize_patch_risk",
    "Summarize patch risk for one organization. Exact counts are null for incomplete evidence. Follow nextCursor to continue the same scan.",

    organizationInput.extend({
      cursor: inventoryCursor,
      includeEndpoints: z.boolean().default(false),
      top: z.number().int().min(1).max(100).default(25),
    }),
    async (input) => {
      const organizationId = await resolver.resolve(input.organizationId);
      const { endpoints, coverage, warnings } = await inventoryWindow(
        api,
        organizationId,
        "risk",
        input,
      );
      const highestRiskEndpoints = endpoints
        .filter((endpoint) => endpointRisk(endpoint) !== "low")
        .sort((a, b) => riskRank(endpointRisk(b)) - riskRank(endpointRisk(a)))
        .slice(0, input.top);
      const counts = patchRiskCounts(endpoints, coverage.complete);
      if (Object.values(counts.unknown).some(Boolean))
        warnings.push(
          "Missing status or update evidence leaves the corresponding exact counts unknown.",
        );
      return ok(
        {
          organizationId,
          coverage,
          nextCursor: coverage.nextCursor,
          summary: {
            ...counts,
            highestRiskEndpoints: input.includeEndpoints ? highestRiskEndpoints : [],
          },
        },
        [
          {
            source: "action1_api",
            details: "Managed endpoint inventory",
            timestamp: coverage.retrievedAt,
          },
        ],
        warnings,
      );
    },
  );

  registerTool(
    server,
    logger,
    "action1_list_stale_or_disconnected_endpoints",
    "List endpoints that have not checked in recently or are disconnected. Set responseMode='full' for complete endpoint records.",
    organizationInput.extend({
      offset: resultOffset,
      cursor: inventoryCursor,
      staleDays: z.number().int().min(1).max(365).default(14),
      limit: z.number().int().min(1).max(500).default(100),
      responseMode,
    }),
    async (input) => {
      const organizationId = await resolver.resolve(input.organizationId);
      const {
        endpoints: inventory,
        pagination,
        coverage,
        warnings,
      } = await inventoryWindow(api, organizationId, "stale", input);
      const cutoff = Date.now() - input.staleDays * 86_400_000;
      let unknownCount = 0;
      const matches = inventory
        .filter((endpoint) => {
          const match = staleOrDisconnected(endpoint, cutoff);
          if (match === null) unknownCount++;
          return match === true;
        })
        .sort((a, b) => String(a.lastSeen ?? "").localeCompare(String(b.lastSeen ?? "")));
      if (unknownCount)
        warnings.push(
          `Missing or invalid check-in time or status leaves ${unknownCount} devices unclassified. Results are a lower bound.`,
        );
      const endpoints = matches.slice(input.offset, input.offset + input.limit);
      return ok(
        {
          organizationId,
          endpoints,
          coverage: { ...coverage, unknownCount, complete: coverage.complete && !unknownCount },
          nextCursor: coverage.nextCursor,
          pagination: pagination(matches.length, !unknownCount),
        },
        [],
        warnings,
      );
    },
    WIDGET_URIS.endpointInventory,
  );

  for (const name of ["action1_list_groups", "action1_list_endpoint_groups"] as const) {
    const legacy = name === "action1_list_groups";
    registerTool(
      server,
      logger,
      name,
      groupReadDescriptions[name],
      organizationInput
        .extend({
          cursor: inventoryCursor,
          limit: z
            .number()
            .int()
            .min(1)
            .max(legacy ? 2000 : 100)
            .default(legacy ? 1000 : 50),
        })
        .strict(),
      async (input) => {
        const organizationId = await resolveOrg(input.organizationId);
        const scope = [name, organizationId];
        const groupSchema = scoped.extend({
          id: safeSegment,
          name: z.string().min(1).max(512),
        });
        const result = await readWindow(
          api.client,
          "endpoints/groups/" + encodeURIComponent(organizationId),
          {},
          pageOffset(scope, input.cursor),
          input.limit,
          (item) => {
            const row = groupSchema.parse(item);
            verifyOrganization(row, organizationId);
            return { id: row.id, name: row.name };
          },
          (row) => row.id,
        );
        const groups = result.items;
        return ok(
          {
            organizationId,
            groups: legacy ? groups.map((g) => g.name).sort() : groups,
            ...(legacy ? { groupDefinitions: groups } : {}),
            totalGroups:
              result.total ?? (result.nextOffset === null ? result.offset + groups.length : null),
            complete: result.nextOffset === null && result.offset === 0,
            nextCursor: pageCursor(scope, result.nextOffset),
            offset: result.offset,
            retrievedAt: result.retrievedAt,
          },
          [{ source: "action1_api", details: "GET /endpoints/groups/{orgId}" }],
          result.issue
            ? [result.issue]
            : result.nextOffset !== null
              ? ["Continue with nextCursor for remaining native groups."]
              : [],
        );
      },
    );
  }
  registerTool(
    server,
    logger,
    "action1_list_group_members",
    groupReadDescriptions.action1_list_group_members,
    organizationInput
      .extend({ groupId: safeSegment, limit: limit100, cursor: inventoryCursor })
      .strict(),
    async (input) => {
      const organizationId = await resolveOrg(input.organizationId);
      const scope = ["groupMembers", organizationId, input.groupId];
      const offset = pageOffset(scope, input.cursor);
      const { group, members, nextOffset, total } = await getGroupMembers(
        api.client,
        organizationId,
        input.groupId,
        offset,
        input.limit,
      );
      return ok(
        {
          organizationId,
          group,
          members,
          offset,
          totalItems: total,
          nextCursor: pageCursor(scope, nextOffset),
          complete: offset === 0 && nextOffset === null,
          retrievedAt: new Date().toISOString(),
        },
        [{ source: "action1_api", details: "GET /endpoints/groups/{orgId}/{groupId}/contents" }],
        nextOffset !== null ? ["Continue with nextCursor to read the remaining members."] : [],
      );
    },
  );

  registerTool(
    server,
    logger,
    "action1_search_updates_across_group",
    "Search for endpoints in a group missing a specific update. Tip: use minSeverity='Critical' for browser updates (Chrome/Edge) — it skips endpoints with no critical updates and dramatically reduces API calls. Use offset+endpointLimit to page through large groups.",
    organizationInput.extend({
      groupName: z.string().min(1),
      cursor: inventoryCursor,
      updateQuery: z.string().min(1),
      minSeverity: z.enum(["Critical", "Important", "Unspecified", "All"]).default("All"),
      offset: z.number().int().min(0).default(0),
      endpointLimit: z.number().int().min(1).max(500).default(200),
      missingUpdateLimitPerEndpoint: z.number().int().min(1).max(100).default(25),
    }),
    async (input) => {
      const organizationId = await resolver.resolve(input.organizationId);
      // Fetch all org endpoints, filter to group, then apply offset+limit for pagination.
      const {
        endpoints: allEndpoints,
        coverage,
        warnings,
      } = await inventoryWindow(api, organizationId, "groupSearch", input, 2000);
      const allGroupEndpoints = allEndpoints.filter((ep) =>
        endpointMatchesGroup(ep, input.groupName),
      );
      const groupEndpoints = allGroupEndpoints.slice(
        input.offset,
        input.offset + input.endpointLimit,
      );
      // Pre-filter using pre-computed summary counts: skip endpoints that provably
      // have no missing updates matching the requested severity tier.
      const scanEndpoints = groupEndpoints.filter((ep) => {
        if (input.minSeverity === "Critical") {
          return ep.missingCriticalUpdates !== 0;
        }
        return ep.missingCriticalUpdates !== 0 || ep.missingOtherUpdates !== 0;
      });
      const queryLower = input.updateQuery.toLowerCase();
      const endpointInventoryMayBeTruncated = !coverage.complete;
      let missingUpdatesMayBeTruncated = false;
      let failedEndpointLookups = 0;
      const results: Array<{ endpoint: Endpoint; matchingUpdates: MissingUpdate[] }> = [];

      const settled = await Promise.allSettled(
        scanEndpoints.map(async (endpoint) => {
          const rawUpdates = await api.getEndpointMissingUpdates(
            organizationId,
            endpoint.id,
            input.missingUpdateLimitPerEndpoint,
          );
          const updates = updatesMeetingSeverity(rawUpdates, input.minSeverity);
          return {
            endpoint,
            possiblyTruncated: rawUpdates.length >= input.missingUpdateLimitPerEndpoint,
            matchingUpdates: updates.filter(
              (u) =>
                u.name.toLowerCase().includes(queryLower) ||
                (u.vendor ?? "").toLowerCase().includes(queryLower),
            ),
          };
        }),
      );

      for (const [index, outcome] of settled.entries()) {
        if (outcome.status === "rejected") {
          missingUpdatesMayBeTruncated = true;
          failedEndpointLookups++;
          const name = scanEndpoints[index]!.name;
          warnings.push(`Could not retrieve updates for ${name}: ${messageFor(outcome.reason)}`);
        } else {
          const { endpoint, matchingUpdates, possiblyTruncated } = outcome.value;
          if (possiblyTruncated) {
            missingUpdatesMayBeTruncated = true;
            warnings.push(
              `Missing updates for ${endpoint.name} (${endpoint.id}) reached the per-endpoint limit of ${input.missingUpdateLimitPerEndpoint}; matching updates may be omitted. Increase missingUpdateLimitPerEndpoint (maximum 100) or inspect this endpoint separately.`,
            );
          }
          if (matchingUpdates.length > 0) results.push({ endpoint, matchingUpdates });
        }
      }

      return ok(
        {
          organizationId,
          groupName: input.groupName,
          updateQuery: input.updateQuery,
          coverage,
          nextCursor: coverage.nextCursor,
          summary: {
            groupEndpointsTotal: allGroupEndpoints.length,
            endpointInventoryMayBeTruncated,
            missingUpdatesMayBeTruncated,
            offset: input.offset,
            pageSize: groupEndpoints.length,
            hasMore: input.offset + groupEndpoints.length < allGroupEndpoints.length,
            endpointsSkippedNoUpdates: groupEndpoints.length - scanEndpoints.length,
            groupEndpointsScanned: scanEndpoints.length - failedEndpointLookups,
            failedEndpointLookups,
            endpointsWithMatches: results.length,
            totalMatchingUpdateInstances: results.reduce(
              (acc, r) => acc + r.matchingUpdates.length,
              0,
            ),
          },
          results,
        },
        [
          { source: "action1_api", details: "GET /endpoints/managed/{organization_id}?fields=*" },
          {
            source: "action1_api",
            details: "GET /endpoints/managed/{organization_id}/{endpoint_id}/missing-updates",
          },
        ],
        warnings,
      );
    },
  );

  registerTool(
    server,
    logger,
    "action1_list_available_updates",
    "List updates by severity or approval. Use id as packageId together with versionId for exact impact. Follow nextCursor even if the filtered page is empty.",
    organizationInput.extend({
      approvalStatus: z.string().max(80).optional(),
      cursor: inventoryCursor,
      minSeverity: z.enum(["Critical", "Important", "Unspecified", "All"]).default("All"),
      limit: z.number().int().min(1).max(500).default(100),
    }),
    async (input) => {
      const organizationId = await resolver.resolve(input.organizationId);
      const filters = { approvalStatus: input.approvalStatus, minSeverity: input.minSeverity };
      const {
        updates: rawUpdates,
        warnings,
        ...coverage
      } = await api.updatePage(organizationId, input.limit, input.cursor, undefined, filters);
      const filtered = updatesMeetingSeverity(rawUpdates, input.minSeverity).filter(
        (update) =>
          !input.approvalStatus ||
          (update.organizationApprovalStatus ?? update.approvalStatus ?? "").toLowerCase() ===
            input.approvalStatus.toLowerCase(),
      );
      return ok(
        {
          organizationId,
          totalReturned: filtered.length,
          ...coverage,
          filters,
          updates: filtered,
        },
        [{ source: "action1_api", details: `GET /updates/${organizationId}` }],
        warnings,
      );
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
  widgetUri?: WidgetUri,
): void {
  const register = server.registerTool.bind(server) as any;
  const config: Record<string, unknown> = {
    description,
    inputSchema,
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
  };
  if (widgetUri && widgetsEnabled()) {
    config._meta = uiMeta(widgetUri);
  }
  const structured =
    widgetUri !== undefined ||
    [
      "action1_list_endpoint_groups",
      "action1_list_group_members",
      "action1_summarize_patch_risk",
      "action1_list_available_updates",
      "action1_list_groups",
    ].includes(name);
  if (structured) config.outputSchema = action1ToolOutputSchema;
  register(name, config, async (input: unknown) => {
    const start = Date.now();
    try {
      const result = sanitizeObject(await handler(input as z.infer<T>));
      const legacyFullText = process.env.ACTION1_LEGACY_FULL_TEXT === "true";
      const fullText =
        legacyFullText || (input as { responseMode?: string }).responseMode === "full";
      const response = asToolResult(result, {
        structured,
        modelPayload: fullText ? result : summarizeForModel(name, result),
        legacyFullText,
      });
      logger.info("mcp_tool_call", {
        name,
        ok: true,
        durationMs: Date.now() - start,
        responseMode: fullText ? "full" : "summary",
        contentBytes: Buffer.byteLength(
          response.content.find((part) => part.type === "text")?.text ?? "",
        ),
        structuredBytes: response.structuredContent
          ? Buffer.byteLength(JSON.stringify(response.structuredContent))
          : 0,
      });
      return response;
    } catch (error) {
      const result = fail(
        error instanceof z.ZodError
          ? new Error("Action1 returned invalid evidence or identifiers.")
          : error,
      );
      logger.warn("mcp_tool_call", {
        name,
        ok: false,
        durationMs: Date.now() - start,
        code: result.ok ? undefined : result.error.code,
      });
      return { ...asToolResult(result, structured), isError: true };
    }
  });
}

function compactEndpoint(endpoint: Record<string, unknown>): Record<string, unknown> {
  return {
    id: endpoint.id,
    name: endpoint.name,
    status: endpoint.status,
    ipAddress: endpoint.ipAddress,
    lastSeen: endpoint.lastSeen,
    missingCriticalUpdates: endpoint.missingCriticalUpdates,
    missingOtherUpdates: endpoint.missingOtherUpdates,
    updateStatus: endpoint.updateStatus,
    rebootRequired: endpoint.rebootRequired,
    groups: endpoint.groups,
  };
}

function summarizeForModel(name: string, payload: unknown): unknown {
  if (!payload || typeof payload !== "object") return payload;
  const envelope = payload as Record<string, unknown>;
  if (envelope.ok !== true || !envelope.data || typeof envelope.data !== "object") return payload;
  const data = envelope.data as Record<string, unknown>;
  const base = { ok: true, evidence: envelope.evidence, warnings: envelope.warnings };
  const continueSummary = {
    instruction:
      "Only 25 rows are shown. Repeat this page with responseMode='full' before following nextCursor.",
  };

  if (
    [
      "action1_search_endpoints",
      "action1_list_devices_missing_critical_updates",
      "action1_list_stale_or_disconnected_endpoints",
    ].includes(name)
  ) {
    const endpoints = Array.isArray(data.endpoints) ? data.endpoints : [];
    const pagination = data.pagination as { offset: number };
    return {
      ...base,
      data: {
        organizationId: data.organizationId,
        // Text-only clients must be able to reach every row. The widget keeps
        // the original pagination for its full page of structured records.
        pagination:
          endpoints.length > 25
            ? { ...pagination, limit: 25, hasMore: true, nextOffset: pagination.offset + 25 }
            : pagination,
        coverage: data.coverage,
        nextCursor: data.nextCursor,
        identifierUsage: data.identifierUsage,
        nextAction: data.nextAction,
        totalReturned: endpoints.length,
        modelRowsTruncated: endpoints.length > 25,
        endpoints: endpoints
          .slice(0, 25)
          .map((endpoint) => compactEndpoint(endpoint as Record<string, unknown>)),
      },
    };
  }

  if (name === "action1_get_endpoint_missing_updates") {
    const updates = Array.isArray(data.updates) ? data.updates : [];
    return {
      ...base,
      data: {
        organizationId: data.organizationId,
        endpoint: compactEndpoint((data.endpoint ?? {}) as Record<string, unknown>),
        complete: updates.length > 25 ? false : data.complete,
        nextAction: updates.length > 25 ? continueSummary : undefined,
        offset: data.offset,
        nextCursor: data.nextCursor,
        sourceTotal: data.sourceTotal,
        summary: data.summary,
        updates: updates.slice(0, 25).map((update) => {
          const item = update as Record<string, unknown>;
          return {
            id: item.id,
            name: item.name,
            version: item.version,
            versionId: item.versionId,
            securitySeverity: item.securitySeverity,
            approvalStatus: item.organizationApprovalStatus ?? item.approvalStatus,
            rebootNeeded: item.rebootNeeded,
            releaseDate: item.releaseDate,
          };
        }),
        modelRowsTruncated: updates.length > 25,
      },
    };
  }

  if (name === "action1_get_automation_history") {
    const runs = Array.isArray(data.runs) ? data.runs : [];
    return {
      ...base,
      data: {
        organizationId: data.organizationId,
        nextCursor: data.nextCursor,
        complete: runs.length > 25 ? false : data.complete,
        nextAction: runs.length > 25 ? continueSummary : undefined,
        available: data.available,
        offset: data.offset,
        totalReturned: runs.length,
        modelRowsTruncated: runs.length > 25,
        runs: runs.slice(0, 25).map((run) => {
          const item = run as Record<string, unknown>;
          return {
            automationName: item.automationName,
            automationId: item.automationId,
            runId: item.runId,
            status: item.status,
            startedAt: item.startedAt,
            finishedAt: item.finishedAt,
            targetEndpoints: item.targetEndpoints,
            targetDetails: item.targetDetails,
          };
        }),
      },
    };
  }

  if (name === "action1_report_group_critical_updates") {
    const endpoints = Array.isArray(data.endpoints) ? data.endpoints : [];
    return {
      ...base,
      data: {
        organizationId: data.organizationId,
        groupName: data.groupName,
        coverage: data.coverage,
        nextCursor: data.nextCursor,
        summary: data.summary,
        updateAggregates: data.updateAggregates,
        endpoints: endpoints.slice(0, 25).map((entry) => {
          const item = entry as Record<string, unknown>;
          const updates = Array.isArray(item.criticalUpdates) ? item.criticalUpdates : [];
          return {
            endpoint: compactEndpoint((item.endpoint ?? {}) as Record<string, unknown>),
            statuses: item.statuses,
            updatesComplete: item.updatesComplete,
            matchingUpdates: updates.length,
            failedUpdateRuns: Array.isArray(item.failedUpdateRuns)
              ? item.failedUpdateRuns.length
              : 0,
          };
        }),
        modelRowsTruncated: endpoints.length > 25,
        notDetailedEndpoints: Array.isArray(data.notDetailedEndpoints)
          ? data.notDetailedEndpoints.length
          : 0,
      },
    };
  }

  return payload;
}

async function findEndpoint(
  api: Action1Api,
  organizationId: string,
  endpointIdOrName: string,
): Promise<Endpoint> {
  const { items, nextOffset } = await api.endpointInventory(organizationId);
  const exact = items.find((item) => item.id === endpointIdOrName);
  if (exact) return exact;
  const names = items.filter((item) => item.name.toLowerCase() === endpointIdOrName.toLowerCase());
  if (nextOffset !== null && safeSegment.safeParse(endpointIdOrName).success) {
    return api.exactEndpoint(organizationId, endpointIdOrName);
  }
  if (nextOffset !== null || names.length > 1) {
    throw new Action1Error(
      "ACTION1_API_ERROR",
      "Endpoint inventory incomplete or name ambiguous. Search for the exact endpoint ID first.",
    );
  }
  const endpoint = names[0];
  if (!endpoint) {
    throw new Action1Error("ACTION1_NOT_FOUND", "Endpoint was not found", false, 404);
  }
  return endpoint;
}

function endpointRisk(endpoint: Endpoint): "low" | "medium" | "high" | "unknown" {
  if ((endpoint.missingCriticalUpdates ?? 0) > 0) return "high";
  if ((endpoint.missingOtherUpdates ?? 0) > 0) return "medium";
  if (endpoint.missingCriticalUpdates === undefined || endpoint.missingOtherUpdates === undefined)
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
  return error instanceof Action1Error ? error.code : "Invalid or unavailable evidence";
}
