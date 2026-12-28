import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { Action1Api } from "../action1/api.js";
import { safeSegment } from "../action1/readPage.js";
import {
  catalogInput,
  drilldownInput,
  listReports,
  reportRows,
  reportStatus,
  snapshotInput,
  statusInput,
} from "../action1/reportReads.js";
import type { Logger } from "../logger.js";
import { reportReadDescriptions } from "../mcp/contract.js";
import { readEvidence, readOnlyTool } from "./toolHelpers.js";

export function registerReportReads(
  server: McpServer,
  api: Action1Api,
  resolveOrg: (id?: string) => Promise<string>,
  logger: Logger,
): void {
  const organization = async (id?: string) => safeSegment.parse(await resolveOrg(id));
  const catalog = "action1_list_reports";
  const status = "action1_get_report_status";
  const snapshot = "action1_get_report_snapshot";
  const drilldown = "action1_get_report_drilldown";
  const coverage =
    "Generation counters cover requests sent by Action1. Fleet coverage and endpoint scan freshness remain unverified.";
  server.registerTool(
    catalog,
    { ...readOnlyTool, inputSchema: catalogInput, description: reportReadDescriptions[catalog] },
    (input) =>
      readEvidence(catalog, logger, async () => ({
        data: await listReports(api, await organization(input.organizationId), input),
        warnings: [
          "The saved report library is enterprise-wide under the credential's permissions.",
        ],
        details: "GET /reports/all",
      })),
  );
  server.registerTool(
    status,
    { ...readOnlyTool, inputSchema: statusInput, description: reportReadDescriptions[status] },
    (input) =>
      readEvidence(status, logger, async () => {
        const data = await reportStatus(
          api.client,
          await organization(input.organizationId),
          input,
        );
        const warnings = [coverage];
        if (data.nextCursor) warnings.push("Continue the error list with nextCursor.");
        if (data.generation.state === "unknown")
          warnings.push("Missing or inconsistent report counters. Generation state is unknown.");
        return { data, warnings, details: "Saved report generation counters and error categories" };
      }),
  );
  for (const [name, inputSchema] of [
    [snapshot, snapshotInput],
    [drilldown, drilldownInput],
  ] as const)
    server.registerTool(
      name,
      { ...readOnlyTool, inputSchema, description: reportReadDescriptions[name] },
      (input: Parameters<typeof reportRows>[2]) =>
        readEvidence(name, logger, async () => {
          const data = await reportRows(
            api.client,
            await organization(input.organizationId),
            input,
          );
          const warnings = [
            coverage,
            "Only recognized status and count fields are shown. Use row IDs only for report drilldown.",
          ];
          if (data.generation.state !== "complete")
            warnings.push(
              "Report generation is incomplete or unknown. Check action1_get_report_status.",
            );
          if (input.liveOnly)
            warnings.push(
              "Only confirmed live responses are shown. Continue with nextCursor through empty pages.",
            );
          else if (data.nextCursor) warnings.push("Continue the row list with nextCursor.");
          return {
            data,
            warnings,
            details: name === snapshot ? "Saved report rows" : "Saved report detail rows",
          };
        }),
    );
}
