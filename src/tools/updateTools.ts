import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { Action1Client } from "../action1/client.js";
import { getPatchReadiness, readinessSchema } from "../action1/patchReadiness.js";
import { safeSegment } from "../action1/readPage.js";
import { getUpdateImpact, impactSchema } from "../action1/updateImpact.js";
import type { Logger } from "../logger.js";
import { patchReadinessDescription, updateImpactDescription } from "../mcp/contract.js";
import { readEvidence, readOnlyTool } from "./toolHelpers.js";

const freshnessWarning =
  "Source scan time is unknown. These read-only results cannot verify or authorize deployment.";

export function registerUpdateTools(
  server: McpServer,
  client: Action1Client,
  resolveOrg: (id?: string) => Promise<string>,
  logger: Logger,
): void {
  const impact = "action1_get_update_impact";
  const readiness = "action1_get_patch_readiness";
  server.registerTool(
    impact,
    { ...readOnlyTool, inputSchema: impactSchema, description: updateImpactDescription },
    (input) =>
      readEvidence(impact, logger, async () => {
        const org = safeSegment.parse(await resolveOrg(input.organizationId));
        const data = await getUpdateImpact(client, org, input);
        const warnings = [freshnessWarning];
        if (!data.complete)
          warnings.push("Partial evidence. Missing rows or counts cannot establish zero impact.");
        if (data.nextCursor)
          warnings.push("Continue with cursor even if the filtered page has no matches.");
        if (data.nextCveCursor) warnings.push("Continue version CVEs with cveCursor.");
        return { data, warnings, details: "Action1 repository version and affected endpoints" };
      }),
  );
  server.registerTool(
    readiness,
    { ...readOnlyTool, inputSchema: readinessSchema, description: patchReadinessDescription },
    (input) =>
      readEvidence(readiness, logger, async () => {
        const org = safeSegment.parse(await resolveOrg(input.organizationId));
        const data = await getPatchReadiness(client, org, input);
        const warnings = [freshnessWarning];
        if (!data.candidates.length)
          warnings.push("An empty candidate list does not establish readiness.");
        if (!data.complete)
          warnings.push(
            "Counts from incomplete sources are lower bounds. Inspect scan, issues and individual candidate evidence.",
          );
        return {
          data,
          warnings,
          details: "Action1 group membership, missing updates and affected endpoints",
        };
      }),
  );
}
