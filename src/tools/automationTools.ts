import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import {
  automationEvidence,
  automationStatus,
  type AutomationLookup,
} from "../action1/automationEvidence.js";
import type { Action1Client } from "../action1/client.js";
import { identifier } from "../execution/policy.js";
import type { Logger } from "../logger.js";
import { readOnlyTool, readEvidence } from "./toolHelpers.js";

import { automationReadDescriptions as descriptions } from "../mcp/contract.js";

const names = {
  schedules: "action1_list_automation_schedules",
  statuses: "action1_get_automation_deployment_statuses",
  instance: "action1_get_automation_instance_status",
  results: "action1_get_automation_instance_results",
  steps: "action1_get_automation_endpoint_details",
};
const organizationId = identifier.optional().describe("Exact Action1 organization ID");
const page = {
  organizationId,
  limit: z.number().int().min(1).max(100).default(25),
  cursor: z.string().min(1).max(128).optional().describe("nextCursor from the same tool and scope"),
};
const instanceId = identifier.describe("Exact Action1 runId or schedule lastInstanceId");

export function registerAutomationTools(
  server: McpServer,
  client: Action1Client,
  resolveOrg: (id?: string) => Promise<string>,
  logger: Logger,
) {
  const read = (lookup: AutomationLookup & { organizationId?: string | undefined }) =>
    readEvidence(names[lookup.kind], logger, async () =>
      automationEvidence(client, await resolveOrg(lookup.organizationId), lookup),
    );
  server.registerTool(
    names.schedules,
    {
      ...readOnlyTool,
      description: descriptions.schedules,
      inputSchema: z.strictObject({ ...page, query: z.string().trim().min(1).max(200).optional() }),
    },
    (input) => read({ ...input, kind: "schedules" }),
  );
  server.registerTool(
    names.statuses,
    {
      ...readOnlyTool,
      description: descriptions.statuses,
      inputSchema: z.strictObject({
        ...page,
        automationId: identifier.describe(
          "Exact automationId from action1_list_automation_schedules",
        ),
      }),
    },
    (input) => read({ ...input, kind: "statuses" }),
  );
  server.registerTool(
    names.instance,
    {
      ...readOnlyTool,
      description: descriptions.instance,
      inputSchema: z.strictObject({ organizationId, instanceId }),
    },
    (input) => read({ ...input, kind: "instance" }),
  );
  server.registerTool(
    names.results,
    {
      ...readOnlyTool,
      description: descriptions.results,
      inputSchema: z.strictObject({ ...page, instanceId, status: automationStatus.optional() }),
    },
    (input) => read({ ...input, kind: "results" }),
  );
  server.registerTool(
    names.steps,
    {
      ...readOnlyTool,
      description: descriptions.steps,
      inputSchema: z.strictObject({
        ...page,
        instanceId,
        endpointId: identifier.describe(
          "Exact endpointId from action1_get_automation_instance_results",
        ),
      }),
    },
    (input) => read({ ...input, kind: "steps" }),
  );
}
