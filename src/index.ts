#!/usr/bin/env node
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { loadConfig } from "./config.js";
import { Action1Client } from "./action1/client.js";
import { Action1Api } from "./action1/api.js";
import { Logger } from "./logger.js";
import { registerAction1Tools } from "./tools/registerTools.js";
import { ACTION1_SERVER_INSTRUCTIONS } from "./mcp/contract.js";

async function main(): Promise<void> {
  const config = loadConfig();
  const logger = new Logger(config.ACTION1_LOG_LEVEL);
  const client = new Action1Client({
    baseUrl: config.ACTION1_BASE_URL,
    clientId: config.ACTION1_CLIENT_ID,
    clientSecret: config.ACTION1_CLIENT_SECRET,
    maxRpm: config.ACTION1_MAX_RPM,
    longRateLimitRetry: config.ACTION1_LONG_RATE_LIMIT_RETRY,
  });
  const api = new Action1Api(client.forReadApi(config.ACTION1_READ_API_VERSION));
  const server = new McpServer(
    {
      name: "action1-mcp",
      version: "1.0.0",
    },
    { instructions: ACTION1_SERVER_INSTRUCTIONS },
  );

  registerAction1Tools(
    server,
    api,
    config.ACTION1_DEFAULT_ORG_ID ? { organizationId: config.ACTION1_DEFAULT_ORG_ID } : {},
    logger,
  );

  const transport = new StdioServerTransport();
  await server.connect(transport);
  logger.info("Action1 MCP server started");
}

main().catch((error) => {
  process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
});
