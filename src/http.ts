#!/usr/bin/env node
import { createServer } from "node:http";
import { once } from "node:events";
import { pathToFileURL } from "node:url";
import { join } from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import { loadConfig } from "./config.js";
import { Action1Client } from "./action1/client.js";
import { Action1Api } from "./action1/api.js";
import { Logger } from "./logger.js";
import { registerAction1Tools } from "./tools/registerTools.js";
import { registerExecutionTools } from "./execution/tools.js";
import { ExecutionService } from "./execution/service.js";
import { RunStore } from "./execution/store.js";
import { readPolicy } from "./execution/policy.js";
import { readPatchPolicy } from "./patch/policy.js";
import { PatchService, type PatchJob } from "./patch/service.js";
import { registerPatchTools } from "./patch/tools.js";
import { ACTION1_SERVER_INSTRUCTIONS } from "./mcp/contract.js";
import {
  AdminConfigStore,
  adminSettingsSchema,
  ConfigurationConflict,
  InvalidPolicyReference,
} from "./admin/config.js";
import { ZodError } from "zod";
import { redactSecrets } from "./security/redact.js";
import { AdminHttpService } from "./admin/http.js";
import {
  httpSchema,
  HttpError,
  checkOrigin,
  allowedHosts,
  equalSecret,
  readBody,
  securityHeaders,
  approvalRoute,
  type HttpConfig,
} from "./execution/http.js";

export function createAction1HttpServer(
  config: HttpConfig,
  api: Action1Api,
  logger: Logger,
  defaultOrgContext: { organizationId?: string } = {},
  execution?: ExecutionService,
  patches?: PatchService,
  admin?: AdminHttpService,
) {
  return createServer({ requestTimeout: 30_000, headersTimeout: 10_000 }, async (req, res) => {
    securityHeaders(res);
    try {
      if (req.url === "/health" && req.method === "GET") {
        res.writeHead(200, { "Content-Type": "text/plain" });
        res.end("ok");
        return;
      }
      checkOrigin(req, config);
      if (/^\/admin(?:[/?]|$)/.test(req.url ?? "") && admin) {
        await admin.handle(req, res);
        return;
      }
      if (req.url?.startsWith("/approvals/") && execution?.approvalMode === "human") {
        await approvalRoute(req, res, execution, config);
        return;
      }
      if (req.url !== "/mcp") throw new HttpError(404, "Not found");
      if (!equalSecret(req.headers.authorization, `Bearer ${config.MCP_BEARER_TOKEN}`))
        throw new HttpError(401, "MCP authentication required");
      if (req.method !== "POST") throw new HttpError(405, "Method not allowed");
      if (!req.headers["content-type"]?.toLowerCase().startsWith("application/json"))
        throw new HttpError(415, "Expected JSON");
      const raw = await readBody(req);
      let parsed: unknown;
      try {
        parsed = JSON.parse(raw);
      } catch {
        throw new HttpError(400, "Malformed JSON");
      }
      const server = new McpServer(
        { name: "action1-mcp", version: "1.0.0" },
        { instructions: ACTION1_SERVER_INSTRUCTIONS },
      );
      registerAction1Tools(server, api, defaultOrgContext, logger);
      if (execution) registerExecutionTools(server, execution, "mcp-client");
      if (patches) registerPatchTools(server, patches, "mcp-client", logger);
      const transport = new StreamableHTTPServerTransport({
        enableJsonResponse: true,
        enableDnsRebindingProtection: true,
        allowedHosts: allowedHosts(config),
        allowedOrigins: [new URL(config.MCP_PUBLIC_URL).origin],
      });
      res.on("close", () => {
        void server.close().catch(() => undefined);
      });
      await server.connect(transport as unknown as Transport);
      await transport.handleRequest(req, res, parsed);
    } catch (error) {
      const adminRequest = /^\/admin(?:[/?]|$)/.test(req.url ?? "");
      const status =
        error instanceof HttpError
          ? error.status
          : adminRequest && error instanceof ConfigurationConflict
            ? 409
            : adminRequest &&
                (error instanceof SyntaxError ||
                  error instanceof InvalidPolicyReference ||
                  error instanceof ZodError)
              ? 400
              : 500;
      if (status === 500) logger.error("HTTP request failed");
      if (!res.headersSent && !res.destroyed) {
        // Parser and validation errors can contain slices of a password-bearing request.
        const message =
          status >= 500
            ? "Request failed"
            : error instanceof SyntaxError
              ? "Malformed JSON"
              : error instanceof ZodError
                ? `Invalid input at ${error.issues.map((issue) => issue.path.join(".") || "root").join(", ")}`
                : error instanceof Error
                  ? redactSecrets(error.message)
                  : "Request failed";
        if (adminRequest) {
          res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
          res.end(JSON.stringify({ error: message }));
        } else {
          res.writeHead(status, { "Content-Type": "text/plain; charset=utf-8" });
          res.end(message);
        }
      } else if (!res.destroyed) res.end();
    }
  });
}

async function main(): Promise<void> {
  const config = loadConfig();
  const parsed = httpSchema.safeParse(process.env);
  if (!parsed.success)
    throw new Error(
      `Invalid HTTP configuration: ${parsed.error.issues.map((i) => i.path.join(".") || i.message).join(", ")}`,
    );
  const httpConfig = parsed.data;
  let adminStore: AdminConfigStore | undefined;
  if (httpConfig.ACTION1_ADMIN_ENABLED === "true") {
    adminStore = new AdminConfigStore(httpConfig.ACTION1_ADMIN_CONFIG_DIR!, {
      settings: adminSettingsSchema.parse({
        version: 1,
        defaultOrganizationId: config.ACTION1_DEFAULT_ORG_ID ?? "",
        maxRpm: config.ACTION1_MAX_RPM,
        logLevel: config.ACTION1_LOG_LEVEL,
        longRateLimitRetry: config.ACTION1_LONG_RATE_LIMIT_RETRY,
        approvalMode: httpConfig.ACTION1_EXECUTION_APPROVAL_MODE,
      }),
      ...(httpConfig.ACTION1_EXECUTION_POLICY
        ? { executionPolicyPath: httpConfig.ACTION1_EXECUTION_POLICY }
        : {}),
      ...(httpConfig.ACTION1_PATCH_POLICY
        ? { patchPolicyPath: httpConfig.ACTION1_PATCH_POLICY }
        : {}),
    });
  }
  const desiredSettings = adminStore?.current().settings;
  const runtimeSettings = adminSettingsSchema.parse({
    version: 1,
    defaultOrganizationId:
      desiredSettings?.defaultOrganizationId ?? config.ACTION1_DEFAULT_ORG_ID ?? "",
    maxRpm: desiredSettings?.maxRpm ?? config.ACTION1_MAX_RPM,
    logLevel: desiredSettings?.logLevel ?? config.ACTION1_LOG_LEVEL,
    longRateLimitRetry: desiredSettings?.longRateLimitRetry ?? config.ACTION1_LONG_RATE_LIMIT_RETRY,
    approvalMode:
      httpConfig.ACTION1_EXECUTION_APPROVAL_MODE === "agent"
        ? (desiredSettings?.approvalMode ?? "agent")
        : "human",
  });
  const logger = new Logger(runtimeSettings.logLevel);
  const client = new Action1Client({
    baseUrl: config.ACTION1_BASE_URL,
    clientId: config.ACTION1_CLIENT_ID,
    clientSecret: config.ACTION1_CLIENT_SECRET,
    maxRpm: runtimeSettings.maxRpm,
    longRateLimitRetry: runtimeSettings.longRateLimitRetry,
  });
  const api = new Action1Api(client.forReadApi(config.ACTION1_READ_API_VERSION));
  let store: RunStore | undefined;
  let execution: ExecutionService | undefined;
  let patchStore: RunStore<PatchJob> | undefined;
  let patches: PatchService | undefined;
  const executionPolicy = adminStore
    ? () => adminStore.current().executionPolicy
    : () => readPolicy(httpConfig.ACTION1_EXECUTION_POLICY!);
  const patchPolicy = adminStore
    ? () => adminStore.current().patchPolicy
    : () => readPatchPolicy(httpConfig.ACTION1_PATCH_POLICY!);
  if (httpConfig.ACTION1_EXECUTION_ENABLED === "true") {
    executionPolicy(); // Fail startup on invalid policy.
    store = new RunStore(httpConfig.ACTION1_EXECUTION_STATE_DIR!);
    try {
      execution = new ExecutionService(
        client,
        executionPolicy,
        store,
        new URL(httpConfig.MCP_PUBLIC_URL).origin,
        Date.now,
        runtimeSettings.approvalMode,
      );
      if (httpConfig.ACTION1_PATCH_POLICY || adminStore) {
        patchPolicy();
        patchStore = new RunStore<PatchJob>(
          join(httpConfig.ACTION1_EXECUTION_STATE_DIR!, "patch-jobs"),
        );
        patches = new PatchService(client, execution, patchPolicy, executionPolicy, patchStore);
      }
    } catch (error) {
      patchStore?.close();
      store.close();
      throw error;
    }
  }
  let requestedExitCode = 0;
  const admin = adminStore
    ? new AdminHttpService(
        adminStore,
        httpConfig.ACTION1_ADMIN_USERNAME!,
        httpConfig.ACTION1_ADMIN_PASSWORD!,
        new URL(httpConfig.MCP_PUBLIC_URL).protocol === "https:",
        client,
        new Action1Api(client),
        runtimeSettings,
        httpConfig.ACTION1_EXECUTION_APPROVAL_MODE,
        execution,
        patches,
        {
          restart: () => {
            // A non-zero intentional exit lets Restart=on-failure supervisors
            // and Docker restart policies bring the same service back up.
            requestedExitCode = 75;
            process.kill(process.pid, "SIGTERM");
          },
        },
      )
    : undefined;
  const server = createAction1HttpServer(
    httpConfig,
    api,
    logger,
    runtimeSettings.defaultOrganizationId
      ? { organizationId: runtimeSettings.defaultOrganizationId }
      : {},
    execution,
    patches,
    admin,
  );
  try {
    server.listen(httpConfig.MCP_PORT, httpConfig.MCP_HOST);
    await once(server, "listening");
  } catch (error) {
    // A failed bind never started a worker. Release only this process's locks
    // so a transient port conflict does not require manual journal recovery.
    patchStore?.close();
    store?.close();
    adminStore?.close();
    throw error;
  }
  execution?.startWorker();
  patches?.startWorker();
  logger.info("Action1 MCP HTTP server started");
  let closing = false;
  const close = () => {
    if (closing) return;
    closing = true;
    const patchShutdown = patches?.close();
    const executionShutdown = execution?.close();
    server.close(() => {
      void (async () => {
        await patchShutdown;
        await executionShutdown;
        patchStore?.close();
        store?.close();
        adminStore?.close();
        process.exit(requestedExitCode);
      })();
    });
    // Do not release the lock on forced shutdown: an interrupted dispatch needs review.
    setTimeout(() => process.exit(1), 35_000).unref();
  };
  process.on("SIGTERM", close);
  process.on("SIGINT", close);
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(() => {
    process.stderr.write(
      "Action1 HTTP startup failed. Check credentials, HTTP configuration, policy, and execution state lock.\n",
    );
    process.exitCode = 1;
  });
}
