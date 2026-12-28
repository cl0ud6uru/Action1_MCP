import { afterEach, describe, expect, it } from "vitest";
import { request, type Server } from "node:http";
import { once } from "node:events";
import type { AddressInfo } from "node:net";
import { createAction1HttpServer } from "../src/http.js";
import { httpSchema, checkOrigin, allowedHosts, type HttpConfig } from "../src/execution/http.js";
import type { IncomingMessage } from "node:http";
import { Logger } from "../src/logger.js";
import type { Action1Api } from "../src/action1/api.js";
import { fixture } from "./executionFixtures.js";

const servers: Server[] = [];
afterEach(async () => {
  for (const server of servers.splice(0)) {
    server.closeAllConnections();
    await new Promise<void>((r) => server.close(() => r()));
  }
});
async function setup(execution = true, mode: "human" | "agent" = "human") {
  const f = await fixture(mode);
  const config = httpSchema.parse({
    MCP_BEARER_TOKEN: "m".repeat(40),
    ACTION1_EXECUTION_ENABLED: execution ? "true" : "false",
    ACTION1_EXECUTION_APPROVAL_MODE: mode,
    ACTION1_APPROVAL_USERNAME: "admin",
    ACTION1_APPROVAL_PASSWORD: "a".repeat(40),
    ACTION1_EXECUTION_POLICY: "/unused",
    ACTION1_EXECUTION_STATE_DIR: "/unused",
  });
  const server = createAction1HttpServer(
    config,
    {} as Action1Api,
    new Logger("error"),
    {},
    execution ? f.service : undefined,
  );
  servers.push(server);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  config.MCP_PUBLIC_URL = url;
  return {
    ...f,
    url,
    config,
    mcp: `Bearer ${config.MCP_BEARER_TOKEN}`,
    admin: `Basic ${Buffer.from(`admin:${config.ACTION1_APPROVAL_PASSWORD}`).toString("base64")}`,
  };
}

describe("HTTP security and human approvals", () => {
  it("boots with the blank optional credentials from Compose, but requires them on enablement", () => {
    const env = {
      MCP_BEARER_TOKEN: "m".repeat(40),
      ACTION1_ADMIN_ENABLED: "false",
      ACTION1_ADMIN_USERNAME: "",
      ACTION1_ADMIN_PASSWORD: "",
      ACTION1_ADMIN_CONFIG_DIR: "/app/admin-config",
      ACTION1_APPROVAL_USERNAME: "",
      ACTION1_APPROVAL_PASSWORD: "",
    };
    expect(httpSchema.parse(env).ACTION1_ADMIN_PASSWORD).toBeUndefined();
    expect(httpSchema.safeParse({ ...env, MCP_PUBLIC_URL: "invalid" }).success).toBe(false);
    expect(httpSchema.safeParse({ ...env, ACTION1_ADMIN_ENABLED: "true" }).success).toBe(false);
    expect(
      httpSchema.safeParse({
        ...env,
        ACTION1_EXECUTION_ENABLED: "true",
        ACTION1_EXECUTION_POLICY: "policy",
        ACTION1_EXECUTION_STATE_DIR: "state",
      }).success,
    ).toBe(false);
  });
  it("requires separate credentials and safe public URLs", () => {
    expect(() => httpSchema.parse({})).toThrow();
    expect(() =>
      httpSchema.parse({ MCP_BEARER_TOKEN: "m".repeat(40), MCP_PUBLIC_URL: "http://example.com" }),
    ).toThrow();
    expect(() =>
      httpSchema.parse({ MCP_BEARER_TOKEN: "m".repeat(40), ACTION1_EXECUTION_ENABLED: "true" }),
    ).toThrow();
    expect(() =>
      httpSchema.parse({
        MCP_BEARER_TOKEN: "m".repeat(40),
        ACTION1_EXECUTION_ENABLED: "true",
        ACTION1_APPROVAL_PASSWORD: "m".repeat(40),
        ACTION1_APPROVAL_USERNAME: "admin",
        ACTION1_EXECUTION_POLICY: "p",
        ACTION1_EXECUTION_STATE_DIR: "d",
      }),
    ).toThrow();
  });
  it("rejects unauthenticated MCP, malformed JSON, oversized bodies and foreign origins while staying healthy", async () => {
    const f = await setup(false);
    expect((await fetch(`${f.url}/mcp`, { method: "POST" })).status).toBe(401);
    const headers = { authorization: f.mcp, "content-type": "application/json" };
    expect((await fetch(`${f.url}/mcp`, { method: "POST", headers, body: "{broken" })).status).toBe(
      400,
    );
    expect(
      (await fetch(`${f.url}/mcp`, { method: "POST", headers, body: "x".repeat(1_048_577) }))
        .status,
    ).toBe(413);
    expect(
      (
        await fetch(`${f.url}/mcp`, {
          method: "POST",
          headers: { ...headers, origin: "https://evil.example" },
          body: "{}",
        })
      ).status,
    ).toBe(403);
    const foreignHost = await new Promise<number | undefined>((resolve, reject) => {
      const req = request(
        `${f.url}/mcp`,
        { method: "POST", headers: { ...headers, host: "evil.example" } },
        (res) => {
          res.resume();
          resolve(res.statusCode);
        },
      );
      req.on("error", reject);
      req.end("{}");
    });
    expect(foreignHost).toBe(403);
    const health = await fetch(`${f.url}/health`);
    expect(health.status).toBe(200);
    expect(health.headers.get("referrer-policy")).toBe("strict-origin");
  });
  it("requires human authentication and CSRF, escapes content, and dispatches only on explicit POST", async () => {
    const f = await setup();
    f.policy.actions[0]!.name = "<script>alert(1)</script>";
    const view = (await f.service.prepare(f.input, "mcp-client")) as { id: string };
    const path = `${f.url}/approvals/${view.id}`;
    expect((await fetch(path, { headers: { authorization: f.mcp } })).status).toBe(401);
    const page = await fetch(path, { headers: { authorization: f.admin } });
    const html = await page.text();
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).toContain("&lt;script&gt;");
    expect(page.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
    expect(f.applyAutomation).not.toHaveBeenCalled();
    const headers = { authorization: f.admin, "content-type": "application/x-www-form-urlencoded" };
    expect((await fetch(path, { method: "POST", headers, body: "decision=approve" })).status).toBe(
      403,
    );
    const csrf = /name="csrf" value="([a-f0-9]+)"/.exec(html)![1]!;
    expect(
      (
        await fetch(path, {
          method: "POST",
          headers: { ...headers, origin: "https://evil.example" },
          body: `decision=approve&csrf=${csrf}`,
        })
      ).status,
    ).toBe(403);
    expect(
      (
        await fetch(path, {
          method: "POST",
          headers,
          body: `decision=approve&csrf=${csrf}`,
          redirect: "manual",
        })
      ).status,
    ).toBe(303);
    expect(f.applyAutomation).toHaveBeenCalledTimes(1);
    expect(
      (
        await fetch(path, {
          method: "POST",
          headers,
          body: `decision=approve&csrf=${csrf}`,
          redirect: "manual",
        })
      ).status,
    ).toBe(409);
    expect(f.applyAutomation).toHaveBeenCalledTimes(1);
  });
  it("does not register execution tools when disabled", async () => {
    const f = await setup(false);
    const initialized = await fetch(`${f.url}/mcp`, {
      method: "POST",
      headers: {
        authorization: f.mcp,
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-06-18",
          capabilities: {},
          clientInfo: { name: "fresh-client", version: "1.0.0" },
        },
      }),
    });
    expect(await initialized.text()).toContain("endpointIds accepts only values from the id field");
    const response = await fetch(`${f.url}/mcp`, {
      method: "POST",
      headers: {
        authorization: f.mcp,
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
    });
    expect(response.status).toBe(200);
    const body = await response.text();
    expect(body).toContain("action1_search_endpoints");
    expect(body).not.toContain("action1_prepare_approved_run");
    expect(body).not.toContain("action1_execute_approved_action");
  });
  it("exposes authenticated direct execution only in agent mode", async () => {
    const f = await setup(true, "agent");
    const call = (method: string, params: unknown, auth = true) =>
      fetch(`${f.url}/mcp`, {
        method: "POST",
        headers: {
          ...(auth ? { authorization: f.mcp } : {}),
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      });
    const tools = await (await call("tools/list", {})).text();
    expect(tools).toContain("action1_execute_approved_action");
    expect(tools).not.toContain("action1_prepare_approved_run");
    expect(
      (
        await call(
          "tools/call",
          { name: "action1_execute_approved_action", arguments: f.input },
          false,
        )
      ).status,
    ).toBe(401);
    expect(f.applyAutomation).not.toHaveBeenCalled();
    const executed = await (
      await call("tools/call", { name: "action1_execute_approved_action", arguments: f.input })
    ).text();
    expect(executed).toContain("submitted");
    expect(executed).not.toContain("approvalUrl");
    expect(f.applyAutomation).toHaveBeenCalledTimes(1);
    expect((await fetch(`${f.url}/approvals/${f.store.all()[0]!.id}`)).status).toBe(404);
  });
});

describe("MCP_ALLOWED_HOSTS", () => {
  const parse = (MCP_ALLOWED_HOSTS: string) =>
    httpSchema.parse({
      MCP_BEARER_TOKEN: "m".repeat(40),
      MCP_PUBLIC_URL: "https://a1-mcp.example.com",
      MCP_ALLOWED_HOSTS,
    });
  const check = (config: HttpConfig, host: string | undefined, origin?: string) =>
    checkOrigin({ headers: { host, ...(origin ? { origin } : {}) } } as IncomingMessage, config);

  it("defaults to the public URL host only", () => {
    const config = parse("");
    expect(allowedHosts(config)).toEqual(["a1-mcp.example.com"]);
    expect(() => check(config, "a1-mcp.example.com")).not.toThrow();
    expect(() => check(config, "action1-mcp:3000")).toThrow(/Host or origin not allowed/);
  });

  it("accepts additional hosts for a second ingress path", () => {
    const config = parse("action1-mcp:3000");
    expect(allowedHosts(config)).toEqual(["a1-mcp.example.com", "action1-mcp:3000"]);
    // Both the reverse proxy and the sidecar dialling the container name work.
    expect(() => check(config, "a1-mcp.example.com")).not.toThrow();
    expect(() => check(config, "action1-mcp:3000")).not.toThrow();
    expect(() => check(config, "evil.example.com")).toThrow(/Host or origin not allowed/);
    expect(() => check(config, undefined)).toThrow(/Host or origin not allowed/);
  });

  it("trims entries and ignores empty ones", () => {
    expect(allowedHosts(parse(" action1-mcp:3000 , , localhost:3000 "))).toEqual([
      "a1-mcp.example.com",
      "action1-mcp:3000",
      "localhost:3000",
    ]);
  });

  it("keeps Origin pinned to MCP_PUBLIC_URL even for allowed hosts", () => {
    const config = parse("action1-mcp:3000");
    // No Origin (server-to-server) is fine on an extra host...
    expect(() => check(config, "action1-mcp:3000")).not.toThrow();
    // ...but a browser Origin must still match the public URL exactly.
    expect(() => check(config, "action1-mcp:3000", "http://action1-mcp:3000")).toThrow(
      /Host or origin not allowed/,
    );
    expect(() => check(config, "a1-mcp.example.com", "https://evil.example.com")).toThrow(
      /Host or origin not allowed/,
    );
    expect(() => check(config, "a1-mcp.example.com", "https://a1-mcp.example.com")).not.toThrow();
  });

  it("rejects entries that are not a bare host or host:port", () => {
    for (const bad of [
      "https://action1-mcp:3000",
      "action1-mcp:3000/mcp",
      "user@action1-mcp:3000",
      "action1 mcp",
    ])
      expect(() => parse(bad)).toThrow();
  });
});
