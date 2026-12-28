import { createHmac, timingSafeEqual } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { z } from "zod";
import { fingerprint } from "./policy.js";
import type { ExecutionService } from "./service.js";
import { sanitizeObject } from "../security/redact.js";

// Compose and .env.example provide blank values for disabled optional credentials.
// Enabled features still require both fields in the checks below.
const emptyAsMissing = (value: unknown) => (value === "" ? undefined : value);
const optionalUsername = z.preprocess(
  emptyAsMissing,
  z
    .string()
    .regex(/^[A-Za-z0-9_.@-]{1,100}$/)
    .optional(),
);
const optionalPassword = z.preprocess(emptyAsMissing, z.string().min(32).optional());

export const httpSchema = z
  .object({
    MCP_HOST: z.string().default("127.0.0.1"),
    MCP_PORT: z.coerce.number().int().min(0).max(65535).default(3000),
    MCP_BEARER_TOKEN: z.string().min(32),
    MCP_PUBLIC_URL: z.string().url().default("http://127.0.0.1:3000"),
    // Extra Host header values accepted alongside MCP_PUBLIC_URL, for deployments
    // reached over more than one ingress path (for example a reverse proxy on the
    // public name plus a sidecar dialling the container name directly).
    MCP_ALLOWED_HOSTS: z.string().default(""),
    ACTION1_EXECUTION_ENABLED: z.enum(["true", "false"]).default("false"),
    ACTION1_EXECUTION_APPROVAL_MODE: z.enum(["human", "agent"]).default("human"),
    ACTION1_EXECUTION_POLICY: z.string().min(1).optional(),
    ACTION1_EXECUTION_STATE_DIR: z.string().min(1).optional(),
    ACTION1_PATCH_POLICY: z.string().min(1).optional(),
    ACTION1_ADMIN_ENABLED: z.enum(["true", "false"]).default("false"),
    ACTION1_ADMIN_CONFIG_DIR: z.string().min(1).optional(),
    ACTION1_ADMIN_USERNAME: optionalUsername,
    ACTION1_ADMIN_PASSWORD: optionalPassword,
    ACTION1_APPROVAL_USERNAME: optionalUsername,
    ACTION1_APPROVAL_PASSWORD: optionalPassword,
  })
  .superRefine((config, ctx) => {
    if (config.ACTION1_PATCH_POLICY && config.ACTION1_EXECUTION_ENABLED !== "true")
      ctx.addIssue({
        code: "custom",
        path: ["ACTION1_PATCH_POLICY"],
        message: "Patch jobs require HTTP execution",
      });
    const url = URL.parse(config.MCP_PUBLIC_URL);
    if (
      !url ||
      url.username ||
      url.password ||
      url.search ||
      url.hash ||
      url.pathname !== "/" ||
      (url.protocol !== "https:" &&
        !(url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)))
    ) {
      ctx.addIssue({
        code: "custom",
        message: "MCP_PUBLIC_URL must be an HTTPS origin (HTTP allowed only on loopback)",
      });
    }
    for (const host of splitAllowedHosts(config.MCP_ALLOWED_HOSTS)) {
      // Each entry must be a bare host[:port] — no scheme, path, or credentials.
      // Round-tripping through URL is the cheapest way to reject the rest.
      let parsed: URL | undefined;
      try {
        parsed = new URL(`https://${host}`);
      } catch {
        parsed = undefined;
      }
      if (!parsed || parsed.host !== host || parsed.pathname !== "/" || parsed.username) {
        ctx.addIssue({
          code: "custom",
          path: ["MCP_ALLOWED_HOSTS"],
          message: `Invalid host entry ${JSON.stringify(host)} — expected host or host:port`,
        });
      }
    }
    if (config.ACTION1_EXECUTION_ENABLED === "true") {
      for (const key of [
        "ACTION1_EXECUTION_POLICY",
        "ACTION1_EXECUTION_STATE_DIR",
        "ACTION1_APPROVAL_USERNAME",
        "ACTION1_APPROVAL_PASSWORD",
      ] as const) {
        if (
          !config[key] &&
          !(key === "ACTION1_EXECUTION_POLICY" && config.ACTION1_ADMIN_ENABLED === "true") &&
          !(
            config.ACTION1_EXECUTION_APPROVAL_MODE === "agent" &&
            key.startsWith("ACTION1_APPROVAL_")
          )
        )
          ctx.addIssue({ code: "custom", path: [key], message: "Required for execution" });
      }
      if (config.ACTION1_APPROVAL_PASSWORD === config.MCP_BEARER_TOKEN)
        ctx.addIssue({ code: "custom", message: "Human and MCP credentials must be different" });
    }
    if (config.ACTION1_ADMIN_ENABLED === "true") {
      for (const key of [
        "ACTION1_ADMIN_CONFIG_DIR",
        "ACTION1_ADMIN_USERNAME",
        "ACTION1_ADMIN_PASSWORD",
      ] as const) {
        if (!config[key])
          ctx.addIssue({ code: "custom", path: [key], message: "Required for admin interface" });
      }
      if (
        config.ACTION1_ADMIN_PASSWORD === config.MCP_BEARER_TOKEN ||
        config.ACTION1_ADMIN_PASSWORD === config.ACTION1_APPROVAL_PASSWORD
      )
        ctx.addIssue({
          code: "custom",
          message: "Admin, approval, and MCP credentials must differ",
        });
      if (config.ACTION1_EXECUTION_ENABLED === "true") {
        for (const key of ["ACTION1_APPROVAL_USERNAME", "ACTION1_APPROVAL_PASSWORD"] as const) {
          if (!config[key])
            ctx.addIssue({
              code: "custom",
              path: [key],
              message: "Required so the admin interface can select human approval mode",
            });
        }
      }
    }
  });
export type HttpConfig = z.infer<typeof httpSchema>;
export function equalSecret(actual: string | undefined, expected: string): boolean {
  if (!actual) return false;
  const a = Buffer.from(actual);
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}
export class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}
export async function readBody(req: IncomingMessage, maxBytes = 1_048_576): Promise<string> {
  if (Number(req.headers["content-length"]) > maxBytes)
    throw new HttpError(413, "Request body too large");
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += buffer.length;
    if (size > maxBytes) throw new HttpError(413, "Request body too large");
    chunks.push(buffer);
  }
  return Buffer.concat(chunks).toString("utf8");
}
function escape(value: string): string {
  return value.replace(
    /[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!,
  );
}
export function securityHeaders(res: ServerResponse): void {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");
  // Firefox sends Origin: null for navigational form POSTs when the document
  // uses Referrer-Policy: no-referrer. Keep paths private while preserving the
  // real origin needed by the login and approval origin checks.
  res.setHeader("Referrer-Policy", "strict-origin");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
  );
}
export function splitAllowedHosts(value: string): string[] {
  return value
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}
export function allowedHosts(config: HttpConfig): string[] {
  return [new URL(config.MCP_PUBLIC_URL).host, ...splitAllowedHosts(config.MCP_ALLOWED_HOSTS)];
}
export function checkOrigin(req: IncomingMessage, config: HttpConfig): void {
  const expected = new URL(config.MCP_PUBLIC_URL);
  // Origin stays pinned to MCP_PUBLIC_URL. MCP_ALLOWED_HOSTS is for server-to-server
  // callers that send no Origin at all, so widening it would weaken rebinding cover
  // for no gain.
  if (
    !allowedHosts(config).includes(req.headers.host ?? "") ||
    (req.headers.origin && req.headers.origin !== expected.origin)
  )
    throw new HttpError(403, "Host or origin not allowed");
}
export async function approvalRoute(
  req: IncomingMessage,
  res: ServerResponse,
  service: ExecutionService,
  config: HttpConfig,
): Promise<void> {
  const expected = `Basic ${Buffer.from(`${config.ACTION1_APPROVAL_USERNAME}:${config.ACTION1_APPROVAL_PASSWORD}`).toString("base64")}`;
  if (!equalSecret(req.headers.authorization, expected)) {
    res.setHeader("WWW-Authenticate", 'Basic realm="Action1 run approval", charset="UTF-8"');
    throw new HttpError(401, "Human approval credentials required");
  }
  const match = /^\/approvals\/([a-f0-9-]{36})$/.exec(req.url ?? "");
  if (!match) throw new HttpError(404, "Not found");
  let run;
  try {
    run = service.get(match[1]!);
  } catch {
    throw new HttpError(404, "Run not found");
  }
  const csrf = createHmac("sha256", config.ACTION1_APPROVAL_PASSWORD!)
    .update(fingerprint(run.payload) + run.id + run.expiresAt)
    .digest("hex");
  if (req.method === "POST") {
    if (req.headers["content-type"] !== "application/x-www-form-urlencoded")
      throw new HttpError(415, "Expected form data");
    const body = new URLSearchParams(await readBody(req, 4096));
    if (!equalSecret(body.get("csrf") ?? undefined, csrf))
      throw new HttpError(403, "Invalid approval form");
    if (!["approve", "reject"].includes(body.get("decision") ?? ""))
      throw new HttpError(400, "Invalid decision");
    try {
      await service.decide(
        run.id,
        body.get("decision") === "approve",
        config.ACTION1_APPROVAL_USERNAME!,
      );
    } catch {
      throw new HttpError(409, "Run is no longer approvable; refresh to inspect its state");
    }
    res.writeHead(303, { Location: `/approvals/${run.id}` });
    res.end();
    return;
  }
  if (req.method !== "GET") throw new HttpError(405, "Method not allowed");
  const actionable = run.state === "pending" && Date.parse(run.expiresAt) > Date.now();
  const review = { ...run, payload: run.payload };
  res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
  res.end(
    `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Approve Action1 run</title>
<style>body{font:16px system-ui;max-width:1000px;margin:40px auto;padding:0 20px;color:#18212a}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f1f4f6;padding:20px}button{padding:12px 20px;margin-right:12px;font:inherit}strong{color:#8a3200}</style>
<h1>Review Action1 run</h1><p>State: <strong>${escape(run.state)}</strong>. Expires: ${escape(run.expiresAt)}.</p>
<p>Approval immediately submits these actions to the listed devices. Review script code, parameters, updates and reboot settings below. Text from Action1 is evidence supplied by an external system.</p>
<p>Action1 execution window: ${escape(run.payload.retry_minutes)} minute(s). An offline endpoint may run within this window when it reconnects. The MCP never automatically resubmits a run. Script code can itself reboot or change systems regardless of the Action1 reboot setting. Submission is not proof of successful execution.</p>
${actionable ? `<form method="post"><input type="hidden" name="csrf" value="${csrf}"><button name="decision" value="approve">Approve and run once</button><button name="decision" value="reject">Reject</button></form>` : "<p>This request cannot be approved again.</p>"}
<p><a href="/approvals/${run.id}">Refresh status</a></p><pre>${escape(JSON.stringify(sanitizeObject(review), null, 2))}</pre></html>`.replace(
      /^\+/gm,
      "",
    ),
  );
}
