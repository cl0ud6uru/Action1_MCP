import { Action1Error } from "../errors.js";
import { action1Paths } from "./endpoints.js";
import { operationalPage } from "./pagination.js";
import { readPage } from "./readPage.js";
import {
  enterpriseVersion,
  normalizeV4Read,
  prepareV4Read,
  v4BaseUrl,
  type ReadApiVersion,
} from "./compatibility.js";
import type { Action1ClientOptions, Action1TokenResponse } from "./types.js";

type QueryValue = string | number | boolean | undefined | null;

function retryAfterSeconds(response: Response, now: number): number | undefined {
  const value = response.headers.get("retry-after")?.trim();
  if (!value) return undefined;
  if (/^\d+$/.test(value)) return Math.min(Number(value), Number.MAX_SAFE_INTEGER);
  // HTTP dates begin with a weekday. Date.parse alone would interpret "-1" as a date.
  if (!/^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)/i.test(value)) return undefined;
  const at = Date.parse(value);
  return Number.isFinite(at) ? Math.max(0, Math.ceil((at - now) / 1000)) : undefined;
}

interface CachedToken {
  value: string;
  expiresAt: number;
}

// The pinned operational client and the MCP evidence reader share credentials and a single budget.
class Action1Session {
  token?: CachedToken;
  tokenRequest: Promise<string> | undefined;
  dispatchTimestamps: number[] = [];
  throttleChain: Promise<void> = Promise.resolve();
}

export class Action1Client {
  private session = new Action1Session();
  private readVersion?: ReadApiVersion;
  private discovery: Promise<void> | undefined;
  private readonly windowMs = 60_000;
  private readonly fetchFn: typeof fetch;
  private readonly sleepFn: (ms: number) => Promise<void>;
  private readonly nowFn: () => number;

  constructor(private readonly options: Action1ClientOptions) {
    this.fetchFn = options.fetchFn ?? fetch;
    this.sleepFn = options.sleepFn ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
    this.nowFn = options.nowFn ?? (() => Date.now());
  }

  /** Isolate API selection from admin, patch planning, dispatch and reconciliation. */
  forReadApi(version: ReadApiVersion): Action1Client {
    if (version !== "3.0") v4BaseUrl(this.options.baseUrl);
    const reader = new Action1Client(this.options);
    reader.session = this.session;
    reader.readVersion = version;
    return reader;
  }

  private get apiBase(): string {
    return this.readVersion === "4.0" ? v4BaseUrl(this.options.baseUrl) : this.options.baseUrl;
  }

  isSameApiOrigin(url: URL): boolean {
    return url.origin === new URL(this.apiBase).origin;
  }

  private async discoverReadVersion(): Promise<void> {
    const url = this.buildUrl("enterprise", {}, v4BaseUrl(this.options.baseUrl));
    // A missing token endpoint is an authentication failure. Only an authenticated
    // 404 on this specific GET indicates a legacy enterprise.
    const token = await this.getAccessToken();
    try {
      const response = await this.send("GET", url, token, undefined, 0);
      if (response.status !== 200)
        throw new Action1Error("ACTION1_API_ERROR", "Unexpected enterprise response");
      this.readVersion = enterpriseVersion(await response.json());
    } catch (error) {
      if (error instanceof Action1Error) {
        if (error.code === "ACTION1_NOT_FOUND" && error.status === 404) {
          this.readVersion = "3.0";
          return;
        }
        throw new Action1Error(
          error.code,
          "Action1 read API version discovery failed",
          error.retryable,
          error.status,
          error.retryAfterSeconds,
        );
      }
      throw new Action1Error(
        "ACTION1_API_ERROR",
        "Action1 read API version discovery failed",
        !(error instanceof SyntaxError),
      );
    }
  }

  async get<T>(path: string, query: Record<string, QueryValue> = {}): Promise<T> {
    if (this.readVersion === "auto") {
      this.buildUrl(path); // Reject out-of-scope paths before authentication or discovery.
      this.discovery ??= this.discoverReadVersion().finally(() => {
        this.discovery = undefined;
      });
      await this.discovery;
    }
    return this.request<T>("GET", path, query);
  }

  /** Extract only the offset. Keep the original resource and filters even for absolute links. */
  pageOffset(path: string, next: string): number {
    const resource = new URL(this.buildUrl(path));
    const link = URL.parse(next, resource);
    const apiAlias = "/API/" + path.replace(/^\/+/, "");
    const offset = link?.searchParams.get("from");
    if (
      !link ||
      link.origin !== resource.origin ||
      link.username ||
      link.password ||
      link.hash ||
      (link.pathname !== resource.pathname && link.pathname !== apiAlias) ||
      !offset ||
      link.searchParams.getAll("from").length !== 1 ||
      !/^\d+$/.test(offset) ||
      !Number.isSafeInteger(Number(offset))
    )
      throw new Action1Error("ACTION1_API_ERROR", "Unrecognized inventory page link");
    return Number(offset);
  }

  // Deliberately narrow: there is no public raw write API. Writes are never retried.
  async applyAutomation(
    organizationId: string,
    payload: unknown,
    beforeDispatch?: () => void,
  ): Promise<unknown> {
    if (this.readVersion) throw new Error("The Action1 evidence reader cannot submit automations");
    if (!organizationId || /^(?:all|\.{1,2})$/i.test(organizationId))
      throw new Error("A specific organization is required");
    return this.request(
      "POST",
      `automations/instances/${encodeURIComponent(organizationId)}`,
      {},
      payload,
      beforeDispatch,
    );
  }

  async getAllPages<T>(
    path: string,
    query: Record<string, QueryValue> = {},
    maxItems = 500,
    requireCompleteEnvelope = false,
  ): Promise<T[]> {
    const pageSize = Number(query.limit ?? Math.min(maxItems, 100));
    let from = Number(query.from ?? 0);
    const items: T[] = [];
    let expected: number | null = null;
    let minimumTotal = 0;
    let cursor: string | undefined;
    const cursors = new Set<string>();
    while (items.length < maxItems) {
      const limit = Math.min(pageSize, maxItems - items.length);
      const page = this.readVersion
        ? await readPage(this, path, query, from, limit)
        : operationalPage(
            this,
            path,
            await this.get<unknown>(path, {
              ...query,
              from,
              limit,
              ...(cursor ? { next_page: cursor } : {}),
            }),
            from,
            limit,
            requireCompleteEnvelope,
          );
      cursor = "cursor" in page && typeof page.cursor === "string" ? page.cursor : undefined;
      if (cursor) {
        if (cursors.has(cursor))
          throw new Action1Error("ACTION1_API_ERROR", "Repeated inventory page");
        cursors.add(cursor);
      }
      expected ??= page.total;
      minimumTotal = Math.max(minimumTotal, page.lowerBound ?? 0);
      const end = from + page.items.length;
      if (
        (page.nextOffset === null && end < minimumTotal) ||
        (expected !== null &&
          (expected < minimumTotal ||
            (page.total !== null && page.total !== expected) ||
            (page.nextOffset === null ? end !== expected : end >= expected)))
      )
        throw new Action1Error("ACTION1_API_ERROR", "Inventory total changed during pagination");
      items.push(...(page.items as T[]));
      if (page.nextOffset === null) break;
      from = page.nextOffset;
    }
    return items;
  }

  private async request<T>(
    method: "GET" | "POST",
    path: string,
    query: Record<string, QueryValue> = {},
    body?: unknown,
    beforeDispatch?: () => void,
  ): Promise<T> {
    const url = new URL(this.buildUrl(path, query));
    const route = url.pathname.slice(new URL(this.apiBase).pathname.length);
    if (this.readVersion === "4.0") prepareV4Read(route, url);
    const token = await this.getAccessToken();
    const response = await this.send(method, url.href, token, body, 0, beforeDispatch);
    const payload: unknown = await response.json().catch(() => {
      throw new Action1Error("ACTION1_API_ERROR", "Invalid Action1 JSON response");
    });
    return (this.readVersion === "4.0" ? normalizeV4Read(route, payload) : payload) as T;
  }

  private async getAccessToken(): Promise<string> {
    if (!this.session.tokenRequest) {
      this.session.tokenRequest = this.loadAccessToken().finally(() => {
        this.session.tokenRequest = undefined;
      });
    }
    return this.session.tokenRequest;
  }

  private async loadAccessToken(): Promise<string> {
    const now = this.nowFn();
    if (this.session.token && this.session.token.expiresAt - 60_000 > now) {
      return this.session.token.value;
    }

    const response = await this.fetchToken(0);

    if (!response.ok) {
      await response.body?.cancel().catch(() => undefined);
      throw new Action1Error(
        "ACTION1_AUTH_FAILED",
        `Action1 authentication failed with HTTP ${response.status}`,
        response.status >= 500,
        response.status,
      );
    }

    const token = (await response.json().catch(() => null)) as Action1TokenResponse | null;
    if (
      !token ||
      typeof token.access_token !== "string" ||
      !token.access_token.trim() ||
      !Number.isFinite(Number(token.expires_in)) ||
      Number(token.expires_in) <= 0
    )
      throw new Action1Error("ACTION1_AUTH_FAILED", "Invalid Action1 token response");
    this.session.token = {
      value: token.access_token,
      expiresAt: this.nowFn() + Math.max(token.expires_in - 30, 1) * 1000,
    };
    return token.access_token;
  }

  private async fetchToken(attempt: number): Promise<Response> {
    await this.throttle();
    const response = await this.fetchFn(
      this.buildUrl(action1Paths.token, {}, this.options.baseUrl),
      {
        redirect: "error",
        signal: AbortSignal.timeout(30_000),
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          client_id: this.options.clientId,
          client_secret: this.options.clientSecret,
        }),
      },
    );

    if (response.status === 429) {
      await this.waitForRateLimitRetry(
        response,
        attempt === 0 ? 1 : undefined,
        "Action1 token endpoint is rate-limited",
      );
      return this.fetchToken(attempt + 1);
    }

    return response;
  }

  private async send(
    method: "GET" | "POST",
    url: string,
    token: string,
    body: unknown,
    attempt: number,
    beforeDispatch?: () => void,
  ): Promise<Response> {
    await this.throttle();
    beforeDispatch?.();
    const init: RequestInit = {
      method,
      redirect: "error",
      signal: AbortSignal.timeout(30_000),
      headers: {
        authorization: `Bearer ${token}`,
        accept: "application/json",
        ...(body === undefined ? {} : { "content-type": "application/json" }),
      },
    };
    if (body !== undefined) {
      init.body = JSON.stringify(body);
    }

    const response = await this.fetchFn(url, init);

    if (response.status === 429 && method === "GET") {
      const fallbackSeconds =
        attempt === 0 ? 1 : attempt === 1 && this.options.longRateLimitRetry ? 60 : undefined;
      await this.waitForRateLimitRetry(response, fallbackSeconds, "Action1 API is rate-limited");
      return this.send(method, url, token, body, attempt + 1);
    }

    if (!response.ok) {
      // Drop only the credential this response rejected. A concurrent request
      // may already have refreshed it. Never replay the failed request.
      if (response.status === 401 && this.session.token?.value === token) delete this.session.token;
      await response.body?.cancel().catch(() => undefined);
      throw new Action1Error(
        response.status === 401
          ? "ACTION1_AUTH_FAILED"
          : response.status === 403
            ? "ACTION1_PERMISSION_DENIED"
            : response.status === 404
              ? "ACTION1_NOT_FOUND"
              : "ACTION1_API_ERROR",
        `Action1 API request failed with HTTP ${response.status}`,
        response.status >= 500,
        response.status,
        response.status === 429 ? retryAfterSeconds(response, this.nowFn()) : undefined,
      );
    }

    return response;
  }

  private async waitForRateLimitRetry(
    response: Response,
    fallbackSeconds: number | undefined,
    message: string,
  ): Promise<void> {
    await response.body?.cancel().catch(() => undefined);
    const minimum = retryAfterSeconds(response, this.nowFn());
    // Longer waits are returned to the caller, never truncated into an early retry.
    if (fallbackSeconds === undefined || (minimum !== undefined && minimum > 60))
      throw new Action1Error("ACTION1_RATE_LIMITED", message, true, 429, minimum);
    await this.sleepFn(Math.max(fallbackSeconds, minimum ?? 0) * 1000);
  }

  private throttle(): Promise<void> {
    // Callers chain through throttleChain so window reads/writes are atomic.
    // Each slot bursts immediately if budget allows; otherwise sleeps until
    // the oldest timestamp exits the 60-second window and a slot opens up.
    const session = this.session;
    const slot = session.throttleChain.then(async () => {
      while (true) {
        const now = this.nowFn();
        session.dispatchTimestamps = session.dispatchTimestamps.filter(
          (t) => now - t < this.windowMs,
        );
        if (session.dispatchTimestamps.length < this.options.maxRpm) {
          session.dispatchTimestamps.push(now);
          return;
        }
        const waitMs = session.dispatchTimestamps[0]! + this.windowMs - now + 1;
        await this.sleepFn(waitMs);
      }
    });
    session.throttleChain = slot.catch(() => undefined);
    return slot;
  }

  private buildUrl(
    path: string,
    query: Record<string, QueryValue> = {},
    baseUrl = this.apiBase,
  ): string {
    const relativePath = /^https?:\/\//i.test(path) ? path : path.replace(/^\/+/, "");
    const base = new URL(`${baseUrl}/`);
    const url = new URL(relativePath, base);
    if (
      url.origin !== base.origin ||
      !url.pathname.startsWith(base.pathname) ||
      url.username ||
      url.password ||
      url.hash
    ) {
      throw new Action1Error(
        "ACTION1_API_ERROR",
        "Action1 URL is outside the configured API base",
        false,
      );
    }
    for (const [key, value] of Object.entries(query)) {
      if (value !== undefined && value !== null && value !== "") {
        url.searchParams.set(key, String(value));
      }
    }
    return url.toString();
  }
}
