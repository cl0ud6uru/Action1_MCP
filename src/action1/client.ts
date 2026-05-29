import { Action1Error } from "../errors.js";
import { redactSecrets } from "../security/redact.js";
import { action1Paths } from "./endpoints.js";
import { extractItems, getNextPage } from "./pagination.js";
import type { Action1ClientOptions, Action1TokenResponse } from "./types.js";

type QueryValue = string | number | boolean | undefined | null;

interface CachedToken {
  value: string;
  expiresAt: number;
}

export class Action1Client {
  private token?: CachedToken;
  private lastRequestAt = 0;
  private readonly fetchFn: typeof fetch;
  private readonly sleepFn: (ms: number) => Promise<void>;

  constructor(private readonly options: Action1ClientOptions) {
    this.fetchFn = options.fetchFn ?? fetch;
    this.sleepFn = options.sleepFn ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
  }

  async get<T>(path: string, query: Record<string, QueryValue> = {}): Promise<T> {
    return this.request<T>("GET", path, query);
  }

  async getAllPages<T>(
    path: string,
    query: Record<string, QueryValue> = {},
    maxItems = 500,
  ): Promise<T[]> {
    const pageSize = Number(query.limit ?? Math.min(maxItems, 100));
    let from = Number(query.from ?? 0);
    const items: T[] = [];
    let next: string | number | null = from;

    while (next !== null && items.length < maxItems) {
      const pageQuery =
        typeof next === "string" && /^https?:\/\//i.test(next)
          ? {}
          : {
              ...query,
              from,
              ...(typeof next === "string" && next ? { next_page: next } : {}),
              limit: Math.min(pageSize, maxItems - items.length),
            };
      const payload = await this.get<unknown>(
        typeof next === "string" && /^https?:\/\//i.test(next) ? next : path,
        pageQuery,
      );
      items.push(...extractItems<T>(payload));
      next = getNextPage(payload, from, pageSize);
      if (typeof next === "number") {
        from = next;
      } else if (typeof next === "string" && /^\d+$/.test(next)) {
        from = Number(next);
      }
    }

    return items.slice(0, maxItems);
  }

  private async request<T>(
    method: "GET" | "POST" | "PATCH" | "DELETE",
    path: string,
    query: Record<string, QueryValue> = {},
    body?: unknown,
  ): Promise<T> {
    const token = await this.getAccessToken();
    await this.throttle();
    return this.fetchJson<T>(method, this.buildUrl(path, query), token, body, 0);
  }

  private async getAccessToken(): Promise<string> {
    const now = Date.now();
    if (this.token && this.token.expiresAt - 60_000 > now) {
      return this.token.value;
    }

    const response = await this.fetchToken(0);

    if (!response.ok) {
      if (response.status === 429) {
        throw new Action1Error(
          "ACTION1_RATE_LIMITED",
          "Action1 token endpoint is rate-limited",
          true,
          429,
        );
      }
      throw new Action1Error(
        "ACTION1_AUTH_FAILED",
        `Action1 authentication failed with HTTP ${response.status}`,
        response.status >= 500,
        response.status,
      );
    }

    const token = (await response.json()) as Action1TokenResponse;
    this.token = {
      value: token.access_token,
      expiresAt: Date.now() + Math.max(token.expires_in - 30, 1) * 1000,
    };
    return token.access_token;
  }

  private async fetchToken(attempt: number): Promise<Response> {
    const response = await this.fetchFn(this.buildUrl(action1Paths.token), {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: this.options.clientId,
        client_secret: this.options.clientSecret,
      }),
    });

    if (response.status === 429 && attempt === 0) {
      await this.sleepFn(1000);
      return this.fetchToken(1);
    }

    return response;
  }

  private async fetchJson<T>(
    method: "GET" | "POST" | "PATCH" | "DELETE",
    url: string,
    token: string,
    body: unknown,
    attempt: number,
  ): Promise<T> {
    const init: RequestInit = {
      method,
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

    if (response.status === 429) {
      if (attempt === 0) {
        await this.sleepFn(1000);
        return this.fetchJson<T>(method, url, token, body, 1);
      }
      if (this.options.longRateLimitRetry && attempt === 1) {
        await this.sleepFn(60_000);
        return this.fetchJson<T>(method, url, token, body, 2);
      }
      throw new Action1Error("ACTION1_RATE_LIMITED", "Action1 API is rate-limited", true, 429);
    }

    if (!response.ok) {
      const message = await response.text();
      throw new Action1Error(
        response.status === 403
          ? "ACTION1_PERMISSION_DENIED"
          : response.status === 404
            ? "ACTION1_NOT_FOUND"
            : "ACTION1_API_ERROR",
        `Action1 API request failed with HTTP ${response.status}: ${redactSecrets(message)}`,
        response.status >= 500,
        response.status,
      );
    }

    return (await response.json()) as T;
  }

  private async throttle(): Promise<void> {
    const minInterval = Math.ceil(60_000 / this.options.maxRpm);
    const elapsed = Date.now() - this.lastRequestAt;
    if (elapsed < minInterval) {
      await this.sleepFn(minInterval - elapsed);
    }
    this.lastRequestAt = Date.now();
  }

  private buildUrl(path: string, query: Record<string, QueryValue> = {}): string {
    const relativePath = /^https?:\/\//i.test(path) ? path : path.replace(/^\/+/, "");
    const url = new URL(relativePath, `${this.options.baseUrl}/`);
    for (const [key, value] of Object.entries(query)) {
      if (value !== undefined && value !== null && value !== "") {
        url.searchParams.set(key, String(value));
      }
    }
    return url.toString();
  }
}
