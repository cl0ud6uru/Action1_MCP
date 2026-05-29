import { describe, expect, it, vi } from "vitest";
import { Action1Client } from "../src/action1/client.js";
import { Action1Error } from "../src/errors.js";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

describe("Action1Client", () => {
  it("authenticates and caches tokens", async () => {
    const fetchFn = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({ access_token: "token-1", expires_in: 3600, token_type: "Bearer" }),
      )
      .mockResolvedValueOnce(jsonResponse({ items: [{ id: "org-1" }] }))
      .mockResolvedValueOnce(jsonResponse({ items: [{ id: "org-2" }] }));
    const client = new Action1Client({
      baseUrl: "https://example.test/api/3.0",
      clientId: "client",
      clientSecret: "secret",
      maxRpm: 1000,
      fetchFn,
      sleepFn: async () => undefined,
    });

    await client.get("/organizations");
    await client.get("/organizations");

    expect(fetchFn).toHaveBeenCalledTimes(3);
    expect(fetchFn.mock.calls[0]?.[0].toString()).toBe("https://example.test/api/3.0/oauth2/token");
  });

  it("refreshes token before expiration", async () => {
    const fetchFn = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({ access_token: "token-1", expires_in: 1, token_type: "Bearer" }),
      )
      .mockResolvedValueOnce(jsonResponse({ ok: true }))
      .mockResolvedValueOnce(
        jsonResponse({ access_token: "token-2", expires_in: 3600, token_type: "Bearer" }),
      )
      .mockResolvedValueOnce(jsonResponse({ ok: true }));
    const client = new Action1Client({
      baseUrl: "https://example.test/api/3.0",
      clientId: "client",
      clientSecret: "secret",
      maxRpm: 1000,
      fetchFn,
      sleepFn: async () => undefined,
    });

    await client.get("/organizations");
    await client.get("/organizations");

    expect(
      fetchFn.mock.calls.filter((call) => call[0].toString().includes("/oauth2/token")),
    ).toHaveLength(2);
  });

  it("retries one 429 and then succeeds", async () => {
    const sleeps: number[] = [];
    const fetchFn = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({ access_token: "token-1", expires_in: 3600, token_type: "Bearer" }),
      )
      .mockResolvedValueOnce(jsonResponse({ error: "slow down" }, 429))
      .mockResolvedValueOnce(jsonResponse({ ok: true }));
    const client = new Action1Client({
      baseUrl: "https://example.test/api/3.0",
      clientId: "client",
      clientSecret: "secret",
      maxRpm: 1000,
      fetchFn,
      sleepFn: async (ms) => {
        sleeps.push(ms);
      },
    });

    await expect(client.get("/organizations")).resolves.toEqual({ ok: true });
    expect(sleeps).toContain(1000);
  });

  it("reports token endpoint rate limits cleanly", async () => {
    const sleeps: number[] = [];
    const fetchFn = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ error: "slow down" }, 429))
      .mockResolvedValueOnce(jsonResponse({ error: "still slow" }, 429));
    const client = new Action1Client({
      baseUrl: "https://example.test/api/3.0",
      clientId: "client",
      clientSecret: "secret",
      maxRpm: 1000,
      fetchFn,
      sleepFn: async (ms) => {
        sleeps.push(ms);
      },
    });

    await expect(client.get("/organizations")).rejects.toMatchObject({
      code: "ACTION1_RATE_LIMITED",
      retryable: true,
    } satisfies Partial<Action1Error>);
    expect(sleeps).toEqual([1000]);
  });

  it("redacts secrets from failed responses", async () => {
    const fetchFn = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({ access_token: "token-1", expires_in: 3600, token_type: "Bearer" }),
      )
      .mockResolvedValueOnce(
        new Response("client_secret=super-secret authorization=Bearer abc", { status: 500 }),
      );
    const client = new Action1Client({
      baseUrl: "https://example.test/api/3.0",
      clientId: "client",
      clientSecret: "secret",
      maxRpm: 1000,
      fetchFn,
      sleepFn: async () => undefined,
    });

    try {
      await client.get("/organizations");
      throw new Error("Expected request to fail");
    } catch (error) {
      expect(error).toMatchObject({
        code: "ACTION1_API_ERROR",
      } satisfies Partial<Action1Error>);
      if (!(error instanceof Action1Error)) {
        throw error;
      }
      expect(error.message).not.toContain("super-secret");
      expect(error.message).not.toContain("Bearer abc");
    }
  });
});
