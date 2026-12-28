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

  it.each([
    ["7", 7000],
    ["Tue, 08 Dec 2026 18:00:08 GMT", 8000],
    ["Mon, 07 Dec 2026 18:00:07 GMT", 1000],
    ["invalid", 1000],
  ] as const)("honors Retry-After %s on a read", async (header, wait) => {
    const rateLimited = new Response(null, { status: 429, headers: { "Retry-After": header } });
    const fetchFn = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ access_token: "mock", expires_in: 3600 }))
      .mockResolvedValueOnce(rateLimited)
      .mockResolvedValueOnce(jsonResponse({ items: [] }));
    const sleepFn = vi.fn(async () => undefined);
    const client = new Action1Client({
      baseUrl: "https://example.test/api/3.0",
      clientId: "client",
      clientSecret: "mock-secret",
      maxRpm: 25,
      nowFn: () => Date.parse("2026-12-08T18:00:00.250Z"),
      fetchFn,
      sleepFn,
    });
    await expect(client.get("organizations")).resolves.toEqual({ items: [] });
    expect(sleepFn).toHaveBeenCalledExactlyOnceWith(wait);
  });

  it.each(["read", "token"])(
    "surfaces a long %s backoff without retrying early",
    async (operation) => {
      const fetchFn = vi.fn<typeof fetch>();
      if (operation === "read")
        fetchFn.mockResolvedValueOnce(jsonResponse({ access_token: "mock", expires_in: 3600 }));
      fetchFn.mockResolvedValueOnce(
        new Response(null, { status: 429, headers: { "Retry-After": "900" } }),
      );
      const sleepFn = vi.fn(async () => undefined);
      const client = new Action1Client({
        baseUrl: "https://example.test/api/3.0",
        clientId: "client",
        clientSecret: "mock-secret",
        maxRpm: 25,
        longRateLimitRetry: true,
        fetchFn,
        sleepFn,
      });
      await expect(client.get("organizations")).rejects.toMatchObject({
        code: "ACTION1_RATE_LIMITED",
        status: 429,
        retryable: true,
        retryAfterSeconds: 900,
      });
      expect(sleepFn).not.toHaveBeenCalled();
      expect(fetchFn).toHaveBeenCalledTimes(operation === "read" ? 2 : 1);
    },
  );

  it("uses the latest header when the GET retry budget is exhausted", async () => {
    const fetchFn = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ access_token: "mock", expires_in: 3600 }))
      .mockResolvedValueOnce(new Response(null, { status: 429, headers: { "Retry-After": "2" } }))
      .mockResolvedValueOnce(new Response(null, { status: 429, headers: { "Retry-After": "12" } }));
    const sleepFn = vi.fn(async () => undefined);
    const client = new Action1Client({
      baseUrl: "https://example.test/api/3.0",
      clientId: "client",
      clientSecret: "mock-secret",
      maxRpm: 25,
      fetchFn,
      sleepFn,
    });
    await expect(client.get("organizations")).rejects.toMatchObject({ retryAfterSeconds: 12 });
    expect(sleepFn).toHaveBeenCalledExactlyOnceWith(2000);
    expect(fetchFn).toHaveBeenCalledTimes(3);
  });

  it("keeps authentication failure separate from a forbidden resource and never replays either", async () => {
    const authDenied = vi.fn<typeof fetch>().mockResolvedValue(jsonResponse({}, 403));
    const resourceDenied = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ access_token: "mock", expires_in: 3600 }))
      .mockResolvedValueOnce(jsonResponse({}, 403));
    const options = {
      baseUrl: "https://example.test/api/3.0",
      clientId: "client",
      clientSecret: "mock-secret",
      maxRpm: 25,
    };
    await expect(
      new Action1Client({ ...options, fetchFn: authDenied }).get("organizations"),
    ).rejects.toMatchObject({ code: "ACTION1_AUTH_FAILED", status: 403, retryable: false });
    await expect(
      new Action1Client({ ...options, fetchFn: resourceDenied }).get("organizations"),
    ).rejects.toMatchObject({ code: "ACTION1_PERMISSION_DENIED", status: 403, retryable: false });
    expect(authDenied).toHaveBeenCalledTimes(1);
    expect(resourceDenied).toHaveBeenCalledTimes(2);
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

  it("concurrent requests burst up to maxRpm then wait for the next window", async () => {
    const dispatches: number[] = [];
    let time = 0;
    const fetchFn = vi.fn<typeof fetch>().mockImplementation(async (url) => {
      if (url.toString().includes("/oauth2/token")) {
        return jsonResponse({ access_token: "t", expires_in: 3600, token_type: "Bearer" });
      }
      dispatches.push(time);
      return jsonResponse({ items: [] });
    });
    const client = new Action1Client({
      baseUrl: "https://example.test/api/3.0",
      clientId: "c",
      clientSecret: "s",
      maxRpm: 2, // 2 per 60-second window
      fetchFn,
      nowFn: () => time,
      sleepFn: async (ms) => {
        time += ms;
      },
    });

    // Authentication plus four concurrent reads share the same budget of two calls per window.
    await Promise.all([client.get("/a"), client.get("/b"), client.get("/c"), client.get("/d")]);

    expect(dispatches).toHaveLength(4);
    // Authentication also consumes a slot: only the first data request fits at t≈0.
    expect(dispatches[0]!).toBeLessThan(100);
    expect(dispatches[1]!).toBeGreaterThanOrEqual(60_000);
    // Later reads wait for further windows.
    expect(dispatches[2]!).toBeGreaterThanOrEqual(60_000);
    expect(dispatches[3]!).toBeGreaterThanOrEqual(60_000);
    // The fifth total API call (fourth read) requires a third window.
    expect(dispatches[3]!).toBeGreaterThanOrEqual(120_000);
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

describe("execution transport safety", () => {
  function clientWith(fetchFn: typeof fetch) {
    return new Action1Client({
      baseUrl: "https://example.test/api/3.0",
      clientId: "client",
      clientSecret: "secret",
      maxRpm: 25,
      fetchFn,
    });
  }
  it.each([429, 500])("never retries an automation submission with HTTP %s", async (status) => {
    const fetchFn = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ access_token: "t", expires_in: 3600 }))
      .mockResolvedValueOnce(jsonResponse({ error: "failed" }, status));
    await expect(clientWith(fetchFn).applyAutomation("org-1", { name: "test" })).rejects.toThrow();
    expect(fetchFn).toHaveBeenCalledTimes(2);
    expect(fetchFn.mock.calls[1]![0]).toBe(
      "https://example.test/api/3.0/automations/instances/org-1",
    );
    expect(fetchFn.mock.calls[1]![1]).toMatchObject({ method: "POST", redirect: "error" });
  });
  it("does not retry a network failure on submission", async () => {
    const fetchFn = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ access_token: "t", expires_in: 3600 }))
      .mockRejectedValueOnce(new Error("timeout"));
    await expect(clientWith(fetchFn).applyAutomation("org-1", {})).rejects.toThrow();
    expect(fetchFn).toHaveBeenCalledTimes(2);
  });
  it.each(["https://evil.test/api/3.0/data", "https://example.test/outside", "../outside"])(
    "rejects out-of-base URLs %s before authentication",
    async (path) => {
      const fetchFn = vi.fn<typeof fetch>();
      await expect(clientWith(fetchFn).get(path)).rejects.toThrow("outside");
      expect(fetchFn).not.toHaveBeenCalled();
    },
  );
  it("rejects a hostile next page without forwarding the bearer token", async () => {
    const fetchFn = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ access_token: "t", expires_in: 3600 }))
      .mockResolvedValueOnce(
        jsonResponse({ items: [{ id: "one" }], next_page: "https://evil.test/page" }),
      );
    await expect(clientWith(fetchFn).getAllPages("/organizations")).rejects.toThrow();
    expect(fetchFn).toHaveBeenCalledTimes(2);
  });
  it("counts token calls and read retries in the same rate budget", async () => {
    let now = 0;
    const dispatches: number[] = [];
    const fetchFn = vi.fn<typeof fetch>().mockImplementation(async (url) => {
      dispatches.push(now);
      if (String(url).includes("oauth2"))
        return jsonResponse({ access_token: "t", expires_in: 3600 });
      return jsonResponse({}, dispatches.length === 2 ? 429 : 200);
    });
    const client = new Action1Client({
      baseUrl: "https://example.test/api/3.0",
      clientId: "c",
      clientSecret: "s",
      maxRpm: 2,
      fetchFn,
      nowFn: () => now,
      sleepFn: async (ms) => {
        now += ms;
      },
    });
    await client.get("organizations");
    expect(dispatches).toHaveLength(3);
    expect(dispatches[2]! - dispatches[0]!).toBeGreaterThanOrEqual(60_000);
  });
});

it("checks revocation after waiting for the dispatch budget", async () => {
  let now = 0;
  let revoked = false;
  const fetchFn = vi
    .fn<typeof fetch>()
    .mockResolvedValue(jsonResponse({ access_token: "token", expires_in: 3600 }));
  const client = new Action1Client({
    baseUrl: "https://example.test/api/3.0",
    clientId: "c",
    clientSecret: "s",
    maxRpm: 1,
    fetchFn,
    nowFn: () => now,
    sleepFn: async (ms) => {
      now += ms;
      revoked = true;
    },
  });
  await expect(
    client.applyAutomation("org-1", {}, () => {
      if (revoked) throw new Error("revoked");
    }),
  ).rejects.toThrow("revoked");
  expect(fetchFn).toHaveBeenCalledTimes(1); // Only the token request; no automation POST.
});

describe("complete inventory required for patch jobs", () => {
  it.each([
    { error: "inventory unavailable" },
    { items: [], updates: [] },
    { items: [{ id: "one" }], total: 2 },
    { items: [], total: 3, limit: 100 },
    { items: [{ id: "one" }], total_items: "2", next_page: "" },
    { items: [{ id: "one" }], next_page: "/API/endpoints/managed/other?from=1" },
    Array.from({ length: 100 }, (_, i) => ({ id: String(i) })),
  ])("rejects incomplete or unrecognized inventory", async (payload) => {
    const fetchFn = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ access_token: "t", expires_in: 3600 }))
      .mockResolvedValueOnce(jsonResponse(payload));
    const client = new Action1Client({
      baseUrl: "https://example.test/api/3.0",
      clientId: "id",
      clientSecret: "secret",
      maxRpm: 25,
      fetchFn,
    });
    await expect(
      client.getAllPages("endpoints/managed/org", { limit: 100 }, 2000, true),
    ).rejects.toThrow();
  });
  it("reads official ResultPage links on the original resource with the original fields", async () => {
    const fetchFn = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ access_token: "t", expires_in: 3600 }))
      .mockResolvedValueOnce(
        jsonResponse({
          items: ["a"],
          total_items: "2",
          limit: "1",
          next_page: "/API/endpoints/managed/org?from=1&limit=1",
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse({ items: ["b"], total_items: "2", limit: "1", next_page: "" }),
      );
    const client = new Action1Client({
      baseUrl: "https://example.test/api/3.0",
      clientId: "id",
      clientSecret: "secret",
      maxRpm: 25,
      fetchFn,
    });
    expect(
      await client.getAllPages("endpoints/managed/org", { fields: "*", limit: 1 }, 3, true),
    ).toEqual(["a", "b"]);
    expect(String(fetchFn.mock.calls[2]![0])).toContain("fields=*&limit=1&from=1");
  });
  it("accepts a complete empty envelope", async () => {
    const fetchFn = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ access_token: "t", expires_in: 3600 }))
      .mockResolvedValueOnce(jsonResponse({ items: [], total: 0, limit: 100 }));
    const client = new Action1Client({
      baseUrl: "https://example.test/api/3.0",
      clientId: "id",
      clientSecret: "secret",
      maxRpm: 25,
      fetchFn,
    });
    await expect(
      client.getAllPages("endpoints/managed/org", { limit: 100 }, 2000, true),
    ).resolves.toEqual([]);
  });
});

describe("shared session and bounded inventory reads", () => {
  function session(...responses: Response[]) {
    const fetchFn = vi.fn<typeof fetch>();
    for (const response of responses) fetchFn.mockResolvedValueOnce(response);
    const client = new Action1Client({
      baseUrl: "https://example.test/api/3.0",
      clientId: "client",
      clientSecret: "mock-secret",
      maxRpm: 25,
      fetchFn,
    });
    return { client, fetchFn };
  }

  const token = (value = "old") => jsonResponse({ access_token: value, expires_in: 3600 });

  it("invalidates a rejected token across readers without replaying a submission or exposing the body", async () => {
    const { client, fetchFn } = session(
      token(),
      jsonResponse({ detail: "mock-secret" }, 401),
      token("fresh"),
      jsonResponse({ items: [] }),
    );
    const reader = client.forReadApi("3.0");
    await expect(client.applyAutomation("org", {})).rejects.toMatchObject({
      code: "ACTION1_AUTH_FAILED",
      message: expect.not.stringContaining("mock-secret"),
    });
    expect(fetchFn).toHaveBeenCalledTimes(2);
    await reader.get("organizations");
    expect(fetchFn.mock.calls[3]?.[1]?.headers).toMatchObject({ authorization: "Bearer fresh" });
  });

  it.each([
    { items: [], error: "unavailable" },
    { items: [], success: false },
    { items: ["a"], total: 1, total_items: 2 },
    { items: ["a"], from: 1 },
    { items: ["a"], limit: 1 },
    { items: ["a"], total: 1, next_page: "/API/items?from=1" },
    { items: ["a"], next_page: 1, nextPage: 2 },
    { items: ["a", "b"], limit: 1 },
  ])("does not accept ambiguous operational evidence %j", async (page) => {
    const { client, fetchFn } = session(token(), jsonResponse(page));
    await expect(client.getAllPages("items", { limit: 100 }, 2000, true)).rejects.toMatchObject({
      code: "ACTION1_API_ERROR",
    });
    expect(fetchFn).toHaveBeenCalledTimes(2);
  });

  it.each([
    [{ items: [], next_page: "cursor" }],
    [
      { items: ["a"], next_page: "cursor" },
      { items: ["b"], next_page: "cursor" },
    ],
  ])("stops non-progressing discovery pages", async (...pages) => {
    const { client, fetchFn } = session(token(), ...pages.map((page) => jsonResponse(page)));
    await expect(client.getAllPages("items")).rejects.toMatchObject({ code: "ACTION1_API_ERROR" });
    expect(fetchFn).toHaveBeenCalledTimes(1 + pages.length);
  });

  it("uses the actual page size and preserves the original filters across capped pages", async () => {
    const { client, fetchFn } = session(
      token(),
      jsonResponse({ items: ["a"], limit: 1, total: 3 }),
      jsonResponse({ items: ["b"], next_page: "/API/items?from=2&fields=other", total: 3 }),
      jsonResponse({ items: ["c"], total: 3 }),
    );
    await expect(client.getAllPages("items", { fields: "*", limit: 100 })).resolves.toEqual([
      "a",
      "b",
      "c",
    ]);
    for (const [offset, [url]] of fetchFn.mock.calls.slice(1).entries()) {
      const parsed = new URL(String(url));
      expect(parsed.pathname).toBe("/api/3.0/items");
      expect(parsed.searchParams.get("fields")).toBe("*");
      expect(parsed.searchParams.get("from")).toBe(String(offset));
    }
  });
});
