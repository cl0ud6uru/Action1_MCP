import { describe, expect, it, vi } from "vitest";
import { Action1Client } from "../src/action1/client.js";

function jsonResponse(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { "content-type": "application/json" },
  });
}

describe("pagination", () => {
  it("follows offset pages and respects hard limits", async () => {
    const fetchFn = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({ access_token: "token", expires_in: 3600, token_type: "Bearer" }),
      )
      .mockResolvedValueOnce(jsonResponse({ items: [1, 2], from: 0, limit: 2, total: 5 }))
      .mockResolvedValueOnce(jsonResponse({ items: [3, 4], from: 2, limit: 2, total: 5 }))
      .mockResolvedValueOnce(jsonResponse({ items: [5], from: 4, limit: 2, total: 5 }));
    const client = new Action1Client({
      baseUrl: "https://example.test/api/3.0",
      clientId: "client",
      clientSecret: "secret",
      maxRpm: 1000,
      fetchFn,
      sleepFn: async () => undefined,
    });

    await expect(client.getAllPages<number>("/items", { limit: 2 }, 4)).resolves.toEqual([
      1, 2, 3, 4,
    ]);
  });

  it("follows next_page tokens", async () => {
    const fetchFn = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({ access_token: "token", expires_in: 3600, token_type: "Bearer" }),
      )
      .mockResolvedValueOnce(jsonResponse({ data: ["a"], next_page: "cursor-2" }))
      .mockResolvedValueOnce(jsonResponse({ data: ["b"], next_page: null }));
    const client = new Action1Client({
      baseUrl: "https://example.test/api/3.0",
      clientId: "client",
      clientSecret: "secret",
      maxRpm: 1000,
      fetchFn,
      sleepFn: async () => undefined,
    });

    await expect(client.getAllPages<string>("/items", { limit: 1 }, 10)).resolves.toEqual([
      "a",
      "b",
    ]);
    expect(fetchFn.mock.calls[2]?.[0].toString()).toContain("next_page=cursor-2");
  });
});
