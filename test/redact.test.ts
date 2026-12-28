import { describe, expect, it } from "vitest";
import { redactSecrets, sanitizeObject } from "../src/security/redact.js";

describe("redaction", () => {
  it("redacts bearer tokens and client secrets", () => {
    const text = redactSecrets("Authorization: Bearer abc.def client_secret=secret");
    expect(text).not.toContain("abc.def");
    expect(text).not.toContain("=secret");
  });

  it("sanitizes nested objects", () => {
    expect(
      sanitizeObject({
        clientSecret: "secret",
        nested: { authorization: "Bearer token", ok: true },
      }),
    ).toEqual({
      clientSecret: "[REDACTED]",
      nested: { authorization: "[REDACTED]", ok: true },
    });
  });
});

it("redacts JSON-shaped and nested credential values, including API keys", () => {
  const text = redactSecrets(
    '{"client_secret":"hidden-one","api_key":"hidden-two","password":"hidden-three"}',
  );
  expect(text).not.toContain("hidden-");
  expect(sanitizeObject({ apiKey: "hidden-four", message: 'password="hidden-five"' })).toEqual({
    apiKey: "[REDACTED]",
    message: "password=[REDACTED]",
  });
});
it("handles circular logger data without crashing", () => {
  const circular: Record<string, unknown> = {};
  circular.self = circular;
  expect(redactSecrets(circular)).toContain("[Circular]");
});

it("keeps nested logs parseable while redacting headers, standalone credentials and token assignments", () => {
  const line = redactSecrets({
    message: "Authorization: Basic ZmFrZTpmYWtl token=token-value secret=secret-value",
    nested: { password: "private", duration: 12n, value: 'api-key="two words"' },
  });
  expect(line).not.toMatch(/ZmFrZ|token-value|secret-value|private|two words/);
  expect(JSON.parse(line)).toMatchObject({
    nested: { password: "[REDACTED]", duration: "12", value: "api-key=[REDACTED]" },
  });
});
