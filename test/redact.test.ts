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
