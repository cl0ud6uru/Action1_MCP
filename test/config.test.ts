import { describe, expect, it } from "vitest";
import { loadConfig } from "../src/config.js";
import { Action1Error } from "../src/errors.js";

describe("loadConfig", () => {
  it("validates required credentials", () => {
    expect(() => loadConfig({})).toThrow(Action1Error);
  });

  it("loads defaults and trims base URL", () => {
    const config = loadConfig({
      ACTION1_BASE_URL: "https://app.action1.com/api/3.0/",
      ACTION1_CLIENT_ID: "id",
      ACTION1_CLIENT_SECRET: "secret",
    });

    expect(config.ACTION1_BASE_URL).toBe("https://app.action1.com/api/3.0");
    expect(config.ACTION1_MAX_RPM).toBe(25);
    expect(config.ACTION1_LEGACY_FULL_TEXT).toBe(false);
  });
});

it("parses false literally and keeps the rate below 30 RPM", () => {
  const env = { ACTION1_CLIENT_ID: "id", ACTION1_CLIENT_SECRET: "secret" };
  expect(
    loadConfig({ ...env, ACTION1_LONG_RATE_LIMIT_RETRY: "false" }).ACTION1_LONG_RATE_LIMIT_RETRY,
  ).toBe(false);
  expect(
    loadConfig({ ...env, ACTION1_LONG_RATE_LIMIT_RETRY: "true" }).ACTION1_LONG_RATE_LIMIT_RETRY,
  ).toBe(true);
  expect(() => loadConfig({ ...env, ACTION1_LONG_RATE_LIMIT_RETRY: "maybe" })).toThrow();
  expect(() => loadConfig({ ...env, ACTION1_MAX_RPM: "30" })).toThrow();
  expect(loadConfig({ ...env, ACTION1_LEGACY_FULL_TEXT: "true" }).ACTION1_LEGACY_FULL_TEXT).toBe(
    true,
  );
  expect(() => loadConfig({ ...env, ACTION1_LEGACY_FULL_TEXT: "yes" })).toThrow();
});
