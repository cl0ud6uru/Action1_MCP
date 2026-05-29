import { describe, expect, it } from "vitest";
import { parseDateInput } from "../src/services/time.js";

describe("parseDateInput", () => {
  it("parses Action1 underscore format", () => {
    const d = parseDateInput("2026-05-18_10-30-00");
    expect(d.toISOString()).toBe("2026-05-18T10:30:00.000Z");
  });

  it("parses ISO date string as local midnight", () => {
    const d = parseDateInput("2026-05-18");
    expect(d.getFullYear()).toBe(2026);
    expect(d.getMonth()).toBe(4); // May (0-indexed)
    expect(d.getDate()).toBe(18);
  });

  it("parses full ISO 8601 datetime string", () => {
    const d = parseDateInput("2026-05-18T14:30:00.000Z");
    expect(d.toISOString()).toBe("2026-05-18T14:30:00.000Z");
  });

  it("parses 'today' as start of current local day", () => {
    const now = new Date("2026-05-18T15:00:00Z");
    const d = parseDateInput("today", now);
    expect(d.getFullYear()).toBe(2026);
    expect(d.getHours()).toBe(0);
    expect(d.getMinutes()).toBe(0);
  });

  it("parses 'yesterday' as start of previous local day", () => {
    const now = new Date("2026-05-18T15:00:00Z");
    const d = parseDateInput("yesterday", now);
    expect(d.getDate()).toBe(now.getDate() - 1);
    expect(d.getHours()).toBe(0);
  });

  it("parses 'last Monday' going back to most recent Monday", () => {
    // 2026-05-18 is a Monday — "last Monday" should return 2026-05-11
    const now = new Date(2026, 4, 18); // local Monday
    const d = parseDateInput("last Monday", now);
    expect(d.getDay()).toBe(1); // Monday
    expect(d.getDate()).toBe(11);
  });

  it("is case-insensitive for relative phrases", () => {
    const now = new Date("2026-05-18T12:00:00");
    const d = parseDateInput("Yesterday", now);
    expect(d.getDate()).toBe(17);
  });

  it("throws on unrecognised input", () => {
    expect(() => parseDateInput("not-a-date")).toThrow("Invalid date/time");
  });
});
