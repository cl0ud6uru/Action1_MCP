import { describe, expect, it } from "vitest";
import { confidenceFor, runnerTypeFor, scoreAuditEvent } from "../src/services/scoring.js";
import type { AuditTrailEvent, AutomationRun } from "../src/types.js";

function makeRun(overrides: Partial<AutomationRun> = {}): AutomationRun {
  return {
    automationId: "auto-123",
    automationName: "Deploy Updates",
    runId: "run-456",
    status: "success",
    startedAt: "2026-05-18T10:00:00Z",
    finishedAt: "2026-05-18T10:05:00Z",
    targetEndpoints: ["SERVER1"],
    ...overrides,
  };
}

function makeEvent(overrides: Partial<AuditTrailEvent> = {}): AuditTrailEvent {
  return {
    timestamp: "2026-05-18T10:00:30Z",
    user: "jsmith@example.com",
    event: "Run Automation",
    objectName: "Deploy Updates",
    objectId: "auto-123",
    details: "run-456",
    ...overrides,
  };
}

describe("scoreAuditEvent", () => {
  it("scores high on exact automationId match", () => {
    const result = scoreAuditEvent(makeRun(), makeEvent());
    expect(result.exactMatch).toBe(true);
    expect(result.score).toBeGreaterThanOrEqual(60);
  });

  it("gives time-proximity bonus for Action1-format timestamps", () => {
    // Action1 uses "YYYY-MM-DD_HH-MM-SS" — raw new Date() can't parse this
    const run = makeRun({
      automationId: "auto-999",
      automationName: "Patch Run",
      runId: "run-999",
      startedAt: "2026-05-18_10-00-00",
    });
    const event = makeEvent({
      objectId: "auto-999",
      timestamp: "2026-05-18_10-00-45", // 45 seconds after start
    });
    const result = scoreAuditEvent(run, event);
    // Time delta is 45s (within 2 min), should add +20
    expect(result.score).toBeGreaterThanOrEqual(60 + 20); // automationId + time bonus
  });

  it("penalises events that occurred after finishedAt", () => {
    const run = makeRun({ finishedAt: "2026-05-18T10:05:00Z" });
    const event = makeEvent({
      timestamp: "2026-05-18T10:10:00Z", // 5 min after finishedAt
      objectId: "auto-123",
    });
    const before = scoreAuditEvent(makeRun(), makeEvent()); // baseline same event, within window
    const after = scoreAuditEvent(run, event);
    expect(after.score).toBeLessThan(before.score);
  });

  it("penalises events after finishedAt with Action1-format timestamps", () => {
    const run = makeRun({
      startedAt: "2026-05-18_10-00-00",
      finishedAt: "2026-05-18_10-05-00",
    });
    const eventBefore = makeEvent({ timestamp: "2026-05-18_10-02-00", objectId: "auto-123" });
    const eventAfter = makeEvent({ timestamp: "2026-05-18_10-10-00", objectId: "auto-123" });
    expect(scoreAuditEvent(run, eventBefore).score).toBeGreaterThan(
      scoreAuditEvent(run, eventAfter).score,
    );
  });

  it("penalises GET/view/list/read events", () => {
    const run = makeRun({ automationId: "x", automationName: "x", runId: "x" });
    const readEvent = makeEvent({ event: "Get Automation", objectId: "x" });
    const runEvent = makeEvent({ event: "Run Automation", objectId: "x" });
    expect(scoreAuditEvent(run, readEvent).score).toBeLessThan(
      scoreAuditEvent(run, runEvent).score,
    );
  });

  it("returns negative score and exactMatch false for unrelated events", () => {
    const run = makeRun({ automationId: "zzzz", automationName: "Unrelated", runId: "r-zzzz" });
    const event = makeEvent({ event: "List Endpoints", objectId: "something-else", details: "" });
    const result = scoreAuditEvent(run, event);
    expect(result.exactMatch).toBe(false);
    expect(result.score).toBeLessThan(0);
  });
});

describe("confidenceFor", () => {
  it("returns high when score >= 80 and exactMatch is true", () => {
    expect(confidenceFor(80, true)).toBe("high");
    expect(confidenceFor(100, true)).toBe("high");
  });

  it("returns medium when score >= 50 (regardless of exactMatch)", () => {
    expect(confidenceFor(80, false)).toBe("medium");
    expect(confidenceFor(50, false)).toBe("medium");
  });

  it("returns low when score >= 25", () => {
    expect(confidenceFor(25, false)).toBe("low");
    expect(confidenceFor(49, false)).toBe("low");
  });

  it("returns unknown below 25", () => {
    expect(confidenceFor(0, false)).toBe("unknown");
    expect(confidenceFor(-100, false)).toBe("unknown");
  });
});

describe("runnerTypeFor", () => {
  it("returns unknown for undefined event", () => {
    expect(runnerTypeFor(undefined)).toBe("unknown");
  });

  it("returns api_credential when user text contains 'api'", () => {
    expect(runnerTypeFor(makeEvent({ user: "api-key@example.com" }))).toBe("api_credential");
  });

  it("returns api_credential when event text contains 'client credential'", () => {
    expect(runnerTypeFor(makeEvent({ user: undefined, event: "client credential login" }))).toBe(
      "api_credential",
    );
  });

  it("returns user when user field is present and not api-related", () => {
    expect(runnerTypeFor(makeEvent({ user: "jsmith@example.com", event: "Run Automation" }))).toBe(
      "user",
    );
  });

  it("returns unknown when no user and no api indicators", () => {
    expect(
      runnerTypeFor(makeEvent({ user: undefined, event: "Run Automation", details: "" })),
    ).toBe("unknown");
  });
});
