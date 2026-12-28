import { describe, expect, it } from "vitest";
import { correlateAutomationRunners } from "../src/services/correlation.js";
import type { AuditTrailEvent, AutomationRun } from "../src/types.js";

const run: AutomationRun = {
  automationName: "Deploy Chrome Updates",
  automationId: "auto-123",
  runId: "run-456",
  status: "completed",
  startedAt: "2026-05-22T14:10:00Z",
  finishedAt: "2026-05-22T14:30:00Z",
  targetEndpoints: ["PC-001"],
};

function eventsFor(events: AuditTrailEvent[]): Map<string, AuditTrailEvent[]> {
  return new Map([["run-456", events]]);
}

describe("correlateAutomationRunners", () => {
  it("returns high confidence for exact automation ID match", () => {
    const [match] = correlateAutomationRunners(
      [run],
      eventsFor([
        {
          timestamp: "2026-05-22T14:09:12Z",
          user: "admin@example.com",
          event: "Run automation",
          objectName: "Deploy Chrome Updates",
          objectId: "auto-123",
        },
      ]),
    );

    expect(match?.confidence).toBe("high");
    expect(match?.runner.type).toBe("user");
  });

  it("returns medium or high confidence for name and timestamp match", () => {
    const [match] = correlateAutomationRunners(
      [{ ...run, automationId: undefined }],
      eventsFor([
        {
          timestamp: "2026-05-22T14:09:30Z",
          user: "admin@example.com",
          event: "Run automation",
          objectName: "Deploy Chrome Updates",
        },
      ]),
    );

    expect(["medium", "high"]).toContain(match?.confidence);
  });

  it("returns system_schedule when a scheduled run has no user audit event", () => {
    const [match] = correlateAutomationRunners(
      [{ ...run, raw: { trigger: "scheduled" } }],
      new Map([["run-456", []]]),
    );

    expect(match?.runner.type).toBe("system_schedule");
    expect(match?.confidence).toBe("unknown");
  });

  it("returns unknown for unrelated audit events", () => {
    const [match] = correlateAutomationRunners(
      [run],
      eventsFor([
        {
          timestamp: "2026-05-22T13:00:00Z",
          user: "viewer@example.com",
          event: "View endpoint",
          objectName: "Different object",
        },
      ]),
    );

    expect(match?.confidence).toBe("unknown");
    expect(match?.runner.name).toBeUndefined();
  });

  it("does not identify an unrelated, ambiguous or non-executing user as the runner", () => {
    const event = {
      timestamp: run.startedAt,
      user: "one",
      event: "Run automation",
      objectId: run.runId,
    };
    for (const events of [
      [event, { ...event, user: "two" }],
      [{ ...event, event: "Edit automation" }],
      [{ ...event, objectId: "run-4560" }],
    ]) {
      const [match] = correlateAutomationRunners([run], eventsFor(events));
      expect(match?.confidence).toBe("unknown");
      expect(match?.runner.name).toBeUndefined();
    }
  });

  it("returns api_credential for API credential events", () => {
    const [match] = correlateAutomationRunners(
      [run],
      eventsFor([
        {
          timestamp: "2026-05-22T14:10:00Z",
          user: "Action1 API Credential",
          event: "Run automation",
          objectName: "Deploy Chrome Updates",
          objectId: "auto-123",
        },
      ]),
    );

    expect(match?.runner.type).toBe("api_credential");
  });
});
