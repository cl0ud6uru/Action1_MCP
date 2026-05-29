import type { AuditTrailEvent, AutomationRun, Evidence } from "../types.js";
import { confidenceFor, runnerTypeFor, scoreAuditEvent } from "./scoring.js";

export interface CorrelationMatch {
  automation: AutomationRun;
  runner: {
    type: "user" | "api_credential" | "system_schedule" | "unknown";
    name?: string | undefined;
    email?: string | undefined;
  };
  confidence: "high" | "medium" | "low" | "unknown";
  score: number;
  evidence: Evidence[];
  notes: string[];
}

export function keyForRun(run: AutomationRun): string {
  return run.runId ?? `${run.automationId ?? run.automationName ?? "unknown"}:${run.startedAt}`;
}

export function correlateAutomationRunners(
  runs: AutomationRun[],
  auditEventsByRun: Map<string, AuditTrailEvent[]>,
): CorrelationMatch[] {
  return runs.map((run) => {
    const runKey = keyForRun(run);
    const scored = (auditEventsByRun.get(runKey) ?? [])
      .map((event) => scoreAuditEvent(run, event))
      .sort((a, b) => b.score - a.score);
    const best = scored[0];
    const confidence = best ? confidenceFor(best.score, best.exactMatch) : "unknown";
    const type = confidence === "unknown" ? scheduleOrUnknown(run) : runnerTypeFor(best?.event);

    return {
      automation: run,
      runner: {
        type,
        name: best?.event.user,
        email: best?.event.user?.includes("@") ? best.event.user : undefined,
      },
      confidence,
      score: best?.score ?? 0,
      evidence: [
        {
          source: "automation_history",
          timestamp: run.startedAt,
          event: run.status,
          details: `${run.automationName ?? run.automationId ?? "Automation"} history record`,
        },
        ...scored.slice(0, 5).map((item) => ({
          source: "audit_trail" as const,
          timestamp: item.event.timestamp,
          event: item.event.event,
          details: item.event.details ?? item.event.objectName ?? "Audit trail event",
        })),
      ],
      notes:
        confidence === "unknown"
          ? ["No audit event was strong enough to attribute a human or API runner."]
          : [],
    };
  });
}

function scheduleOrUnknown(run: AutomationRun): "system_schedule" | "unknown" {
  const text = JSON.stringify(run.raw ?? run).toLowerCase();
  return /schedule|scheduled/.test(text) ? "system_schedule" : "unknown";
}
