import type { AuditTrailEvent, AutomationRun } from "../types.js";
import { parseDateInput } from "./time.js";

function tryParseDate(value: string | undefined): Date | undefined {
  if (!value) return undefined;
  try {
    return parseDateInput(value);
  } catch {
    return undefined;
  }
}

export type Confidence = "high" | "medium" | "low" | "unknown";
export type RunnerType = "user" | "api_credential" | "system_schedule" | "unknown";

export interface ScoredAuditEvent {
  event: AuditTrailEvent;
  score: number;
  exactMatch: boolean;
}

const executionTerms = ["run now", "run automation", "start automation", "execute", "executed"];

export function scoreAuditEvent(run: AutomationRun, event: AuditTrailEvent): ScoredAuditEvent {
  const haystack = [
    event.event,
    event.objectName,
    event.objectId,
    event.details,
    JSON.stringify(event.raw ?? {}),
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();

  let score = 0;
  let exactMatch = false;

  if (run.automationId && haystack.includes(run.automationId.toLowerCase())) {
    score += 60;
    exactMatch = true;
  }
  if (run.automationName && haystack.includes(run.automationName.toLowerCase())) {
    score += 50;
    exactMatch = true;
  }
  if (run.runId && haystack.includes(run.runId.toLowerCase())) {
    score += 35;
    exactMatch = true;
  }
  if (
    run.targetEndpoints.some((endpoint) => endpoint && haystack.includes(endpoint.toLowerCase()))
  ) {
    score += 25;
  }
  if (executionTerms.some((term) => haystack.includes(term))) {
    score += 25;
  }

  const evtTime = tryParseDate(event.timestamp);
  const startTime = tryParseDate(run.startedAt);
  const delta =
    evtTime && startTime ? Math.abs(evtTime.getTime() - startTime.getTime()) : undefined;
  if (delta !== undefined && delta <= 2 * 60_000) {
    score += 20;
  } else if (delta !== undefined && delta <= 10 * 60_000) {
    score += 10;
  }

  if (/\b(get|view|list|read)\b/i.test(event.event ?? "")) {
    score -= 20;
  }
  if (run.finishedAt) {
    const finTime = tryParseDate(run.finishedAt);
    if (evtTime && finTime && evtTime > finTime) {
      score -= 30;
    }
  }
  if (!exactMatch && score < 25) {
    score -= 50;
  }

  return { event, score, exactMatch };
}

export function confidenceFor(score: number, exactMatch: boolean): Confidence {
  if (score >= 80 && exactMatch) {
    return "high";
  }
  if (score >= 50) {
    return "medium";
  }
  if (score >= 25) {
    return "low";
  }
  return "unknown";
}

export function runnerTypeFor(event?: AuditTrailEvent): RunnerType {
  if (!event) {
    return "unknown";
  }

  const text = [event.user, event.event, event.details].filter(Boolean).join(" ").toLowerCase();
  if (/api|client credential|service account/.test(text)) {
    return "api_credential";
  }
  if (event.user) {
    return "user";
  }
  return "unknown";
}
