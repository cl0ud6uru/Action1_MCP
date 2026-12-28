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

// A package name or identifier can be embedded in JSON or a route. Substring
// matches inside another identifier (e.g. run-1 vs run-10) are not evidence.
function mentions(text: string, value: string): boolean {
  const term = value.toLowerCase();
  const word = /[a-z0-9_-]/;
  for (let at = text.indexOf(term); at !== -1; at = text.indexOf(term, at + term.length)) {
    if (!word.test(text[at - 1] ?? "") && !word.test(text[at + term.length] ?? "")) return true;
  }
  return false;
}

export function scoreAuditEvent(run: AutomationRun, event: AuditTrailEvent): ScoredAuditEvent {
  const haystack = [event.event, event.objectName, event.objectId, event.details]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();

  let score = 0;
  let exactMatch = false;

  if (run.automationId && mentions(haystack, run.automationId)) {
    score += 60;
    exactMatch = true;
  }
  if (run.automationName && mentions(haystack, run.automationName)) {
    score += 50;
    exactMatch = true;
  }
  if (run.runId && mentions(haystack, run.runId)) {
    score += 35;
    exactMatch = true;
  }
  if (run.targetEndpoints.some((endpoint) => endpoint && mentions(haystack, endpoint))) {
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

  const text = [event.user, event.event].filter(Boolean).join(" ").toLowerCase();
  if (/\bapi\b|client credential|service account/.test(text)) {
    return "api_credential";
  }
  if (event.user) {
    return "user";
  }
  return "unknown";
}
