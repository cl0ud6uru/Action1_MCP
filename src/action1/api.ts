import { action1Paths, automationHistoryCandidatePaths } from "./endpoints.js";
import type { Action1Client } from "./client.js";
import {
  normalizeAuditEvent,
  normalizeAutomationRun,
  normalizeEndpoint,
  normalizeMissingUpdate,
  normalizeOrganization,
} from "../services/normalize.js";
import { parseDateInput } from "../services/time.js";
import type {
  AuditTrailEvent,
  AutomationRun,
  Endpoint,
  MissingUpdate,
  Organization,
} from "../types.js";

export interface AuditSearchQuery {
  startedAfter: string;
  startedBefore: string;
  user?: string | undefined;
  event?: string | undefined;
  search?: string | undefined;
  includeGetEvents?: boolean | undefined;
  maxScan?: number | undefined;
}

export class Action1Api {
  private workingAutomationPathTemplate?: string;

  constructor(private readonly client: Action1Client) {}

  listOrganizations(): Promise<Organization[]> {
    return this.client
      .getAllPages<unknown>(action1Paths.organizations, { limit: 100 }, 500)
      .then((items) => items.map(normalizeOrganization).filter((item) => item.id || item.name));
  }

  listEndpoints(organizationId: string, limit = 500): Promise<Endpoint[]> {
    return this.client
      .getAllPages<unknown>(
        action1Paths.managedEndpoints(organizationId),
        { fields: "*", limit },
        limit,
      )
      .then((items) => items.map(normalizeEndpoint).filter((item) => item.id || item.name));
  }

  getEndpointMissingUpdates(
    organizationId: string,
    endpointId: string,
    limit = 100,
  ): Promise<MissingUpdate[]> {
    return this.client
      .getAllPages<unknown>(
        action1Paths.endpointMissingUpdates(organizationId, endpointId),
        { limit },
        limit,
      )
      .then((items) =>
        items
          .map((item) => normalizeMissingUpdate(item, organizationId))
          .filter((item) => item.id || item.name),
      );
  }

  async searchAuditEvents(query: AuditSearchQuery, limit = 500): Promise<AuditTrailEvent[]> {
    const startedAfter = parseDateInput(query.startedAfter);
    const startedBefore = parseDateInput(query.startedBefore);
    const maxScan = query.maxScan ?? 10_000;
    const pageSize = Math.min(500, Math.max(limit, 100));
    const events: AuditTrailEvent[] = [];
    let scanned = 0;
    let from = 0;

    while (scanned < maxScan && events.length < limit) {
      const rawPage = await this.client.get<unknown>(action1Paths.auditEvents, {
        from,
        limit: Math.min(pageSize, maxScan - scanned),
      });
      const pageItems = extractAuditItems(rawPage);
      if (!pageItems.length) {
        break;
      }

      scanned += pageItems.length;
      let oldestInPage: Date | undefined;
      for (const item of pageItems) {
        const event = normalizeAuditEvent(item);
        if (!event.timestamp) {
          continue;
        }
        const timestamp = parseDateInput(event.timestamp);
        oldestInPage = !oldestInPage || timestamp < oldestInPage ? timestamp : oldestInPage;
        if (timestamp < startedAfter || timestamp >= startedBefore) {
          continue;
        }
        if (!matchesAuditFilter(event, query)) {
          continue;
        }
        events.push(event);
        if (events.length >= limit) {
          break;
        }
      }

      if (oldestInPage && oldestInPage < startedAfter) {
        break;
      }
      from += pageSize;
    }

    return events;
  }

  async listAutomationHistory(
    organizationId: string,
    query: Record<string, string | number | boolean>,
    limit = 100,
  ): Promise<{ runs: AutomationRun[]; path?: string; warnings: string[] }> {
    const warnings: string[] = [];

    const candidateTemplates = this.workingAutomationPathTemplate
      ? [
          this.workingAutomationPathTemplate,
          ...automationHistoryCandidatePaths.filter(
            (t) => t !== this.workingAutomationPathTemplate,
          ),
        ]
      : [...automationHistoryCandidatePaths];

    for (const template of candidateTemplates) {
      const path = template.replace("{organization_id}", encodeURIComponent(organizationId));
      try {
        const runs = await this.client
          .getAllPages<unknown>(path, { ...query, limit }, limit)
          .then((items) =>
            items
              .map(normalizeAutomationRun)
              .filter((item) => item.startedAt)
              .filter((item) => matchesAutomationFilter(item, query)),
          );
        this.workingAutomationPathTemplate = template;
        return { runs, path, warnings };
      } catch {
        warnings.push(`Automation history path not confirmed: ${path}`);
      }
    }

    return {
      runs: [],
      warnings: [
        ...warnings,
        "Automation history API path is discovery-gated and was not confirmed for this tenant.",
      ],
    };
  }
}

function matchesAutomationFilter(
  run: AutomationRun,
  query: Record<string, string | number | boolean>,
): boolean {
  if (query.automationId && run.automationId !== String(query.automationId)) {
    return false;
  }
  if (
    query.automationName &&
    !(run.automationName ?? "").toLowerCase().includes(String(query.automationName).toLowerCase())
  ) {
    return false;
  }
  if (
    query.status &&
    !(run.status ?? "").toLowerCase().includes(String(query.status).toLowerCase())
  ) {
    return false;
  }
  if (query.endpointName || query.endpointId) {
    const needle = String(query.endpointName ?? query.endpointId).toLowerCase();
    // FQDN-aware match: exact or first-component equality to handle "server1" vs
    // "server1.domain.local" while preventing "server1" from matching "server10"
    const matched = run.targetEndpoints.some((t) => {
      const target = t.toLowerCase();
      if (needle === target) return true;
      const sn = (needle.split(".")[0] ?? "").toLowerCase();
      return sn.length > 0 && sn === (target.split(".")[0] ?? "").toLowerCase();
    });
    if (!matched) {
      return false;
    }
  }
  if (
    query.startedAfter &&
    parseDateInput(run.startedAt) < parseDateInput(String(query.startedAfter))
  ) {
    return false;
  }
  if (
    query.startedBefore &&
    parseDateInput(run.startedAt) >= parseDateInput(String(query.startedBefore))
  ) {
    return false;
  }
  return true;
}

function extractAuditItems(payload: unknown): unknown[] {
  if (Array.isArray(payload)) {
    return payload;
  }

  if (payload && typeof payload === "object") {
    const envelope = payload as Record<string, unknown>;
    for (const key of ["items", "data", "results", "events"]) {
      const value = envelope[key];
      if (Array.isArray(value)) {
        return value;
      }
    }
  }

  return [];
}

function matchesAuditFilter(event: AuditTrailEvent, query: AuditSearchQuery): boolean {
  if (!query.includeGetEvents && /\b(get|view|list|read)\b/i.test(event.event ?? "")) {
    return false;
  }
  if (query.user && !(event.user ?? "").toLowerCase().includes(query.user.toLowerCase())) {
    return false;
  }
  if (query.event && !(event.event ?? "").toLowerCase().includes(query.event.toLowerCase())) {
    return false;
  }
  if (query.search) {
    const haystack = [
      event.timestamp,
      event.user,
      event.event,
      event.objectName,
      event.objectId,
      event.details,
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();
    if (!haystack.includes(query.search.toLowerCase())) {
      return false;
    }
  }
  return true;
}
