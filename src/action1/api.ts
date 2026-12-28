import { z } from "zod";
import {
  pageOffset,
  projectPage,
  readPage,
  readWindow,
  safeSegment,
  scoped,
  verifyOrganization,
  type ReadWindow,
} from "./readPage.js";
import { listAutomationHistory } from "./history.js";
import { getCveExposure } from "./cveExposure.js";
import { sanitizeObject } from "../security/redact.js";
import { action1Paths } from "./endpoints.js";
import type { Action1Client } from "./client.js";
import { Action1Error } from "../errors.js";
import {
  normalizeAuditEvent,
  normalizeEndpoint,
  normalizeMissingUpdate,
  normalizeOrganization,
} from "../services/normalize.js";
import { parseDateInput } from "../services/time.js";
import type { AuditTrailEvent, Endpoint, MissingUpdate, Organization } from "../types.js";

export interface AuditSearchQuery {
  organizationId?: string | undefined;
  startedAfter: string;
  startedBefore: string;
  user?: string | undefined;
  event?: string | undefined;
  search?: string | undefined;
  includeGetEvents?: boolean | undefined;
  maxScan?: number | undefined;
}

interface EndpointCache {
  inventory: ReadWindow<Endpoint>;
  fetchedAt: number;
}

const endpointScope = scoped.extend({ endpoint_id: safeSegment.nullish() });
function verifyEndpointScope(raw: unknown, organizationId: string, endpointId?: string) {
  const row = endpointScope.parse(raw);
  verifyOrganization(row, organizationId);
  if (endpointId && row.endpoint_id && row.endpoint_id !== endpointId)
    throw new Action1Error("ACTION1_API_ERROR", "Unexpected endpoint scope");
}

function verifiedUpdate(raw: unknown, organizationId: string, endpointId?: string) {
  verifyEndpointScope(raw, organizationId, endpointId);
  const update = normalizeMissingUpdate(raw, organizationId);
  if (!update.id || !update.name)
    throw new Action1Error("ACTION1_API_ERROR", "Missing update identity");
  const cves = update.securityCves;
  return {
    ...update,
    securityCves: cves?.slice(0, 25),
    securityCveCount: cves?.length ?? null,
    cvesTruncated: (cves?.length ?? 0) > 25,
  };
}

const endpointIdentity = endpointScope.extend({
  device_id: safeSegment.nullish(),
  error: z.null().optional(),
  ok: z.literal(true).optional(),
  success: z.literal(true).optional(),
});

function verifiedEndpoint(raw: unknown, organizationId: string) {
  const row = endpointIdentity.parse(raw);
  verifyOrganization(row, organizationId);
  const endpoint = normalizeEndpoint(raw);
  if (
    !safeSegment.safeParse(endpoint.id).success ||
    (row.endpoint_id && row.endpoint_id !== endpoint.id) ||
    (row.device_id && row.device_id !== endpoint.id)
  )
    throw new Action1Error("ACTION1_API_ERROR", "Invalid or conflicting endpoint identity");
  return sanitizeObject(endpoint);
}

export class Action1Api {
  // Short-lived cache: listEndpoints fetches 5+ pages per call (~15s).
  // Caching for 30s means back-to-back tool calls (list_groups + search, etc.)
  // share one fetch instead of re-paginating each time.
  private endpointCache = new Map<string, EndpointCache>();
  private readonly endpointCacheTtlMs = 30_000;

  constructor(readonly client: Action1Client) {}

  listOrganizations(): Promise<Organization[]> {
    return this.client
      .getAllPages<unknown>(action1Paths.organizations, { limit: 100 }, 500)
      .then((items) => items.map(normalizeOrganization).filter((item) => item.id || item.name));
  }

  getCveExposure(organizationId: string, cveId: string) {
    return getCveExposure(this.client, organizationId, cveId);
  }

  async endpointInventory(organizationId: string, offset = 0, limit = 10000) {
    const cacheKey = JSON.stringify([organizationId, limit]);
    const cached = offset === 0 ? this.endpointCache.get(cacheKey) : undefined;
    if (cached && Date.now() - cached.fetchedAt < this.endpointCacheTtlMs) return cached.inventory;
    const inventory = await readWindow(
      this.client,
      action1Paths.managedEndpoints(organizationId),
      { fields: "*" },
      offset,
      limit,
      (raw) => verifiedEndpoint(raw, organizationId),
      (endpoint) => endpoint.id,
    );
    if (offset === 0 && !inventory.issue) {
      for (const [key, value] of this.endpointCache) {
        if (Date.now() - value.fetchedAt >= this.endpointCacheTtlMs) this.endpointCache.delete(key);
      }
      if (this.endpointCache.size >= 16)
        this.endpointCache.delete(this.endpointCache.keys().next().value!);
      this.endpointCache.set(cacheKey, { inventory, fetchedAt: Date.now() });
    }
    return inventory;
  }

  async exactEndpoint(organizationId: string, endpointId: string) {
    const path = action1Paths.managedEndpoint(organizationId, safeSegment.parse(endpointId));
    const endpoint = verifiedEndpoint(await this.client.get(path, { fields: "*" }), organizationId);
    if (endpoint.id !== endpointId) throw new Error("Action1 returned a different endpoint");
    return endpoint;
  }

  async listEndpoints(organizationId: string, limit = 500): Promise<Endpoint[]> {
    const inventory = await this.endpointInventory(organizationId, 0, limit);
    if (inventory.issue) throw new Error(inventory.issue);
    return inventory.items;
  }

  async installedSoftware(
    organizationId: string,
    endpointId: string,
    offset: number,
    limit: number,
  ) {
    const rows = await this.client.getAllPages<unknown>(
      `installed-software/${encodeURIComponent(organizationId)}/data/${encodeURIComponent(endpointId)}`,
      { from: offset, limit: limit + 1 },
      limit + 1,
      true,
    );
    const schema = z.object({
      fields: z.object({
        Name: z.string(),
        Vendor: z.string().optional(),
        Version: z.string().optional(),
        "Update Status": z.string().optional(),
      }),
    });
    return {
      organizationId,
      endpointId,
      software: rows.slice(0, limit).map((row) => {
        verifyEndpointScope(row, organizationId, endpointId);
        return sanitizeObject(schema.parse(row).fields);
      }),
      offset,
      hasMore: rows.length > limit,
    };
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
      .then((items) => items.map((item) => verifiedUpdate(item, organizationId, endpointId)));
  }

  async updatePage(
    organizationId: string,
    limit: number,
    cursor?: string,
    endpointId?: string,
    filters: { minSeverity?: string; approvalStatus?: string | undefined } = {},
  ) {
    const path = endpointId
      ? action1Paths.endpointMissingUpdates(organizationId, endpointId)
      : action1Paths.updates(organizationId);
    const scope = [path, filters];
    const offset = pageOffset(scope, cursor);
    const page = await readPage(this.client, path, {}, offset, limit);
    const { items, meta } = projectPage(page, offset, scope, (raw) =>
      verifiedUpdate(raw, organizationId, endpointId),
    );
    const warnings = [];
    if (meta.nextCursor)
      warnings.push("More source rows remain. Use nextCursor even when a filtered page is empty.");
    if (items.some((u) => u.cvesTruncated))
      warnings.push(
        "CVE lists are partial. Use action1_get_update_impact for repository evidence.",
      );
    return {
      updates: items,
      ...meta,
      sourceTotal: page.total,
      complete: !offset && !meta.nextCursor,
      warnings,
    };
  }

  async searchAuditEvents(query: AuditSearchQuery, limit = 500): Promise<AuditTrailEvent[]> {
    return (await this.scanAuditEvents(query, limit)).events;
  }

  async scanAuditEvents(query: AuditSearchQuery, limit: number) {
    const startedAfter = parseDateInput(query.startedAfter);
    const startedBefore = parseDateInput(query.startedBefore);
    if (!(startedAfter < startedBefore))
      throw new Action1Error("ACTION1_CONFIG_ERROR", "Expected startedAfter before startedBefore");
    const maxScan = query.maxScan ?? 10_000;
    const pageSize = Math.min(500, Math.max(limit, 100));
    const events: AuditTrailEvent[] = [];
    const warnings: string[] = [];
    let scanned = 0;
    let skipped = 0;
    let exhausted = false;
    while (!exhausted && scanned < maxScan && events.length < limit) {
      const page = await readPage(
        this.client,
        action1Paths.auditEvents,
        {},
        scanned,
        Math.min(pageSize, maxScan - scanned),
      );
      const pageEnd = scanned + page.items.length;
      let reachedStart = false;
      for (const item of page.items) {
        scanned++;
        let event: AuditTrailEvent;
        let timestamp: Date;
        try {
          event = sanitizeObject(normalizeAuditEvent(item));
          timestamp = parseDateInput(event.timestamp);
          if (!Number.isFinite(timestamp.getTime())) throw new Error("Invalid timestamp");
        } catch {
          skipped++;
          continue;
        }
        if (timestamp < startedAfter) {
          reachedStart = true;
          continue;
        }
        if (timestamp >= startedBefore || !matchesAuditFilter(event, query)) continue;
        // The audit feed is enterprise-wide. Exclude explicitly out-of-scope
        // rows before correlating against organization-specific history.
        if (query.organizationId) {
          try {
            verifyOrganization(scoped.parse(item), query.organizationId);
          } catch {
            continue;
          }
        }
        events.push(event);
        if (events.length === limit) break;
      }
      exhausted = scanned === pageEnd && (reachedStart || page.nextOffset === null);
    }
    if (skipped) warnings.push(`Skipped ${skipped} audit rows with invalid timestamps.`);
    if (!exhausted)
      warnings.push(
        events.length === limit
          ? "Audit result limit reached. Narrow the time window or filters."
          : "Audit scan limit reached. Older matching events may be missing.",
      );
    return { events, scanned, complete: !warnings.length, warnings };
  }

  async listAutomationHistory(
    organizationId: string,
    query: Record<string, string | number | boolean>,
    limit = 100,
    cursor?: string,
    filters = query,
  ) {
    return listAutomationHistory(this.client, organizationId, query, limit, cursor, filters);
  }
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
