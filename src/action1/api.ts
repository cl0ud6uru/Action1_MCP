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

const updateScope = scoped.extend({ endpoint_id: safeSegment.nullish() });
function verifiedUpdate(raw: unknown, organizationId: string, endpointId?: string) {
  const row = updateScope.parse(raw);
  verifyOrganization(row, organizationId);
  if (endpointId && row.endpoint_id && row.endpoint_id !== endpointId)
    throw new Action1Error("ACTION1_API_ERROR", "Unexpected update scope");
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

function verifiedEndpoint(raw: unknown, organizationId: string) {
  verifyOrganization(scoped.parse(raw), organizationId);
  const endpoint = normalizeEndpoint(raw);
  if (!safeSegment.safeParse(endpoint.id).success) throw new Error("Invalid endpoint identity");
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
      software: rows.slice(0, limit).map((row) => sanitizeObject(schema.parse(row).fields)),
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
    cursor?: string,
    filters = query,
  ) {
    return listAutomationHistory(this.client, organizationId, query, limit, cursor, filters);
  }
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
