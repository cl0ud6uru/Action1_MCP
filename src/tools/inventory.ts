import { z } from "zod";
import type { Action1Api } from "../action1/api.js";
import { pageCursor, pageOffset, type ReadWindow } from "../action1/readPage.js";
import type { Endpoint } from "../types.js";
import { parseDateInput } from "../services/time.js";

export function connected(endpoint: Endpoint): boolean | null {
  if (/^(connected|online)$/i.test(endpoint.status ?? "")) return true;
  if (/^(disconnected|offline)$/i.test(endpoint.status ?? "")) return false;
  return null;
}

export function staleOrDisconnected(endpoint: Endpoint, cutoff: number): boolean | null {
  const online = connected(endpoint);
  if (online === false || /^stale$/i.test(endpoint.status ?? "")) return true;
  if (!endpoint.lastSeen) return null;
  try {
    const lastSeen = parseDateInput(endpoint.lastSeen).getTime();
    if (!Number.isFinite(lastSeen)) return null;
    if (lastSeen <= cutoff) return true;
    return online === true ? false : null;
  } catch {
    return null;
  }
}

export const inventoryCursor = z
  .string()
  .max(128)
  .optional()
  .describe(
    "Pass nextCursor from the same query after exhausting offsets within a partial inventory. Restart offset at zero.",
  );
export const resultOffset = z
  .number()
  .int()
  .min(0)
  .max(1000000)
  .default(0)
  .describe("Zero-based result offset within the current inventory window");

export async function inventoryWindow(
  api: Action1Api,
  organizationId: string,
  tool: string,
  input: {
    cursor?: string | undefined;
    offset?: number | undefined;
    limit?: number | undefined;
    responseMode?: string | undefined;
  },
  maxItems = 10000,
) {
  const filters = Object.fromEntries(
    Object.entries(input).filter(
      ([field]) => !["cursor", "limit", "offset", "responseMode", "organizationId"].includes(field),
    ),
  );
  const scope = [tool, organizationId, filters];
  const page = await api.endpointInventory(
    organizationId,
    pageOffset(scope, input.cursor),
    maxItems,
  );
  const warnings = inventoryWarnings(page, maxItems);
  const coverage = {
    complete: page.offset === 0 && page.nextOffset === null,
    observedEndpointCount: page.items.length,
    reportedEndpointCount: page.total,
    inventoryOffset: page.offset,
    retrievedAt: page.retrievedAt,
    nextCursor: pageCursor(scope, page.nextOffset),
  };
  function pagination(matchCount: number, allSignalsKnown = true) {
    const offset = input.offset ?? 0;
    const limit = input.limit ?? 25;
    const hasMore = offset + limit < matchCount;
    return {
      offset,
      limit,
      hasMore,
      totalMatches: coverage.complete && allSignalsKnown ? matchCount : null,
      observedMatches: matchCount,
      nextOffset: hasMore ? offset + limit : null,
    };
  }
  return { endpoints: page.items, coverage, pagination, warnings };
}

function inventoryWarnings(page: ReadWindow<Endpoint>, maxItems: number) {
  const warnings: string[] = [];
  if (page.offset > 0)
    warnings.push("This continuation covers only the returned inventory window.");
  if (page.issue) warnings.push(page.issue);
  else if (page.nextOffset !== null) {
    const bound = page.items.length >= maxItems ? maxItems + "-endpoint limit" : "page limit";
    warnings.push(
      "Organization inventory reached the " +
        bound +
        ". Counts are partial. Continue with nextCursor.",
    );
  }
  return warnings;
}

export function patchRiskCounts(endpoints: Endpoint[], complete: boolean) {
  const observed = {
    endpointsMissingCriticalUpdates: endpoints.filter((e) => (e.missingCriticalUpdates ?? 0) > 0)
      .length,
    endpointsMissingOtherUpdates: endpoints.filter((e) => (e.missingOtherUpdates ?? 0) > 0).length,
    offlineEndpoints: endpoints.filter((e) => connected(e) === false).length,
  };
  const unknown = {
    missingCriticalUpdates: endpoints.filter((e) => e.missingCriticalUpdates === undefined).length,
    missingOtherUpdates: endpoints.filter((e) => e.missingOtherUpdates === undefined).length,
    connectionStatus: endpoints.filter((e) => connected(e) === null).length,
  };
  return {
    totalEndpoints: complete ? endpoints.length : null,
    endpointsMissingCriticalUpdates:
      complete && !unknown.missingCriticalUpdates ? observed.endpointsMissingCriticalUpdates : null,
    endpointsMissingOtherUpdates:
      complete && !unknown.missingOtherUpdates ? observed.endpointsMissingOtherUpdates : null,
    offlineEndpoints: complete && !unknown.connectionStatus ? observed.offlineEndpoints : null,
    observed,
    unknown,
  };
}
