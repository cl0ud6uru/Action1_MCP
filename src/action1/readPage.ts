import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { z } from "zod";
import { Action1Error } from "../errors.js";
import type { Action1Client } from "./client.js";
import { action1Paths } from "./endpoints.js";

export const safeSegment = z
  .string()
  .min(1)
  .max(200)
  .regex(/^[^/\\?#%*\p{Cc}]+$/u)
  .refine(
    (value) => value === value.trim() && !/^(?:\.{1,2}|all)$/i.test(value),
    "Expected an exact identifier",
  );

export const scoped = z.object({
  organization_id: safeSegment.nullish(),
  organization_ids: z.array(safeSegment).nullish(),
  scope: z.object({ organization_id: safeSegment.nullish() }).nullish(),
});

export function verifyOrganization(row: z.infer<typeof scoped>, organizationId: string) {
  const different = (id: string) => id.toLowerCase() !== organizationId.toLowerCase();
  if (
    (row.organization_id != null && different(row.organization_id)) ||
    (row.scope?.organization_id != null && different(row.scope.organization_id)) ||
    row.organization_ids?.some(different)
  ) {
    throw new Action1Error(
      "ACTION1_API_ERROR",
      "Action1 returned evidence for a different organization.",
    );
  }
}

const cursorKey = randomBytes(32);

// Cursors contain no query values and are valid only for the originating
// process, tool, organization and filters. They never grant API access.
export function pageCursor(scope: unknown, nextOffset: number | null): string | null {
  if (nextOffset === null) return null;
  if (!Number.isSafeInteger(nextOffset) || nextOffset < 1) throw invalidPage();
  const tag = createHmac("sha256", cursorKey)
    .update(JSON.stringify([scope, nextOffset]))
    .digest("base64url");
  return nextOffset + "." + tag;
}

export function pageOffset(scope: unknown, cursor?: string): number {
  if (cursor === undefined) return 0;
  const offset = Number(cursor.split(".", 1)[0]);
  if (Number.isSafeInteger(offset) && offset > 0) {
    const expected = Buffer.from(pageCursor(scope, offset)!);
    const supplied = Buffer.from(cursor);
    if (supplied.length === expected.length && timingSafeEqual(supplied, expected)) return offset;
  }
  throw new Action1Error(
    "ACTION1_CONFIG_ERROR",
    "Invalid or expired cursor. Restart this query with the same organization and filters.",
  );
}

export interface ReadPage {
  items: unknown[];
  total: number | null;
  lowerBound?: number;
  nextOffset: number | null;
}

function invalidPage() {
  return new Action1Error(
    "ACTION1_API_ERROR",
    "Action1 returned inconsistent or incomplete pagination evidence.",
  );
}

function count(raw: unknown): number {
  if (
    (typeof raw !== "number" && typeof raw !== "string") ||
    !/^\d+$/.test(String(raw)) ||
    !Number.isSafeInteger(Number(raw))
  )
    throw invalidPage();
  return Number(raw);
}

// Only advance the offset on the original resource. Never follow a URL or
// import filters from an upstream link.
export async function readPage(
  client: Action1Client,
  path: string,
  query: Record<string, string | number | boolean | null | undefined>,
  offset: number,
  limit: number,
): Promise<ReadPage> {
  if (count(limit) < 1 || !Number.isSafeInteger(count(offset) + limit)) throw invalidPage();
  const raw = await client.get<unknown>(path, { ...query, from: offset, limit });
  return parseReadPage(client, path, raw, offset, limit);
}

export function parseReadPage(
  client: Action1Client,
  path: string,
  raw: unknown,
  offset: number,
  limit: number,
): ReadPage {
  if (!raw || typeof raw !== "object") throw invalidPage();
  const page: Record<string, unknown> = Array.isArray(raw)
    ? { items: raw }
    : (raw as Record<string, unknown>);
  const keys = ["items", "data", "results", "endpoints", "organizations", "updates"];
  if (path === action1Paths.auditEvents) keys.push("events");
  const arrays = keys.map((k) => page[k]).filter(Array.isArray);
  const items: unknown[] | undefined = arrays[0];
  if (
    !items ||
    arrays.length !== 1 ||
    page.error != null ||
    page.success === false ||
    page.ok === false ||
    (page.status !== undefined && !/^success$/i.test(String(page.status))) ||
    (page.from !== undefined && count(page.from) !== offset)
  )
    throw invalidPage();
  const size = page.limit === undefined ? limit : Math.min(count(page.limit), limit);
  if (!size || items.length > size) throw invalidPage();
  const declared = page.total_items ?? page.total;
  if (
    page.total_items != null &&
    page.total != null &&
    String(page.total_items) !== String(page.total)
  )
    throw invalidPage();
  const lowerBound =
    typeof declared === "string" && /^\d+\+$/.test(declared) ? count(declared.slice(0, -1)) : null;
  const total = declared == null || lowerBound !== null ? null : count(declared);
  const end = offset + items.length;
  const next = page.next_page ?? page.nextPage;
  if (next != null && next !== "") {
    const position =
      typeof next === "string" && !/^\d+$/.test(next) ? client.pageOffset(path, next) : count(next);
    if (position !== end || (total !== null && end >= total)) throw invalidPage();
  }
  if (total !== null && end > total) throw invalidPage();
  const more =
    (next != null && next !== "") ||
    (total !== null ? end < total : lowerBound !== null || items.length === size);
  if (more && !items.length) throw invalidPage();
  return {
    items,
    total,
    ...(lowerBound !== null ? { lowerBound } : {}),
    nextOffset: more ? end : null,
  };
}

export interface ReadWindow<T> {
  items: T[];
  offset: number;
  total: number | null;
  nextOffset: number | null;
  issue: string | null;
  retrievedAt: string;
}

// Keep validated pages when a later read fails. Only successful, contiguous
// rows advance the continuation, including on locally filtered queries.
export async function readWindow<T>(
  client: Action1Client,
  path: string,
  query: Record<string, string | number | boolean | null | undefined>,
  offset: number,
  maxItems: number,
  project: (item: unknown) => T,
  key?: (item: T) => string,
): Promise<ReadWindow<T>> {
  const items: T[] = [];
  const seen = new Set<string>();
  let total: number | null = null;
  let minimumTotal = 0;
  let nextOffset: number | null = offset;
  let issue: string | null = null;
  for (let i = 0; i < 20 && nextOffset !== null && items.length < maxItems; i++) {
    try {
      const page: ReadPage = await readPage(
        client,
        path,
        query,
        nextOffset,
        Math.min(500, maxItems - items.length),
      );
      // Action1 can switch from "N+" to an exact or omitted total on later pages.
      // A weaker or absent estimate cannot erase a previously reported minimum.
      minimumTotal = Math.max(minimumTotal, page.lowerBound ?? 0);
      const end = nextOffset + page.items.length;
      const exactTotal: number | null = total ?? page.total;
      if (
        (total !== null && page.total !== null && total !== page.total) ||
        (exactTotal !== null && exactTotal < minimumTotal) ||
        (page.nextOffset === null && end < minimumTotal) ||
        (exactTotal !== null && (page.nextOffset === null ? end !== exactTotal : end >= exactTotal))
      ) {
        total = null;
        throw invalidPage();
      }
      total = exactTotal;
      const projected = page.items.map(project);
      if (key) {
        for (const row of projected) {
          const id = key(row);
          if (!id || seen.has(id)) throw invalidPage();
          seen.add(id);
        }
      }
      items.push(...projected);
      nextOffset = page.nextOffset;
    } catch (error) {
      if (!items.length) throw error;
      const reason = error instanceof Action1Error ? error.code : "invalid or unavailable evidence";
      issue =
        "Inventory stopped at offset " + nextOffset + " (" + reason + "). Counts are incomplete.";
      break;
    }
  }
  return { items, offset, total, nextOffset, issue, retrievedAt: new Date().toISOString() };
}

// A page can be empty after local filtering. Always advance by consumed source
// rows, including rejected candidates, and resume before the first row that did not fit.
export function projectPage<T>(
  page: Awaited<ReturnType<typeof readPage>>,
  offset: number,
  scope: unknown,
  select: (raw: unknown) => T | null,
) {
  const items: T[] = [];
  let bytes = 0;
  let next = page.nextOffset;
  for (const [index, raw] of page.items.entries()) {
    const item = select(raw);
    if (item === null) continue;
    bytes += Buffer.byteLength(JSON.stringify(item));
    if (bytes > 48_000) {
      if (!items.length) throw invalidPage();
      next = offset + index;
      break;
    }
    items.push(item);
  }
  const nextCursor = pageCursor(scope, next);
  return {
    items,
    meta: {
      offset,
      observedCount: items.length,
      nextCursor,
      retrievedAt: new Date().toISOString(),
      sourceFreshness: "unknown",
    },
  };
}
