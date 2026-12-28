import { Action1Error } from "../errors.js";
import type { Action1Client } from "./client.js";
import { parseReadPage, type ReadPage } from "./readPage.js";

// The pinned v3 client also supports opaque cursors. Only send those as a
// query parameter. Offset links must point at the original resource.
export function operationalPage(
  client: Action1Client,
  path: string,
  payload: unknown,
  offset: number,
  limit: number,
  requireComplete: boolean,
): ReadPage & { cursor?: string } {
  const envelope =
    payload && typeof payload === "object" && !Array.isArray(payload)
      ? (payload as Record<string, unknown>)
      : {};
  const next = envelope.next_page ?? envelope.nextPage;
  if (
    envelope.next_page != null &&
    envelope.nextPage != null &&
    envelope.next_page !== envelope.nextPage
  )
    throw new Action1Error("ACTION1_API_ERROR", "Conflicting inventory page links");
  const cursor =
    typeof next === "string" && next && !/^(?:\d+$|https?:|[/?])/i.test(next) ? next : undefined;
  const page = parseReadPage(
    client,
    path,
    cursor ? { ...envelope, next_page: null, nextPage: null } : payload,
    offset,
    limit,
  );
  const end = offset + page.items.length;
  if (requireComplete && page.lowerBound !== undefined)
    throw new Action1Error("ACTION1_API_ERROR", "Inventory completeness is unknown");
  if (cursor) {
    if (!page.items.length || (page.total !== null && end >= page.total))
      throw new Action1Error("ACTION1_API_ERROR", "Invalid inventory cursor");
    return { ...page, nextOffset: end, cursor };
  }

  if ((next == null || next === "") && page.nextOffset !== null) {
    // The legacy API may omit links for offset pages. Require a declared
    // page size and total before inferring another page for execution.
    if (
      requireComplete &&
      (page.total === null ||
        envelope.limit === undefined ||
        page.items.length < Math.min(limit, Number(envelope.limit)))
    )
      throw new Action1Error("ACTION1_API_ERROR", "Inventory completeness is unknown");
    if (page.total === null && page.lowerBound === undefined) return { ...page, nextOffset: null };
  }
  return page;
}
