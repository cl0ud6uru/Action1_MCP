import type { PageEnvelope } from "./types.js";

export function extractItems<T>(payload: unknown): T[] {
  if (Array.isArray(payload)) {
    return payload as T[];
  }

  const envelope = payload as PageEnvelope<T>;
  return (
    envelope.items ??
    envelope.data ??
    envelope.results ??
    envelope.endpoints ??
    envelope.organizations ??
    envelope.updates ??
    []
  );
}

export function getNextPage(
  payload: unknown,
  currentFrom: number,
  pageSize: number,
): string | number | null {
  if (!payload || typeof payload !== "object") {
    return null;
  }

  const envelope = payload as PageEnvelope<unknown>;
  if (envelope.next_page) {
    return envelope.next_page;
  }
  if (envelope.nextPage) {
    return envelope.nextPage;
  }
  if (
    typeof envelope.total === "number" &&
    typeof envelope.limit === "number" &&
    currentFrom + envelope.limit < envelope.total
  ) {
    return currentFrom + pageSize;
  }
  return null;
}
