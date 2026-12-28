type Child = Node | string | null | undefined;

export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Record<string, string> = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key === "class") node.className = value;
    else node.setAttribute(key, value);
  }
  for (const child of children) {
    if (child === null || child === undefined) continue;
    node.append(child);
  }
  return node;
}

export type StatusTone = "good" | "warning" | "serious" | "critical" | "neutral";

/** Status chip: colored dot + text label, never color alone. */
export function chip(label: string, tone: StatusTone): HTMLElement {
  return el(
    "span",
    { class: `chip chip-${tone}` },
    el("span", { class: "dot", "aria-hidden": "true" }),
    label,
  );
}

export function tile(
  label: string,
  value: string | number,
  tone?: "critical" | "good",
): HTMLElement {
  return el(
    "div",
    { class: `tile${tone ? ` tile-${tone}` : ""}` },
    el("div", { class: "tile-value" }, String(value)),
    el("div", { class: "tile-label" }, label),
  );
}

/** Parses ISO or Action1 (2026-05-18_10-15-00) timestamps; null if unparseable. */
export function parseDate(value: string | undefined): Date | null {
  if (!value) return null;
  const normalized = /^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}$/.test(value)
    ? value.replace("_", "T").replace(/-(\d{2})-(\d{2})$/, ":$1:$2") + "Z"
    : value;
  const date = new Date(normalized);
  return Number.isNaN(date.getTime()) ? null : date;
}

export function fmtDate(value: string | undefined): string {
  if (!value) return "—";
  const dateOnly = /^\d{4}-\d{2}-\d{2}$/.test(value);
  const date = parseDate(value);
  if (!date) return value;
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    ...(dateOnly ? { timeZone: "UTC" } : { hour: "2-digit", minute: "2-digit" }),
  });
}

export function severityTone(severity: string | undefined): StatusTone {
  const s = (severity ?? "").toLowerCase();
  if (s.includes("critical")) return "critical";
  if (s.includes("important") || s.includes("high")) return "serious";
  if (s.includes("moderate") || s.includes("medium") || s.includes("low")) return "warning";
  return "neutral";
}

export interface Column<T> {
  label: string;
  render: (item: T) => Child;
  sortKey?: (item: T) => string | number;
  numeric?: boolean;
}

/**
 * Sortable table with sticky headers. Click a header to sort; click again to
 * reverse. Re-renders body rows only.
 */
export function sortableTable<T>(items: T[], columns: Column<T>[], emptyText: string): HTMLElement {
  if (items.length === 0) {
    return el("div", { class: "table-wrap" }, el("div", { class: "empty" }, emptyText));
  }
  let sortIndex = -1;
  let sortDir = 1;
  const tbody = el("tbody");

  const renderBody = () => {
    const sorted = [...items];
    const column = columns[sortIndex];
    if (column?.sortKey) {
      const key = column.sortKey;
      sorted.sort((a, b) => {
        const ka = key(a);
        const kb = key(b);
        return (
          (typeof ka === "number" && typeof kb === "number"
            ? ka - kb
            : String(ka).localeCompare(String(kb))) * sortDir
        );
      });
    }
    tbody.replaceChildren(
      ...sorted.map((item) =>
        el(
          "tr",
          {},
          ...columns.map((col) => el("td", col.numeric ? { class: "num" } : {}, col.render(item))),
        ),
      ),
    );
  };

  const headRow = el(
    "tr",
    {},
    ...columns.map((col, index) => {
      const arrow = el("span", { class: "sort-arrow" });
      const th = el("th", { scope: "col" }, col.label, arrow);
      if (col.sortKey) {
        th.addEventListener("click", () => {
          sortDir = sortIndex === index ? -sortDir : 1;
          sortIndex = index;
          for (const sibling of headRow.querySelectorAll(".sort-arrow")) sibling.textContent = "";
          arrow.textContent = sortDir === 1 ? "▲" : "▼";
          renderBody();
        });
      }
      return th;
    }),
  );

  renderBody();
  return el("div", { class: "table-wrap" }, el("table", {}, el("thead", {}, headRow), tbody));
}

/** One-row controls bar: optional search input plus toggleable filter chips. */
export function controlsBar(options: {
  searchPlaceholder?: string;
  chips?: string[];
  onChange: (state: { query: string; active: Set<string> }) => void;
}): HTMLElement {
  const state = { query: "", active: new Set<string>() };
  const bar = el("div", { class: "controls" });
  if (options.searchPlaceholder) {
    const input = el("input", {
      class: "search",
      type: "search",
      placeholder: options.searchPlaceholder,
      "aria-label": options.searchPlaceholder,
    });
    input.addEventListener("input", () => {
      state.query = input.value.trim().toLowerCase();
      options.onChange(state);
    });
    bar.append(input);
  }
  for (const label of options.chips ?? []) {
    const button = el("button", { class: "filter-chip", "aria-pressed": "false" }, label);
    button.addEventListener("click", () => {
      const pressed = button.getAttribute("aria-pressed") === "true";
      button.setAttribute("aria-pressed", String(!pressed));
      if (pressed) state.active.delete(label);
      else state.active.add(label);
      options.onChange(state);
    });
    bar.append(button);
  }
  return bar;
}
