import { runWidget } from "../shared/bootstrap";
import { chip, controlsBar, el, fmtDate, parseDate, sortableTable } from "../shared/dom";
import type { Endpoint } from "../shared/envelope";

interface InventoryData {
  organizationId: string;
  endpoints: Endpoint[];
}

const STALE_MS = 14 * 24 * 60 * 60 * 1000;

function isOffline(endpoint: Endpoint): boolean {
  return /^(disconnected|offline|stale)$/i.test(endpoint.status ?? "");
}

function isStale(endpoint: Endpoint): boolean {
  const seen = parseDate(endpoint.lastSeen);
  return seen !== null && Date.now() - seen.getTime() > STALE_MS;
}

function statusChip(endpoint: Endpoint): HTMLElement {
  if (!endpoint.status) return chip("Unknown", "neutral");
  if (isOffline(endpoint)) return chip(endpoint.status, "serious");
  return chip(endpoint.status, /^(connected|online)$/i.test(endpoint.status) ? "good" : "neutral");
}

runWidget<InventoryData>("action1-endpoint-inventory", (root, data) => {
  const all = data.endpoints;
  const tableHost = el("div");

  const renderTable = (query: string, active: Set<string>) => {
    let rows = all;
    if (active.has("Offline")) rows = rows.filter(isOffline);
    if (active.has("Stale")) rows = rows.filter(isStale);
    if (active.has("Critical updates"))
      rows = rows.filter((e) => (e.missingCriticalUpdates ?? 0) > 0);
    if (active.has("Critical vulns"))
      rows = rows.filter((e) => (e.criticalVulnerabilities ?? 0) > 0);
    if (active.has("Reboot required")) rows = rows.filter((e) => e.rebootRequired === true);
    if (query) {
      rows = rows.filter((e) =>
        [e.name, e.ipAddress, e.user, e.os, e.platform, e.status, ...(e.groups ?? [])]
          .filter(Boolean)
          .join(" ")
          .toLowerCase()
          .includes(query),
      );
    }
    tableHost.replaceChildren(
      sortableTable(
        rows,
        [
          { label: "Device", render: (e) => el("strong", {}, e.name), sortKey: (e) => e.name },
          { label: "Status", render: statusChip, sortKey: (e) => e.status ?? "" },
          {
            label: "Reported IP",
            render: (e) => e.ipAddress ?? "—",
            sortKey: (e) => e.ipAddress ?? "",
          },
          { label: "User", render: (e) => e.user ?? "—", sortKey: (e) => e.user ?? "" },
          { label: "OS", render: (e) => e.os ?? e.platform ?? "—", sortKey: (e) => e.os ?? "" },
          {
            label: "Last seen",
            render: (e) => fmtDate(e.lastSeen),
            sortKey: (e) => e.lastSeen ?? "",
          },
          {
            label: "Crit updates",
            render: (e) => String(e.missingCriticalUpdates ?? "—"),
            sortKey: (e) => e.missingCriticalUpdates ?? 0,
            numeric: true,
          },
          {
            label: "Other updates",
            render: (e) => String(e.missingOtherUpdates ?? "—"),
            sortKey: (e) => e.missingOtherUpdates ?? 0,
            numeric: true,
          },
          {
            label: "Vulns (crit/other)",
            render: (e) =>
              e.criticalVulnerabilities === undefined && e.otherVulnerabilities === undefined
                ? "—"
                : `${e.criticalVulnerabilities ?? "—"} / ${e.otherVulnerabilities ?? "—"}`,
            sortKey: (e) => e.criticalVulnerabilities ?? 0,
            numeric: true,
          },
          {
            label: "Reboot",
            render: (e) => (e.rebootRequired ? chip("Required", "warning") : "—"),
            sortKey: (e) => (e.rebootRequired ? 1 : 0),
          },
          {
            label: "Groups",
            render: (e) => (e.groups ?? []).join(", ") || "—",
          },
        ],
        "No endpoints match the current filters.",
      ),
    );
  };

  root.append(
    el(
      "div",
      { class: "widget-header" },
      el("span", { class: "widget-title" }, "Endpoint inventory"),
      el(
        "span",
        { class: "widget-subtitle" },
        `${all.length} endpoint${all.length === 1 ? "" : "s"} · org ${data.organizationId}`,
      ),
    ),
    controlsBar({
      searchPlaceholder: "Search name, IP, user, OS, group…",
      chips: ["Offline", "Stale", "Critical updates", "Critical vulns", "Reboot required"],
      onChange: ({ query, active }) => renderTable(query, active),
    }),
    tableHost,
  );
  renderTable("", new Set());
});
