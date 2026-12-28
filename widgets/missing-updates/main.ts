import { runWidget } from "../shared/bootstrap";
import { chip, controlsBar, el, fmtDate, severityTone, sortableTable, tile } from "../shared/dom";
import type { Endpoint, MissingUpdate } from "../shared/envelope";

interface MissingUpdatesData {
  organizationId: string;
  endpoint: Endpoint;
  updates: MissingUpdate[];
  complete?: boolean;
  summary: {
    totalMissingUpdates: number | null;
    criticalUpdates: number;
    approvedUpdates: number;
    rebootMayBeNeeded: boolean;
  };
}

function approvalOf(update: MissingUpdate): string {
  return update.organizationApprovalStatus ?? update.approvalStatus ?? "—";
}

function rebootLikely(update: MissingUpdate): boolean {
  return (
    /possibly|always|yes/i.test(update.rebootNeeded ?? "") ||
    /1641|3010/.test(update.rebootExitCodes ?? "")
  );
}

const SEVERITY_RANK: Record<string, number> = { critical: 3, important: 2, moderate: 1, low: 1 };

function severityRank(update: MissingUpdate): number {
  const s = (update.securitySeverity ?? "").toLowerCase();
  for (const [key, rank] of Object.entries(SEVERITY_RANK)) {
    if (s.includes(key)) return rank;
  }
  return 0;
}

runWidget<MissingUpdatesData>("action1-missing-updates", (root, data) => {
  const all = data.updates;
  const tableHost = el("div");

  const renderTable = (query: string, active: Set<string>) => {
    let rows = all;
    if (active.has("Critical")) rows = rows.filter((u) => severityRank(u) === 3);
    if (active.has("Approved")) rows = rows.filter((u) => /^approved/i.test(approvalOf(u)));
    if (active.has("Reboot likely")) rows = rows.filter(rebootLikely);
    if (query) {
      rows = rows.filter((u) =>
        [u.name, u.vendor, u.kbNumber, u.classification, u.version]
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
          { label: "Update", render: (u) => el("strong", {}, u.name), sortKey: (u) => u.name },
          {
            label: "Severity",
            render: (u) =>
              u.securitySeverity
                ? chip(u.securitySeverity, severityTone(u.securitySeverity))
                : chip("Unspecified", "neutral"),
            sortKey: (u) => -severityRank(u),
          },
          { label: "Vendor", render: (u) => u.vendor ?? "—", sortKey: (u) => u.vendor ?? "" },
          {
            label: "KB",
            render: (u) => (u.kbNumber ? el("code", {}, u.kbNumber) : "—"),
            sortKey: (u) => u.kbNumber ?? "",
          },
          { label: "Version", render: (u) => u.version ?? "—" },
          {
            label: "Approval",
            render: (u) =>
              /^approved/i.test(approvalOf(u)) ? chip("Approved", "good") : approvalOf(u),
            sortKey: approvalOf,
          },
          {
            label: "Released",
            render: (u) => fmtDate(u.releaseDate),
            sortKey: (u) => u.releaseDate ?? "",
          },
          {
            label: "Reboot",
            render: (u) => (rebootLikely(u) ? chip("Likely", "warning") : "—"),
            sortKey: (u) => (rebootLikely(u) ? 1 : 0),
          },
        ],
        "No missing updates match the current filters.",
      ),
    );
  };

  root.append(
    el(
      "div",
      { class: "widget-header" },
      el("span", { class: "widget-title" }, `Missing updates — ${data.endpoint.name}`),
      el(
        "span",
        { class: "widget-subtitle" },
        [data.endpoint.os, data.endpoint.user, `last seen ${fmtDate(data.endpoint.lastSeen)}`]
          .filter(Boolean)
          .join(" · "),
      ),
    ),
    el(
      "div",
      { class: "tiles" },
      tile("Missing updates", data.summary.totalMissingUpdates ?? "Unknown"),
      tile(
        data.complete === false ? "Critical on page" : "Critical",
        data.summary.criticalUpdates,
        data.summary.criticalUpdates > 0
          ? "critical"
          : data.complete === false
            ? undefined
            : "good",
      ),
      tile(data.complete === false ? "Approved on page" : "Approved", data.summary.approvedUpdates),
      tile(
        "Reboot may be needed",
        data.summary.rebootMayBeNeeded ? "Yes" : data.complete === false ? "Unknown" : "No",
      ),
    ),
    controlsBar({
      searchPlaceholder: "Search update, vendor, KB…",
      chips: ["Critical", "Approved", "Reboot likely"],
      onChange: ({ query, active }) => renderTable(query, active),
    }),
    tableHost,
  );
  renderTable("", new Set());
});
