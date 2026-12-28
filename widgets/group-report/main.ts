import { runWidget } from "../shared/bootstrap";
import {
  chip,
  controlsBar,
  el,
  fmtDate,
  severityTone,
  sortableTable,
  tile,
  type StatusTone,
} from "../shared/dom";
import type {
  CriticalUpdateAggregate,
  Endpoint,
  EndpointReportStatus,
  EndpointUpdateDetail,
} from "../shared/envelope";

interface GroupReportData {
  organizationId: string;
  groupName: string;
  summary: {
    totalGroupEndpoints: number | null;
    endpointsMissingCriticalUpdates: number | null;
    detailedEndpoints: number;
    manualTroubleshootingCandidates: number;
    automationRunsScanned: number;
  };
  updateAggregates: CriticalUpdateAggregate[];
  endpoints: EndpointUpdateDetail[];
  notDetailedEndpoints: Array<{ endpoint: Endpoint; reason: string }>;
}

const STATUS_LABEL: Record<EndpointReportStatus, { label: string; tone: StatusTone }> = {
  needs_approval: { label: "Needs approval", tone: "warning" },
  needs_normal_deployment: { label: "Needs deployment", tone: "warning" },
  disconnected: { label: "Disconnected", tone: "serious" },
  failed_deployment: { label: "Failed deployment", tone: "critical" },
  manual_troubleshooting_candidate: { label: "Manual troubleshooting", tone: "critical" },
};

function statusChips(statuses: EndpointReportStatus[]): HTMLElement[] {
  return statuses.map((status) => {
    const meta = STATUS_LABEL[status] ?? { label: status, tone: "neutral" as StatusTone };
    return chip(meta.label, meta.tone);
  });
}

function endpointRow(detail: EndpointUpdateDetail): HTMLElement {
  const body = el("div", { class: "row-body" });
  if (detail.criticalUpdates.length > 0) {
    body.append(
      sortableTable(
        detail.criticalUpdates,
        [
          { label: "Update", render: (u) => u.name, sortKey: (u) => u.name },
          {
            label: "Severity",
            render: (u) =>
              u.securitySeverity ? chip(u.securitySeverity, severityTone(u.securitySeverity)) : "—",
          },
          {
            label: "Approval",
            render: (u) => u.organizationApprovalStatus ?? u.approvalStatus ?? "—",
          },
          { label: "Released", render: (u) => fmtDate(u.releaseDate) },
        ],
        "No update details.",
      ),
    );
  } else {
    body.append(el("div", { class: "footnote" }, "No update-level detail collected."));
  }
  for (const run of detail.failedUpdateRuns) {
    body.append(
      el(
        "div",
        { class: "footnote" },
        `Failed run: ${run.automationName ?? run.automationId ?? "unknown"} — started ${fmtDate(run.startedAt)}${run.status ? ` (${run.status})` : ""}`,
      ),
    );
  }
  return el(
    "details",
    { class: "row" },
    el(
      "summary",
      {},
      el("strong", {}, detail.endpoint.name),
      el(
        "span",
        { class: "widget-subtitle" },
        [
          `${detail.criticalUpdates.length} update${detail.criticalUpdates.length === 1 ? "" : "s"}`,
          (detail.endpoint.criticalVulnerabilities ?? 0) > 0
            ? `${detail.endpoint.criticalVulnerabilities} crit vulns`
            : "",
        ]
          .filter(Boolean)
          .join(" · "),
      ),
      ...statusChips(detail.statuses),
    ),
    body,
  );
}

runWidget<GroupReportData>("action1-group-report", (root, data) => {
  const listHost = el("div", { class: "accordion" });

  const renderList = (query: string, active: Set<string>) => {
    let rows = data.endpoints;
    if (active.has("Failed deployment")) {
      rows = rows.filter((d) => d.statuses.includes("failed_deployment"));
    }
    if (active.has("Manual troubleshooting")) {
      rows = rows.filter((d) => d.statuses.includes("manual_troubleshooting_candidate"));
    }
    if (active.has("Disconnected")) {
      rows = rows.filter((d) => d.statuses.includes("disconnected"));
    }
    if (query) {
      rows = rows.filter((d) => d.endpoint.name.toLowerCase().includes(query));
    }
    listHost.replaceChildren(
      ...(rows.length === 0
        ? [el("div", { class: "empty" }, "No endpoints match the current filters.")]
        : rows.map(endpointRow)),
    );
  };

  root.append(
    el(
      "div",
      { class: "widget-header" },
      el("span", { class: "widget-title" }, `Group report — ${data.groupName}`),
      el("span", { class: "widget-subtitle" }, `org ${data.organizationId}`),
    ),
    el(
      "div",
      { class: "tiles" },
      tile("Group endpoints", data.summary.totalGroupEndpoints ?? "Unknown"),
      tile(
        "Missing critical",
        data.summary.endpointsMissingCriticalUpdates ?? "Unknown",
        data.summary.endpointsMissingCriticalUpdates === null
          ? undefined
          : data.summary.endpointsMissingCriticalUpdates > 0
            ? "critical"
            : "good",
      ),
      tile(
        "Manual troubleshooting",
        data.summary.manualTroubleshootingCandidates,
        data.summary.manualTroubleshootingCandidates > 0 ? "critical" : undefined,
      ),
      tile("Automation runs scanned", data.summary.automationRunsScanned),
    ),
  );

  if (data.updateAggregates.length > 0) {
    root.append(
      el(
        "div",
        { class: "widget-header" },
        el("span", { class: "widget-title" }, "Top missing updates"),
      ),
      sortableTable(
        data.updateAggregates,
        [
          { label: "Update", render: (a) => el("strong", {}, a.name), sortKey: (a) => a.name },
          { label: "Vendor", render: (a) => a.vendor ?? "—", sortKey: (a) => a.vendor ?? "" },
          { label: "Approval", render: (a) => a.approvalStatus ?? "—" },
          {
            label: "Affected endpoints",
            render: (a) => String(a.affectedEndpointCount),
            sortKey: (a) => a.affectedEndpointCount,
            numeric: true,
          },
        ],
        "No aggregated updates.",
      ),
    );
  }

  root.append(
    el(
      "div",
      { class: "widget-header", style: "margin-top:12px" },
      el("span", { class: "widget-title" }, "Endpoints"),
      el("span", { class: "widget-subtitle" }, `${data.endpoints.length} with detail`),
    ),
    controlsBar({
      searchPlaceholder: "Search endpoint…",
      chips: ["Failed deployment", "Manual troubleshooting", "Disconnected"],
      onChange: ({ query, active }) => renderList(query, active),
    }),
    listHost,
  );
  renderList("", new Set());

  if (data.notDetailedEndpoints.length > 0) {
    root.append(
      el(
        "div",
        { class: "footnote" },
        `${data.notDetailedEndpoints.length} additional endpoint${data.notDetailedEndpoints.length === 1 ? "" : "s"} with missing updates were not detailed (detailedEndpointLimit).`,
      ),
    );
  }
});
