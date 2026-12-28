import { runWidget } from "../shared/bootstrap";
import {
  chip,
  controlsBar,
  el,
  fmtDate,
  parseDate,
  sortableTable,
  tile,
  type StatusTone,
} from "../shared/dom";
import type { AutomationRun } from "../shared/envelope";

interface AutomationHistoryData {
  organizationId: string;
  runs: AutomationRun[];
}

type RunBucket = "succeeded" | "failed" | "running" | "other";

function bucketOf(run: AutomationRun): RunBucket {
  const status = (run.status ?? "").toLowerCase();
  if (/fail|error/.test(status)) return "failed";
  if (/succe|complete|finished|done/.test(status)) return "succeeded";
  if (/run|progress|pending|start/.test(status)) return "running";
  return "other";
}

const BUCKET_TONE: Record<RunBucket, StatusTone> = {
  succeeded: "good",
  failed: "critical",
  running: "warning",
  other: "neutral",
};

function durationOf(run: AutomationRun): string {
  const start = parseDate(run.startedAt);
  const end = parseDate(run.finishedAt);
  if (!start || !end || end < start) return "—";
  const minutes = Math.round((end.getTime() - start.getTime()) / 60000);
  return minutes < 60 ? `${minutes} min` : `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
}

function targetsCell(run: AutomationRun): HTMLElement | string {
  if (run.targetEndpoints.length === 0) return "—";
  if (run.targetEndpoints.length <= 3) return run.targetEndpoints.join(", ");
  const details = el(
    "details",
    {},
    el("summary", {}, `${run.targetEndpoints.length} endpoints`),
    run.targetEndpoints.join(", "),
  );
  return details;
}

runWidget<AutomationHistoryData>("action1-automation-history", (root, data) => {
  const all = data.runs;
  const counts = { succeeded: 0, failed: 0, running: 0, other: 0 };
  for (const run of all) counts[bucketOf(run)] += 1;
  const tableHost = el("div");

  const renderTable = (query: string, active: Set<string>) => {
    let rows = all;
    if (active.size > 0) {
      rows = rows.filter((run) => {
        const bucket = bucketOf(run);
        return (
          (active.has("Succeeded") && bucket === "succeeded") ||
          (active.has("Failed") && bucket === "failed") ||
          (active.has("Running") && bucket === "running")
        );
      });
    }
    if (query) {
      rows = rows.filter((run) =>
        [run.automationName, run.status, run.runId, ...run.targetEndpoints]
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
          {
            label: "Automation",
            render: (run) => el("strong", {}, run.automationName ?? run.automationId ?? "Unknown"),
            sortKey: (run) => run.automationName ?? "",
          },
          {
            label: "Status",
            render: (run) => chip(run.status ?? "Unknown", BUCKET_TONE[bucketOf(run)]),
            sortKey: (run) => run.status ?? "",
          },
          {
            label: "Started",
            render: (run) => fmtDate(run.startedAt),
            sortKey: (run) => run.startedAt,
          },
          {
            label: "Finished",
            render: (run) => fmtDate(run.finishedAt),
            sortKey: (run) => run.finishedAt ?? "",
          },
          { label: "Duration", render: durationOf },
          {
            label: "Targets",
            render: targetsCell,
            sortKey: (run) => run.targetEndpoints.length,
          },
        ],
        "No automation runs match the current filters.",
      ),
    );
  };

  root.append(
    el(
      "div",
      { class: "widget-header" },
      el("span", { class: "widget-title" }, "Automation history"),
      el(
        "span",
        { class: "widget-subtitle" },
        `${all.length} run${all.length === 1 ? "" : "s"} · org ${data.organizationId}`,
      ),
    ),
    el(
      "div",
      { class: "tiles" },
      tile("Succeeded", counts.succeeded, counts.succeeded > 0 ? "good" : undefined),
      tile("Failed", counts.failed, counts.failed > 0 ? "critical" : undefined),
      tile("Running", counts.running),
      tile("Total runs", all.length),
    ),
    controlsBar({
      searchPlaceholder: "Search automation, endpoint…",
      chips: ["Succeeded", "Failed", "Running"],
      onChange: ({ query, active }) => renderTable(query, active),
    }),
    tableHost,
  );
  renderTable("", new Set());
});
