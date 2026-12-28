/**
 * Dev-only preview harness: hosts each built widget in an iframe and drives it
 * over the MCP Apps bridge with sample envelopes. Run `npm run build:widgets`
 * first, then `npm run preview:widgets`. Never shipped to the server image.
 */
import { AppBridge, PostMessageTransport } from "@modelcontextprotocol/ext-apps/app-bridge";
import endpointInventoryHtml from "../../dist/widgets/endpoint-inventory/index.html?raw";
import missingUpdatesHtml from "../../dist/widgets/missing-updates/index.html?raw";
import automationHistoryHtml from "../../dist/widgets/automation-history/index.html?raw";
import groupReportHtml from "../../dist/widgets/group-report/index.html?raw";
import { SAMPLES } from "./samples";

const WIDGETS: Record<string, { html: string; sample: unknown }> = {
  "endpoint-inventory": { html: endpointInventoryHtml, sample: SAMPLES.endpointInventory },
  "missing-updates": { html: missingUpdatesHtml, sample: SAMPLES.missingUpdates },
  "automation-history": { html: automationHistoryHtml, sample: SAMPLES.automationHistory },
  "group-report": { html: groupReportHtml, sample: SAMPLES.groupReport },
  "error-envelope": { html: endpointInventoryHtml, sample: SAMPLES.errorEnvelope },
};

const nav = document.getElementById("nav") as HTMLElement;
const frameHost = document.getElementById("frame-host") as HTMLElement;
let bridge: AppBridge | undefined;

async function show(name: string): Promise<void> {
  for (const button of nav.querySelectorAll("button")) {
    button.setAttribute("aria-pressed", String(button.dataset.widget === name));
  }
  await bridge?.close().catch(() => undefined);
  frameHost.replaceChildren();

  const entry = WIDGETS[name];
  if (!entry) return;
  const iframe = document.createElement("iframe");
  iframe.setAttribute("sandbox", "allow-scripts");
  iframe.srcdoc = entry.html;
  frameHost.append(iframe);

  bridge = new AppBridge(null, { name: "widget-preview", version: "1.0.0" }, {});
  bridge.oninitialized = () => {
    void bridge?.sendToolInput({ arguments: {} });
    void bridge?.sendToolResult({ content: [], structuredContent: entry.sample as never });
  };
  const transport = new PostMessageTransport(iframe.contentWindow!, iframe.contentWindow!);
  await bridge.connect(transport);
}

for (const name of Object.keys(WIDGETS)) {
  const button = document.createElement("button");
  button.textContent = name;
  button.dataset.widget = name;
  button.addEventListener("click", () => void show(name));
  nav.append(button);
}

void show(new URLSearchParams(location.search).get("widget") ?? "endpoint-inventory");
