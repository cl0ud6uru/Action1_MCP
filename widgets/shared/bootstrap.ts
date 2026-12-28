import { App } from "@modelcontextprotocol/ext-apps";
import "./style.css";
import { el } from "./dom";
import type { ToolEnvelope } from "./envelope";

/**
 * Connects to the host via the MCP Apps bridge and re-renders on every tool
 * result. Widgets are pure display: no tool calls back into the server.
 */
export function runWidget<T>(name: string, render: (root: HTMLElement, data: T) => void): void {
  const root = document.getElementById("root") as HTMLElement;
  root.replaceChildren(el("div", { class: "loading" }, "Waiting for Action1 data…"));

  const app = new App({ name, version: "1.0.0" });

  app.ontoolresult = (result) => {
    const envelope = result.structuredContent as ToolEnvelope<T> | undefined;
    root.replaceChildren();
    if (!envelope) {
      root.append(errorCard("No data", "The tool result did not include structured content."));
      return;
    }
    if (!envelope.ok) {
      root.append(
        errorCard(
          "Action1 request failed",
          envelope.error.message,
          `${envelope.error.code}${envelope.error.retryable ? " (retryable)" : ""}`,
        ),
      );
      return;
    }
    try {
      render(root, envelope.data);
    } catch (error) {
      root.replaceChildren(errorCard("Widget render error", String(error)));
      return;
    }
    if (envelope.warnings.length > 0) {
      root.append(
        el(
          "div",
          { class: "warnings" },
          el("ul", {}, ...envelope.warnings.map((warning) => el("li", {}, warning))),
        ),
      );
    }
  };

  void app.connect().catch((error: unknown) => {
    root.replaceChildren(errorCard("Could not connect to host", String(error)));
  });
}

function errorCard(title: string, message: string, code?: string): HTMLElement {
  const card = el(
    "div",
    { class: "error-card" },
    el("div", { class: "error-title" }, title),
    el("div", {}, message),
  );
  if (code) card.append(el("div", { class: "error-code" }, code));
  return card;
}
