import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

/** MIME type defined by the MCP Apps extension (spec 2026-01-26). */
export const WIDGET_MIME = "text/html;profile=mcp-app";

export const WIDGET_URIS = {
  endpointInventory: "ui://action1-mcp/endpoint-inventory",
  missingUpdates: "ui://action1-mcp/missing-updates",
  automationHistory: "ui://action1-mcp/automation-history",
  groupReport: "ui://action1-mcp/group-report",
} as const;

export type WidgetUri = (typeof WIDGET_URIS)[keyof typeof WIDGET_URIS];

/** Widgets are opt-in because hosts may render every tool result as a large card. */
export function widgetsEnabled(): boolean {
  return process.env.ACTION1_WIDGETS_ENABLED === "true";
}

/**
 * Tool `_meta` linking a tool to its widget resource. Includes the legacy
 * `openai/outputTemplate` alias so older ChatGPT Apps SDK hosts render it too.
 */
export function uiMeta(resourceUri: WidgetUri): Record<string, unknown> {
  return {
    ui: { resourceUri },
    "openai/outputTemplate": resourceUri,
  };
}

// Widget HTML is immutable per process; http.ts re-registers per request, so
// cache reads at module level rather than per McpServer instance.
const htmlCache = new Map<string, string>();

async function widgetHtml(name: string): Promise<string> {
  const cached = htmlCache.get(name);
  if (cached !== undefined) return cached;
  const candidates = [
    // compiled: dist/tools/registerWidgets.js → dist/widgets/<name>/index.html
    new URL(`../widgets/${name}/index.html`, import.meta.url),
    // tsx dev: src/tools/registerWidgets.ts → <repo>/dist/widgets/<name>/index.html
    new URL(`../../dist/widgets/${name}/index.html`, import.meta.url),
  ];
  for (const url of candidates) {
    try {
      const html = await readFile(fileURLToPath(url), "utf8");
      htmlCache.set(name, html);
      return html;
    } catch {
      // try next candidate
    }
  }
  throw new Error(`Widget HTML for "${name}" is not built. Run: npm run build:widgets`);
}

export function registerAction1Widgets(server: McpServer): void {
  if (!widgetsEnabled()) return;
  for (const uri of Object.values(WIDGET_URIS)) {
    const name = uri.split("/").pop() as string;
    server.registerResource(
      name,
      uri,
      { mimeType: WIDGET_MIME, description: `Action1 ${name.replace(/-/g, " ")} widget` },
      async () => ({
        contents: [{ uri, mimeType: WIDGET_MIME, text: await widgetHtml(name) }],
      }),
    );
  }
}
