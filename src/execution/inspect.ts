#!/usr/bin/env node
import { z } from "zod";
import { loadConfig } from "../config.js";
import { Action1Client } from "../action1/client.js";
import { identifier } from "./policy.js";
import { snapshot } from "./snapshot.js";
import { sanitizeObject } from "../security/redact.js";

// Administrator-only CLI. It reads definitions and never adds an approval or writes to Action1.
async function main() {
  const [kind, organizationId, sourceId] = process.argv.slice(2);
  const config = loadConfig();
  const client = new Action1Client({
    baseUrl: config.ACTION1_BASE_URL,
    clientId: config.ACTION1_CLIENT_ID,
    clientSecret: config.ACTION1_CLIENT_SECRET,
    maxRpm: config.ACTION1_MAX_RPM,
  });
  if (kind === "list-scripts" || kind === "list-automations") {
    const path =
      kind === "list-scripts"
        ? "scripts/all"
        : `automations/schedules/${encodeURIComponent(identifier.parse(organizationId))}`;
    const items = await client.getAllPages<unknown>(path, { limit: 100 }, 1000);
    const listing = items.map((item) => z.object({ id: identifier, name: z.string() }).parse(item));
    process.stdout.write(
      JSON.stringify(
        sanitizeObject({ items: listing, possiblyTruncated: listing.length >= 1000 }),
        null,
        2,
      ) + "\n",
    );
    return;
  }
  const source = z
    .object({
      kind: z.enum(["script", "automation"]),
      organizationId: identifier,
      sourceId: identifier,
    })
    .parse({ kind, organizationId, sourceId });
  const reviewed = await snapshot(client, source);
  process.stdout.write(JSON.stringify(sanitizeObject({ ...source, ...reviewed }), null, 2) + "\n");
}
main().catch(() => {
  process.stderr.write(
    "Inspection failed. Usage: npm run execution:inspect -- script|automation ORGANIZATION_ID SOURCE_ID. Check API access and supported definition fields.\n",
  );
  process.exitCode = 1;
});
