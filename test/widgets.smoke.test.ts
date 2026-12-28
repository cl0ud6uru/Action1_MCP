import { existsSync, readFileSync, statSync } from "node:fs";
import { describe, expect, it } from "vitest";

const WIDGETS = ["endpoint-inventory", "missing-updates", "automation-history", "group-report"];
const builtPath = (name: string) => `dist/widgets/${name}/index.html`;
const built = WIDGETS.every((name) => existsSync(builtPath(name)));

// Widget bundles are a build artifact — skip (don't fail) when `npm run
// build:widgets` hasn't been run, so unit tests stay dependency-free.
describe.skipIf(!built)("built widget bundles", () => {
  it.each(WIDGETS)("%s is a self-contained single file", (name) => {
    const html = readFileSync(builtPath(name), "utf8");
    expect(html.slice(0, 15).toLowerCase()).toContain("<!doctype html");
    // Self-contained: no external script/style/image references.
    expect(html).not.toMatch(/src="https?:/);
    expect(html).not.toMatch(/href="https?:/);
    expect(html).not.toMatch(/<script[^>]+src="\//);
    expect(html).not.toMatch(/<link[^>]+href="\//);
    // No secrets can leak into a static bundle, but guard against accidents.
    expect(html).not.toMatch(/ACTION1_CLIENT_SECRET|client_secret/i);
  });

  it.each(WIDGETS)("%s stays under the 500 KB bundle budget", (name) => {
    expect(statSync(builtPath(name)).size).toBeLessThan(500 * 1024);
  });
});
