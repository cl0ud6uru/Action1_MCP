import { describe, expect, it } from "vitest";
import { asToolResult } from "../src/tools/toolHelpers.js";

describe("tool result encoding", () => {
  const payload = { ok: true, data: { rows: [{ id: "1", detail: "full" }] } };

  it("uses compact model text while retaining richer structured content", () => {
    const result = asToolResult(payload, {
      structured: true,
      modelPayload: { ok: true, data: { count: 1 } },
    });
    expect(result.content[0]).toEqual({
      type: "text",
      text: '{"ok":true,"data":{"count":1}}',
    });
    expect(result.structuredContent).toEqual(payload);
  });

  it("supports the temporary legacy full-text representation", () => {
    const result = asToolResult(payload, {
      structured: true,
      modelPayload: { ok: true, data: { count: 1 } },
      legacyFullText: true,
    });
    const content = result.content[0] as { type: "text"; text: string };
    expect(content.text).toContain("\n");
    expect(JSON.parse(content.text)).toEqual(payload);
  });
});
