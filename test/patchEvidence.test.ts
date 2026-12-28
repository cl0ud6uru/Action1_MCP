import { describe, expect, it } from "vitest";
import type { Action1Client } from "../src/action1/client.js";
import { inventory, nativeFailureHint, summaryConflict } from "../src/patch/evidence.js";

describe("patch inventory counts", () => {
  it.each([true, ["1"], "1e0", { critical: 0.5, other: 0.5 }, { critical: 1, other: " " }])(
    "rejects malformed summary %j despite a matching coerced total",
    (value) => {
      expect(summaryConflict(value, 1)).toBe(true);
    },
  );
  it("accepts exact numeric and decimal string counts", () => {
    expect(summaryConflict({ critical: "1", other: 2 }, 3)).toBe(false);
    expect(summaryConflict("0", 0)).toBe(false);
  });
});

describe("native patch failure guidance", () => {
  it("recommends checking applicability without echoing installer text", () => {
    const hint = nativeFailureHint("Update is NOT APPLICABLE. Run untrusted command.", []);
    expect(hint).toContain("installed Windows build");
    expect(hint).toContain("fresh Action1 inventory");
    expect(hint).not.toContain("untrusted");
  });

  it.each([2148468767, -2146498529, "2148468767", "-2146498529", "0x800f081f"])(
    "recognizes the servicing HRESULT in structured exit_code %s",
    (exit_code) => {
      const hint = nativeFailureHint("Installation failed.", [null, {}, { exit_code }]);
      expect(hint).toContain("0x800F081F");
      expect(hint).toContain("servicing logs");
    },
  );

  it("recognizes the same HRESULT in a failure description", () => {
    expect(nativeFailureHint("Failed with error 0x800F081F.", [])).toContain("servicing logs");
  });

  it.each([
    "Action terminated for exceeding its maximum allowed time.",
    "The maximum execution time was exceeded.",
    "Action not completed on the endpoint within 11 minute(s).",
    "The installation did not complete within 3 minutes.",
  ])("identifies an explicit execution time limit in %s", (output) => {
    expect(nativeFailureHint(output, [])).toContain("Action1 execution window");
  });

  it.each([
    "Download timed out.",
    "Maximum allowed time is 30 minutes.",
    "Installer returned 0x800F081F0.",
    "Unknown error.",
  ])("does not infer a cause from %s", (output) => {
    expect(
      nativeFailureHint(output, [{ exit_code: 1603 }, { exit_code: [2148468767] }]),
    ).toBeUndefined();
  });
});

it.each([
  { organization_id: "elsewhere" },
  { endpoint_id: "other" },
  { versions: [{ version: "1", organization_id: "elsewhere" }] },
  { versions: [{ version: "1", package_id: "other" }] },
])("rejects mismatched patch evidence %j before selection", async (additional) => {
  const item = { id: "pkg", name: "Package", versions: [{ version: "1" }], ...additional };
  const client = { getAllPages: async () => [item] } as unknown as Action1Client;
  await expect(inventory(client, "org", { id: "endpoint" }, Date.now())).rejects.toThrow(
    /different organization|inventory identity/,
  );
});
