import { describe, expect, it } from "vitest";
import { nativeFailureHint } from "../src/patch/evidence.js";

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
