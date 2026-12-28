import { describe, expect, it } from "vitest";
import type { Update } from "../src/patch/evidence.js";
import { isRetryableWindowsDownloadFailure } from "../src/patch/retry.js";
import type { PatchStep } from "../src/patch/service.js";

function step(changes: Partial<Update> = {}): PatchStep {
  const update: Update = {
    id: "kb-1",
    name: "Windows security update",
    version: "1.0.1",
    updateSource: "Windows - Mandatory",
    approval: "Approved",
    severity: "Critical",
    metadataHash: "frozen",
    ...changes,
  };
  return {
    id: "step",
    endpointId: "pc-1",
    actionId: "native",
    kind: "native",
    updates: [update],
    actions: [
      {
        template_id: "deploy_update",
        params: { scope: "Specified", packages: [{ [update.id]: update.version }] },
      },
    ],
    requestId: "request",
    state: "failed",
    attempt: 0,
    terminalConfirmed: true,
    detailsComplete: true,
  };
}
const result = { id: "pc-1", status: "Error" };
const offline = { ...result, exit_code: 0x80246005 };

describe("terminal Windows Update transport failures", () => {
  it.each([0x80246005, 0x80244022, 0x8024402d])(
    "accepts structured HRESULT %i in signed, unsigned and hexadecimal form",
    (code) => {
      const hex = "0x" + code.toString(16).toUpperCase();
      for (const exit_code of [code, code - 2 ** 32, String(code), String(code - 2 ** 32), hex]) {
        expect(
          isRetryableWindowsDownloadFailure(step(), "Failed", [
            { ...result, exit_code },
            { exit_code: hex },
          ]),
        ).toBe(true);
      }
    },
  );

  it("accepts an exit code available only on an explicitly failed action", () => {
    const update = step({ updateSource: "Windows - Optional" });
    const detail = { endpoint_id: "pc-1", exit_code: "0x8024402d" };
    expect(isRetryableWindowsDownloadFailure(update, "Error", [result, detail])).toBe(false);
    expect(
      isRetryableWindowsDownloadFailure(update, "Error", [result, { ...detail, status: "Failed" }]),
    ).toBe(true);
  });

  it("never authorizes a retry from text, coercible or malformed codes, or unrelated errors", () => {
    for (const exit_code of [
      undefined,
      null,
      0,
      1618,
      1460,
      0x800f081f,
      0x8024401c,
      0x80244023,
      0x80246007,
      "retry 0x80246005",
      "0x80246005!",
      "0x80246005 ",
      [0x80246005],
      0x80246005 + 2 ** 32,
      0x80246005 + 0.5,
      String(0x80246005) + "e0",
    ]) {
      const row = { ...result, description: "0x80246005", exit_code };
      expect(isRetryableWindowsDownloadFailure(step(), "Failed", [row])).toBe(false);
      expect(isRetryableWindowsDownloadFailure(step(), "Failed", [offline, row])).toBe(false);
    }
  });

  it("rejects contradictory, incomplete, unconfirmed and out-of-scope evidence", () => {
    for (const status of ["Warning", "Stopped", "Completed", "Success", "Running", ["Failed"]]) {
      expect(isRetryableWindowsDownloadFailure(step(), status, [offline])).toBe(false);
      expect(isRetryableWindowsDownloadFailure(step(), "Failed", [{ ...offline, status }])).toBe(
        false,
      );
      expect(isRetryableWindowsDownloadFailure(step(), "Failed", [offline, { status }])).toBe(
        false,
      );
    }
    for (const rows of [
      [],
      [{ ...offline, id: "other" }],
      [offline, null],
      [offline, { endpoint_id: "other", exit_code: 0x80246005 }],
      [offline, { status: "Failed", exit_code: 0x80244022 }],
      [result, { exit_code: 0x80244022 }, offline],
    ])
      expect(isRetryableWindowsDownloadFailure(step(), "Error", rows)).toBe(false);
    for (const changes of [
      { state: "unknown" },
      { terminalConfirmed: false },
      { detailsComplete: false },
    ] as const)
      expect(isRetryableWindowsDownloadFailure({ ...step(), ...changes }, "Error", [offline])).toBe(
        false,
      );
  });

  it("requires a single fixed Windows package matching the actual deployment", () => {
    const direct = step();
    const update = direct.updates[0]!;
    for (const invalid of [
      step({ id: "all" }),
      step({ id: "kb-*" }),
      step({ version: "Latest" }),
      step({ version: "ALL" }),
      step({ version: "*" }),
      step({ updateSource: "Applications" }),
      step({ additionalActions: true }),
      { ...direct, kind: "chrome" as const },
      { ...direct, updates: [update, update] },
      { ...direct, updates: [{ ...update, version: "1.0.2" }] },
      { ...direct, actions: [...direct.actions, ...direct.actions] },
      {
        ...direct,
        actions: [{ template_id: "deploy_update", params: { scope: "MatchingFilters" } }],
      },
    ])
      expect(isRetryableWindowsDownloadFailure(invalid, "Error", [offline])).toBe(false);
  });
});
