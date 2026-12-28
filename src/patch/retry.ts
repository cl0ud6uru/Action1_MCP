import { packageIdentifier } from "./policy.js";
import type { PatchStep } from "./service.js";

// Microsoft Windows Update Agent HRESULTs. Timeouts and generic download or
// installer failures do not establish that it is safe to resubmit the package.
const transientErrors = new Set([
  0x80246005, // WU_E_DM_NONETWORK
  0x80244022, // WU_E_PT_HTTP_STATUS_SERVICE_UNAVAIL
  0x8024402d, // WU_E_PT_LOAD_SHEDDING
]);

function transientCode(raw: unknown): number | undefined {
  // Accept only complete hexadecimal or signed/unsigned decimal HRESULTs.
  if (
    typeof raw !== "number" &&
    !(typeof raw === "string" && /^(?:0x[\da-f]{8}|-?[1-9]\d{9})$/i.test(raw))
  )
    return;
  const value = Number(raw);
  if (!Number.isInteger(value)) return;
  const code = value < 0 ? value + 2 ** 32 : value;
  return transientErrors.has(code) ? code : undefined;
}

function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function singleWindowsPackage(step: PatchStep): boolean {
  const [update] = step.updates;
  const [action] = step.actions;
  if (
    step.kind !== "native" ||
    step.updates.length !== 1 ||
    !update ||
    (update.updateSource !== "Windows - Mandatory" &&
      update.updateSource !== "Windows - Optional") ||
    update.additionalActions ||
    update.browser ||
    !packageIdentifier.safeParse(update.id).success ||
    typeof update.version !== "string" ||
    !/^[A-Za-z0-9_.+-]+$/.test(update.version) ||
    /^(latest|all)$/i.test(update.version) ||
    step.actions.length !== 1 ||
    action?.template_id !== "deploy_update" ||
    !record(action.params) ||
    action.params.scope !== "Specified"
  )
    return false;
  const packages = action.params.packages;
  return (
    Array.isArray(packages) &&
    packages.length === 1 &&
    record(packages[0]) &&
    Object.keys(packages[0]).length === 1 &&
    packages[0][update.id] === update.version
  );
}

function failed(status: unknown): boolean {
  return typeof status === "string" && /^(Failed|Error)$/i.test(status);
}

/** Rows start with the endpoint result, followed by its complete Action1 details. */
export function isRetryableWindowsDownloadFailure(
  step: PatchStep,
  instanceStatus: unknown,
  rows: readonly unknown[],
): boolean {
  return singleWindowsPackage(step) && confirmedFailure(step, instanceStatus, rows, transientCode);
}

export function isInstallerBusyFailure(
  step: PatchStep,
  instanceStatus: unknown,
  rows: readonly unknown[],
): boolean {
  return confirmedFailure(step, instanceStatus, rows, (value) =>
    value === 1618 || value === "1618" ? 1618 : undefined,
  );
}

function confirmedFailure(
  step: PatchStep,
  instanceStatus: unknown,
  rows: readonly unknown[],
  parseCode: (value: unknown) => number | undefined,
): boolean {
  const [endpoint] = rows;
  if (
    step.state !== "failed" ||
    !step.terminalConfirmed ||
    !step.detailsComplete ||
    !failed(instanceStatus) ||
    !record(endpoint) ||
    endpoint.id !== step.endpointId ||
    !failed(endpoint.status)
  )
    return false;

  // An endpoint may omit its exit code and report it on the failed action.
  // Require one unambiguous reason, even if several rows repeat the same code.
  let reason: number | undefined;
  let confirmed = false;
  for (const row of rows) {
    if (!record(row) || (row.endpoint_id != null && row.endpoint_id !== step.endpointId))
      return false;
    if (row.status != null && !failed(row.status)) return false;
    if (row.exit_code == null) {
      if (row !== endpoint && failed(row.status)) return false;
      continue;
    }
    const code = parseCode(row.exit_code);
    if (code === undefined || (reason !== undefined && code !== reason)) return false;
    reason = code;
    if (failed(row.status)) confirmed = true;
  }
  return confirmed;
}
