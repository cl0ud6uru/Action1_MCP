import { z } from "zod";
import type { Action1Client } from "../action1/client.js";
import { scoped, verifyOrganization } from "../action1/readPage.js";
import { identifier, fingerprint } from "../execution/policy.js";
import { parseDateInput } from "../services/time.js";
import {
  browserProduct,
  packageIdentifier,
  securitySeverities,
  updateSources,
  updateTypes,
  wildcardMatch,
  type Browser,
  type MatchingUpdate,
  type PatchProfile,
  type SecuritySeverity,
  type UpdateSource,
  type UpdateSelection,
  type UpdateType,
} from "./policy.js";

export interface Update {
  id: string;
  name: string;
  version: string;
  severity: string;
  updateType?: UpdateType;
  updateSource?: UpdateSource;
  approval: string;
  metadataHash: string;
  additionalActions?: boolean;
  releaseDate?: string;
  browser?: Browser;
}
export interface Inventory {
  id: string;
  name: string;
  groups: string[];
  connected: boolean;
  reboot: boolean;
  scanStatus: string;
  scanAt?: string;
  updates: Update[];
  checkedAt: string;
  inventoryConflict?: boolean;
}
export function time(value: unknown): number {
  if (typeof value !== "string") return NaN;
  try {
    return parseDateInput(value).getTime();
  } catch {
    return NaN;
  }
}
const endpointEvidence = scoped
  .extend({
    id: identifier,
    endpoint_id: identifier.nullish(),
    device_id: identifier.nullish(),
    name: z.string().nullish(),
    error: z.null().optional(),
    ok: z.literal(true).optional(),
    success: z.literal(true).optional(),
  })
  .passthrough();

export function checkedEndpoint(raw: unknown, organizationId: string) {
  const row = endpointEvidence.parse(raw);
  verifyOrganization(row, organizationId);
  if (
    (row.endpoint_id && row.endpoint_id !== row.id) ||
    (row.device_id && row.device_id !== row.id)
  )
    throw new Error("Conflicting endpoint inventory identity");
  return row;
}

export async function groupInventory(
  client: Action1Client,
  org: string,
): Promise<Record<string, unknown>[]> {
  const rows = await client.getAllPages<unknown>(
    `endpoints/managed/${encodeURIComponent(org)}`,
    { fields: "*", limit: 100 },
    2000,
    true,
  );
  if (rows.length >= 2000) throw new Error("Endpoint inventory may be truncated");
  const parsed = rows.map((r) => checkedEndpoint(r, org));
  if (new Set(parsed.map((r) => r.id)).size !== parsed.length)
    throw new Error("Duplicate endpoints");
  return parsed;
}
export function nativeGroups(row: Record<string, unknown>): string[] {
  const parsed = z
    .array(z.union([z.string(), z.object({ name: z.string() })]))
    .safeParse(row.group_membership);
  return parsed.success ? parsed.data.map((g) => (typeof g === "string" ? g : g.name)) : [];
}
export async function inventory(
  client: Action1Client,
  org: string,
  row: Record<string, unknown>,
  now: number,
  nativeOnly = false,
): Promise<Inventory> {
  const id = identifier.parse(row.id);
  const items = await client.getAllPages<unknown>(
    `endpoints/managed/${encodeURIComponent(org)}/${encodeURIComponent(id)}/missing-updates`,
    { limit: 100 },
    501,
    true,
  );
  if (items.length >= 501) throw new Error("Missing update inventory may be truncated");
  const updates: Update[] = items.flatMap((item) => {
    const raw = z
      .object({
        id: packageIdentifier,
        name: z.string().min(1),
        update_type: z.string().optional(),
        optional: z.string().optional(),
        versions: z
          .array(
            z
              .object({
                version: z.string().min(1).max(200),
                security_severity: z.string().optional(),
                update_type: z.string().optional(),
                approval_status: z.string().optional(),
                additional_actions: z.array(z.unknown()).optional(),
                release_date: z.string().optional(),
                scoped_approvals: z
                  .array(
                    z
                      .object({ organization_id: z.string().optional(), status: z.string() })
                      .passthrough(),
                  )
                  .optional(),
              })
              .passthrough(),
          )
          .min(1)
          .max(100),
      })
      .passthrough()
      .parse(item);
    // Ambiguous multi-version data must not select an arbitrary release.
    if (raw.versions.length !== 1) throw new Error("Ambiguous update version");
    const version = raw.versions[0]!;
    verifyOrganization(scoped.parse(raw), org);
    verifyOrganization(
      scoped.parse(
        version.organization_id === "all" ? { ...version, organization_id: null } : version,
      ),
      org,
    );
    if (
      (raw.endpoint_id != null && raw.endpoint_id !== id) ||
      (version.endpoint_id != null && version.endpoint_id !== id) ||
      (version.package_id != null && version.package_id !== raw.id)
    )
      throw new Error("Conflicting update inventory identity");
    if (
      !/^[A-Za-z0-9_.+-]+$/.test(version.version) ||
      (!nativeOnly && /^all$/i.test(version.version))
    )
      throw new Error("Unsupported package version");
    if (!nativeOnly && /^latest$/i.test(version.version) && raw.vendor !== "Windows Update")
      throw new Error("Unpinned application release");
    let approval = version.approval_status ?? "Unknown";
    if (version.scoped_approvals?.length) {
      const local = version.scoped_approvals.filter((a) => a.organization_id === org);
      const enterprise = version.scoped_approvals.filter(
        (a) => a.type === "Enterprise" && !a.organization_id,
      );
      if (
        local.length > 1 ||
        enterprise.length > 1 ||
        version.scoped_approvals.some(
          (a) =>
            !(a.type === "Enterprise" && !a.organization_id) &&
            !(a.organization_id && (!a.type || a.type === "Organization")),
        )
      )
        throw new Error("Ambiguous catalog approval scope");
      const applicable = [local[0]?.status, enterprise[0]?.status, version.approval_status];
      approval = applicable.some((status) => status?.trim().toLowerCase() === "declined")
        ? "Declined"
        : (local[0]?.status ?? enterprise[0]?.status ?? version.approval_status ?? "Unknown");
    }
    const browser = browserProduct(raw.name);
    const parsedType = updateTypes.find((value) => value === version.update_type);
    const parsedSource =
      raw.update_type === "App"
        ? "Applications"
        : raw.update_type === "Windows"
          ? raw.optional === "Yes"
            ? "Windows - Optional"
            : !nativeOnly || raw.optional === "No"
              ? "Windows - Mandatory"
              : undefined
          : undefined;
    return [
      {
        id: raw.id,
        name: raw.name,
        version: version.version,
        severity: version.security_severity ?? "Unknown",
        approval,
        ...(version.additional_actions?.length ? { additionalActions: true } : {}),
        metadataHash: fingerprint({
          id: raw.id,
          name: raw.name,
          vendor: raw.vendor,
          sourceType: raw.update_type,
          optional: raw.optional,
          version,
        }),
        ...(parsedType ? { updateType: parsedType } : {}),
        ...(parsedSource ? { updateSource: parsedSource } : {}),
        ...(version.release_date ? { releaseDate: version.release_date } : {}),
        ...(browser ? { browser } : {}),
      },
    ];
  });
  if (new Set(updates.map((u) => u.id)).size !== updates.length)
    throw new Error("Duplicate update IDs");
  const scanAt = typeof row.last_update_scan === "string" ? row.last_update_scan : undefined;
  return {
    id,
    name: typeof row.name === "string" ? row.name : id,
    groups: nativeGroups(row),
    connected: row.status === "Connected",
    reboot: row.reboot_required === "Yes" || row.reboot_required === true,
    scanStatus: String(row.update_status ?? "Unknown"),
    ...(scanAt ? { scanAt } : {}),
    updates,
    checkedAt: new Date(now).toISOString(),
    inventoryConflict: summaryConflict(row.missing_updates, updates.length),
  };
}
/**
 * The update-selection rules in effect for a profile. Profile-owned rules are
 * used when present; a legacy profile derives them from the reviewed Action1
 * automation template it points at.
 */
export function selectionFor(profile: PatchProfile, template?: MatchingUpdate): UpdateSelection {
  if (profile.updateSelection) return profile.updateSelection;
  if (!template) throw new Error("Profile has neither update-selection rules nor a template");
  const selected = <T extends string>(
    universe: readonly T[],
    name: "update_security_severities" | "update_types" | "update_sources",
  ): T[] | undefined => {
    const filters = template.filters.filter((filter) => filter.name === name);
    if (!filters.length) return undefined;
    let values = [...universe];
    for (const filter of filters) {
      const chosen = new Set(filter.values as T[]);
      values =
        filter.operator === "include"
          ? values.filter((value) => chosen.has(value))
          : values.filter((value) => !chosen.has(value));
    }
    return values;
  };
  const nameFilters = template.filters.filter((filter) => filter.name === "update_names");
  if (nameFilters.some((filter) => filter.operator === "include"))
    throw new Error("Legacy included-name filters are not supported by patch profiles");
  const includedSeverities = selected<SecuritySeverity>(
    securitySeverities,
    "update_security_severities",
  );
  const includedTypes = selected<UpdateType>(updateTypes, "update_types");
  const includedSources = selected<UpdateSource>(updateSources, "update_sources");
  return {
    excludeNames: nameFilters.flatMap((filter) => filter.values),
    excludePackageIds: template.excluded_updates,
    ...(includedSeverities !== undefined ? { includeSecuritySeverities: includedSeverities } : {}),
    ...(includedTypes !== undefined ? { includeUpdateTypes: includedTypes } : {}),
    ...(includedSources !== undefined ? { includeUpdateSources: includedSources } : {}),
    requireCatalogApproval: template.require_update_approval === "yes",
    installDelayDays: template.automatic_install_delay_days,
  };
}

export function effectiveSeverities(
  profile: PatchProfile,
  selection = profile.updateSelection,
): SecuritySeverity[] | undefined {
  const selected = selection?.includeSecuritySeverities;
  if (profile.mode !== "critical") return selected;
  return !selected || selected.includes("Critical") ? ["Critical"] : [];
}

export function exclusion(
  update: Update,
  profile: PatchProfile,
  selection: UpdateSelection,
  now: number,
  global: Pick<UpdateSelection, "excludeNames" | "excludePackageIds"> = {
    excludeNames: [],
    excludePackageIds: [],
  },
): string | undefined {
  if (profile.nativePackagesOnly) {
    if (update.additionalActions) return "Package has additional actions outside this plan";
    if (/^(?:latest|all)$/i.test(update.version)) return "A fixed package version is required";
    if (!["Approved", "New"].includes(update.approval))
      return "Catalog state is declined or unknown";
    if (selection.requireCatalogApproval)
      return "Specified deployment has no documented atomic catalog approval condition";
  }
  if (global.excludePackageIds.includes(update.id)) return "Globally excluded package";
  if (global.excludeNames.some((pattern) => wildcardMatch(update.name, pattern)))
    return "Globally excluded by name";
  if (selection.excludePackageIds.includes(update.id)) return "Excluded package";
  if (selection.excludeNames.some((pattern) => wildcardMatch(update.name, pattern)))
    return "Excluded by name";
  const selectedSeverities = effectiveSeverities(profile, selection);
  if (
    selectedSeverities &&
    !selectedSeverities.some((severity) => severity.toLowerCase() === update.severity.toLowerCase())
  )
    return profile.mode === "critical" && !selection.includeSecuritySeverities
      ? "Outside critical-only scope"
      : "Outside selected severities";
  if (
    selection.includeUpdateTypes &&
    (!update.updateType || !selection.includeUpdateTypes.includes(update.updateType))
  )
    return "Outside selected update types";
  if (
    selection.includeUpdateSources &&
    (!update.updateSource || !selection.includeUpdateSources.includes(update.updateSource))
  )
    return "Outside selected update sources";
  if (
    selection.requireCatalogApproval &&
    !(update.browser === "chrome" && profile.chromeLatestScriptApproved === true) &&
    update.approval.toLowerCase() !== "approved"
  )
    return "Catalog approval required";
  if (
    selection.installDelayDays > 0 &&
    (!Number.isFinite(time(update.releaseDate)) ||
      now - time(update.releaseDate) < selection.installDelayDays * 86400000)
  )
    return "Release delay not satisfied";
  return undefined;
}
export function versionAtLeast(actual: string, target: string): boolean {
  if (!/^\d+(\.\d+){1,5}$/.test(actual) || !/^\d+(\.\d+){1,5}$/.test(target)) return false;
  const a = actual.split(".").map(Number),
    b = target.split(".").map(Number);
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) > (b[i] ?? 0);
  }
  return true;
}
export function browserVerified(browser: Browser, output: string, targets: Update[]): boolean {
  if (/per-user.*(?:found|install)|pending reboot detected|skipping.*update/i.test(output))
    return false;
  const regex =
    browser === "chrome"
      ? /^Installed Chrome version:\s*([\d.]+)\s*$/gm
      : /^Installed Edge version after MSI attempt:\s*([\d.]+)\s*$/gm;
  const versions = [...output.matchAll(regex)].map((m) => m[1]!);
  return (
    versions.length > 0 && targets.every((t) => versions.every((v) => versionAtLeast(v, t.version)))
  );
}
export function outputText(rows: unknown[]): string {
  return rows
    .map((row) => {
      if (!row || typeof row !== "object") return "";
      const v = row as Record<string, unknown>;
      return [v.description, v.output, v.stdout].filter((x) => typeof x === "string").join("\n");
    })
    .join("\n");
}

/** Fixed review guidance only. Untrusted output must never authorize a retry. */
export function nativeFailureHint(output: string, rows: unknown[]): string | undefined {
  const servicingError = rows.some((row) => {
    if (!row || typeof row !== "object") return false;
    const code = (row as Record<string, unknown>).exit_code;
    if (typeof code !== "number" && typeof code !== "string") return false;
    // Windows HRESULTs can arrive as hexadecimal, unsigned or signed 32-bit values.
    return [0x800f081f, 0x800f081f - 2 ** 32].includes(Number(code));
  });
  if (servicingError || /\b0x800f081f\b/i.test(output))
    return "Action1 reported 0x800F081F. Check the installed Windows build and servicing logs before retrying.";
  if (/\bnot applicable\b/i.test(output))
    return "Installer reported 'not applicable'. Check the installed Windows build and update applicability against fresh Action1 inventory.";
  if (
    /\b(?:exceeded|exceeding|terminated)\b.{0,80}\bmaximum (?:allowed |execution )?time\b/i.test(
      output,
    ) ||
    /\bmaximum (?:allowed |execution )?time\b.{0,80}\b(?:exceeded|reached|expired)\b/i.test(
      output,
    ) ||
    /\b(?:not (?:been )?completed|did not complete|failed to complete)\b.{0,120}\bwithin \d+ minutes?\b/i.test(
      output,
    )
  )
    return "Execution time limit reported. Check the Action1 execution window and confirm installer status before retrying.";
  return undefined;
}

export function summaryConflict(value: unknown, detailedCount: number): boolean {
  if (value === undefined || value === null) return false;
  const counts =
    typeof value === "object"
      ? [(value as Record<string, unknown>).critical, (value as Record<string, unknown>).other]
      : [value];
  if (
    counts.some(
      (v) =>
        !(typeof v === "number" || (typeof v === "string" && /^\d+$/.test(v))) ||
        !Number.isSafeInteger(Number(v)) ||
        Number(v) < 0,
    )
  )
    return true;
  return counts.reduce<number>((total, v) => total + Number(v), 0) !== detailedCount;
}

export function isWorkstation(row: Record<string, unknown>): boolean {
  const os = String(row.os ?? row.OS ?? row.operating_system ?? "");
  return /Windows (?:10|11)\b/i.test(os) && !/Server/i.test(os);
}
