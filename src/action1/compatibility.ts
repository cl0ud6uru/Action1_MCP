import { isDeepStrictEqual } from "node:util";
import { Action1Error } from "../errors.js";
import { scoped, verifyOrganization } from "./readPage.js";

export type ReadApiVersion = "3.0" | "4.0" | "auto";
type Row = Record<string, unknown>;

export function v4BaseUrl(baseUrl: string): string {
  const url = new URL(baseUrl);
  if (
    !/\/api\/3\.0\/?$/.test(url.pathname) ||
    url.search ||
    url.hash ||
    url.username ||
    url.password
  )
    throw new Action1Error(
      "ACTION1_CONFIG_ERROR",
      "Set ACTION1_BASE_URL to a URL ending in /api/3.0 for OAuth and set ACTION1_READ_API_VERSION for reads.",
    );
  url.pathname = url.pathname.replace(/3\.0\/?$/, "4.0");
  return url.href;
}

function invalid(): never {
  throw new Action1Error("ACTION1_API_ERROR", "Invalid or conflicting Action1 read evidence");
}

function object(value: unknown): Row {
  if (!value || typeof value !== "object" || Array.isArray(value)) invalid();
  return value as Row;
}

/** The authenticated enterprise probe is the only source for automatic version selection. */
export function enterpriseVersion(payload: unknown): "3.0" | "4.0" {
  const row = object(payload);
  if (
    row.error != null ||
    row.ok === false ||
    row.success === false ||
    (row.type != null && row.type !== "Enterprise")
  )
    invalid();
  if (row.etp_enabled === "yes") return "4.0";
  if (row.etp_enabled === "no") return "3.0";
  if (
    row.etp_enabled == null &&
    row.type === "Enterprise" &&
    typeof row.id === "string" &&
    row.id.trim()
  )
    return "3.0";
  throw new Action1Error("ACTION1_API_ERROR", "Unable to determine the Action1 read API version");
}

/** Project only fields understood by the reader. Never let a nested field override disagreeing evidence. */
function merge(row: Row, source: Row, fields: string[]): void {
  for (const key of fields) {
    if (!(key in source)) continue;
    if (key in row && !isDeepStrictEqual(row[key], source[key])) invalid();
    row[key] = source[key];
  }
}

function configuration(row: Row): Row {
  if (!("configuration" in row)) return {};
  const nested = object(row.configuration);
  if ("id" in nested && (typeof nested.id !== "string" || !nested.id || nested.id !== row.id))
    invalid();
  return nested;
}

export function normalizeReadVersion(
  value: unknown,
  packageId?: string,
  organizationId?: string,
): Row {
  const version = { ...object(value) };
  const config = configuration(version);
  if (packageId && "package_id" in config && config.package_id !== packageId) invalid();
  if (packageId && "package_id" in version && version.package_id !== packageId) invalid();
  if (organizationId) {
    for (const source of [version, config]) {
      const scope =
        source.organization_id === "all" ? { ...source, organization_id: null } : source;
      try {
        verifyOrganization(scoped.parse(scope), organizationId);
      } catch {
        invalid();
      }
    }
  }
  merge(version, config, [
    "version",
    "release_date",
    "success_exit_codes",
    "reboot_exit_codes",
    "os",
    "minimum_required_agent_version",
    "additional_actions",
    "allow_x86_x64_on_arm",
    "install_type",
    "app_name_match",
    "uninstall_app_name_match",
    "notes",
    "file_name",
    "silent_install_switches",
    "silent_uninstall_switches",
  ]);
  if ("eula" in version) merge(version, object(version.eula), ["EULA_text", "EULA_accepted"]);
  // The public normalizer also accepts wire rows directly. Project once, even if invoked again.
  delete version.configuration;
  delete version.eula;
  if (version.version != null && typeof version.version !== "string") invalid();
  if (version.release_date != null && typeof version.release_date !== "string") invalid();
  if (version.security_severity === "None") version.security_severity = "Unspecified";
  if (typeof version.allow_x86_x64_on_arm === "boolean")
    version.allow_x86_x64_on_arm = version.allow_x86_x64_on_arm ? "yes" : "no";
  return version;
}

function packageRow(row: Row, organizationId: string): Row {
  if (row.versions == null) return row;
  if (!Array.isArray(row.versions)) invalid();
  const packageId = typeof row.id === "string" ? row.id : undefined;
  return {
    ...row,
    versions: row.versions.map((version) =>
      normalizeReadVersion(version, packageId, organizationId),
    ),
  };
}

function mapRows(payload: unknown, project: (row: Row) => Row): unknown {
  const convert = (value: unknown) => project(object(value));
  if (Array.isArray(payload)) return payload.map(convert);
  const page = object(payload);
  const collections = ["items", "data", "results", "updates"].filter((key) =>
    Array.isArray(page[key]),
  );
  const key = collections[0];
  if (!key || collections.length !== 1) invalid();
  return { ...page, [key]: (page[key] as unknown[]).map(convert) };
}

const automationRoute = /^\/automations\/(schedules|instances)\/([^/]+)(?:\/([^/]+))?$/;

export function prepareV4Read(route: string, url: URL): void {
  if (automationRoute.exec(route)?.[1] === "schedules")
    url.searchParams.set("fields", "configuration,endpoints,status");
}

/** Translate known resources only. Report cells and arbitrary nested data are never interpreted. */
export function normalizeV4Read(route: string, payload: unknown): unknown {
  const automation = automationRoute.exec(route);
  if (automation) {
    const org = decodeURIComponent(automation[2]!);
    const project = (row: Row) => {
      const result = { ...row };
      const config = configuration(row);
      if ("organization_id" in config && config.organization_id !== org) invalid();
      if ("organization_id" in row && row.organization_id !== org) invalid();
      if (automation[3] && row.id !== decodeURIComponent(automation[3])) invalid();
      merge(result, config, ["name", "actions", "settings", "settings_timezone", "retry_minutes"]);
      if (result.name != null && typeof result.name !== "string") invalid();
      if (result.actions != null && !Array.isArray(result.actions)) invalid();
      if (automation[1] === "schedules" && "status" in row)
        merge(result, object(row.status), ["last_run", "next_run", "last_instance"]);
      return result;
    };
    return automation[3] ? project(object(payload)) : mapRows(payload, project);
  }
  const repository = /^\/software-repository\/([^/]+)\/([^/]+)(?:\/versions\/([^/]+))?$/.exec(
    route,
  );
  if (repository) {
    const org = decodeURIComponent(repository[1]!);
    const packageId = decodeURIComponent(repository[2]!);
    const row = object(payload);
    if (repository[3]) {
      if (row.id !== decodeURIComponent(repository[3])) invalid();
      return normalizeReadVersion(row, packageId, org);
    }
    return packageRow(row, org);
  }
  const updates =
    /^\/updates\/([^/]+)$/.exec(route) ??
    /^\/endpoints\/managed\/([^/]+)\/[^/]+\/missing-updates$/.exec(route);
  if (updates) return mapRows(payload, (row) => packageRow(row, decodeURIComponent(updates[1]!)));
  const search = /^\/search\/([^/]+)$/.exec(route);
  if (search)
    return mapRows(payload, (row) =>
      row.type === "SoftwareRepositoryPackage"
        ? packageRow(row, decodeURIComponent(search[1]!))
        : row,
    );
  return payload;
}
