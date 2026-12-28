import "./style.css";
import {
  actionReadiness,
  applyExclusionCompatibilityDefaults,
  approvalsFor,
  healthLabel,
  LIMITS,
  modeLabel,
  PATCH_ROLES,
  profileReadiness,
  profileTimingSummary,
  rolesFor,
  SECURITY_SEVERITIES,
  UPDATE_SOURCES,
  UPDATE_TYPES,
  profileScopeWarnings,
  profilesReferencing,
  roleCandidates,
  roleFit,
  type Readiness,
  type UpdateSelection,
  scopeSummary,
  slugifyActionId,
  uniqueActionId,
  type ActionHealth,
  type ActionKind,
  type PatchPolicy,
  type PatchProfile,
  type Policy,
  type PolicyEntry,
  type RoleField,
} from "./linkage";

type JsonObject = Record<string, unknown>;
type View =
  | "overview"
  | "scripts"
  | "automations"
  | "exclusions"
  | "patching"
  | "policies"
  | "settings"
  | "revisions";

interface Organization {
  id: string;
  name: string;
  [key: string]: unknown;
}

interface Settings {
  defaultOrganizationId?: string;
  maxRpm?: number;
  logLevel?: string;
  longRateLimitRetry?: boolean;
  approvalMode?: string;
  [key: string]: unknown;
}

interface ConfigResponse {
  revision: number;
  executionPolicy: Policy;
  patchPolicy: PatchPolicy;
  settings: Settings;
  csrf?: string;
  restartRequired?: boolean;
  runtimeSettings?: Settings;
  approvalModeCeiling?: "human" | "agent";
  executionRuntimeEnabled?: boolean;
  capabilities?: { globalExclusions?: boolean; restart?: boolean };
  [key: string]: unknown;
}

interface AppStatus extends JsonObject {
  csrf?: string;
  healthy?: boolean;
  connected?: boolean;
  organizationCount?: number;
  endpointCount?: number;
  [key: string]: unknown;
}

interface Revision {
  id: number | string;
  revision?: number;
  timestamp?: string;
  createdAt?: string;
  actor?: string;
  summary?: string;
  fingerprint?: string;
  updatedAt?: string;
  approvalMode?: "human" | "agent";
  [key: string]: unknown;
}

interface DiscoveredItem extends JsonObject {
  id?: string;
  scriptId?: string;
  automationId?: string;
  name?: string;
  title?: string;
  description?: string;
  organizationId?: string;
  definitionHash?: string;
  hash?: string;
}

interface ScopeData {
  groups: string[];
  endpoints: Array<{ id: string; name: string; status?: string; platform?: string }>;
}

const app = document.querySelector<HTMLDivElement>("#app");
if (!app) throw new Error("Admin app root is missing");
const appRoot: HTMLDivElement = app;

const state: {
  view: View;
  status: AppStatus | null;
  config: ConfigResponse | null;
  organizations: Organization[];
  selectedOrganizationId: string;
  scripts: DiscoveredItem[];
  automations: DiscoveredItem[];
  revisions: Revision[];
  selectedDefinition: { label: string; value: unknown } | null;
  /** Endpoint/group scopes cached per organization, not just the selected one. */
  scopes: Record<string, ScopeData>;
  scopesLoading: Set<string>;
  scopesFailed: Set<string>;
  health: Record<string, ActionHealth>;
  healthCheckedAt: string;
  focusProfileId: string;
  busy: boolean;
  restartRequested: boolean;
  lastSaved: string;
} = {
  view: "overview",
  status: null,
  config: null,
  organizations: [],
  selectedOrganizationId: "",
  scripts: [],
  automations: [],
  revisions: [],
  selectedDefinition: null,
  scopes: {},
  scopesLoading: new Set<string>(),
  scopesFailed: new Set<string>(),
  health: {},
  healthCheckedAt: "",
  focusProfileId: "",
  busy: false,
  restartRequested: false,
  lastSaved: "",
};

function node<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined) el.textContent = text;
  return el;
}

function button(label: string, className = "button secondary"): HTMLButtonElement {
  const el = node("button", className, label);
  el.type = "button";
  return el;
}

function formatDate(value: unknown): string {
  if (typeof value !== "string") return "—";
  const date = new Date(value.replace(/_(\d{2})-(\d{2})-(\d{2})$/, "T$1:$2:$3Z"));
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function pretty(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

function listFromResponse(value: unknown, keys: string[]): DiscoveredItem[] {
  if (Array.isArray(value))
    return value.filter((item): item is DiscoveredItem => !!item && typeof item === "object");
  if (value && typeof value === "object") {
    for (const key of keys) {
      const items = (value as JsonObject)[key];
      if (Array.isArray(items))
        return items.filter((item): item is DiscoveredItem => !!item && typeof item === "object");
    }
  }
  return [];
}

function organizationList(value: unknown): Organization[] {
  return listFromResponse(value, ["organizations", "items"])
    .map((item) => ({
      id: String(item.id ?? item.organizationId ?? ""),
      name: String(
        item.name ?? item.displayName ?? item.title ?? item.id ?? "Unnamed organization",
      ),
      ...item,
    }))
    .filter((item) => item.id);
}

function executionRuntimeEnabled(): boolean {
  return state.config?.executionRuntimeEnabled === true;
}

function compatibleConfig(config: ConfigResponse): ConfigResponse {
  applyExclusionCompatibilityDefaults(config.executionPolicy, config.patchPolicy);
  state.health = {};
  state.healthCheckedAt = "";
  return config;
}

function selectOrganization(id: string): void {
  if (id === state.selectedOrganizationId) return;
  state.selectedOrganizationId = id;
  state.scripts = [];
  state.automations = [];
  state.selectedDefinition = null;
}

async function api<T>(path: string, options: RequestInit = {}): Promise<T> {
  const method = (options.method ?? "GET").toUpperCase();
  const headers = new Headers(options.headers);
  headers.set("Accept", "application/json");
  if (method !== "GET" && method !== "HEAD") {
    headers.set("Content-Type", "application/json");
    const csrf = state.config?.csrf ?? state.status?.csrf;
    if (csrf) headers.set("X-CSRF-Token", csrf);
  }
  const response = await fetch(path, { ...options, headers, credentials: "same-origin" });
  if (response.status === 401) {
    window.location.assign("/admin/login");
    throw new Error("Your admin session has expired.");
  }
  const text = await response.text();
  let body: unknown = undefined;
  if (text) {
    try {
      body = JSON.parse(text);
    } catch {
      body = text;
    }
  }
  if (!response.ok) {
    const message =
      body && typeof body === "object" && "error" in body
        ? String((body as JsonObject).error)
        : `Request failed (${response.status})`;
    throw new Error(message);
  }
  return body as T;
}

function showToast(message: string, tone: "success" | "error" | "info" = "info"): void {
  const existing = document.querySelector(".toast");
  existing?.remove();
  const toast = node("div", `toast ${tone}`, message);
  document.body.append(toast);
  window.setTimeout(() => toast.remove(), 5200);
}

function viewTitle(view: View): [string, string] {
  switch (view) {
    case "scripts":
      return [
        "Action1 scripts",
        "Discover Action1 scripts, see which are already approved, and edit the approvals that pin them.",
      ];
    case "automations":
      return [
        "Action1 automations",
        "Discover Action1 automations, see which are already approved, and edit the approvals that pin them.",
      ];
    case "patching":
      return [
        "Patching",
        "Build patch profiles by choosing an approved action for each role, and see exactly which endpoints the result can reach.",
      ];
    case "exclusions":
      return [
        "Global exclusions",
        "Protect endpoints and groups from every mutation, and block updates across every patch profile.",
      ];
    case "policies":
      return [
        "Advanced (JSON)",
        "The raw execution and patch policy documents. Every field is validated server-side before a revision is written.",
      ];
    case "settings":
      return [
        "Operational settings",
        "Tune safe runtime defaults while keeping deployment credentials outside this console.",
      ];
    case "revisions":
      return [
        "Revision history",
        "Every configuration change is recorded as a restorable, append-only revision.",
      ];
    default:
      return [
        "Admin overview",
        "A clear view of policy health, Action1 connectivity, and changes waiting for a restart.",
      ];
  }
}

function statusTone(value: unknown): string {
  if (value === true || value === "healthy" || value === "connected") return "good";
  if (value === false || value === "error" || value === "disconnected") return "bad";
  return "neutral";
}

function statCard(label: string, value: unknown, detail: string, tone = "neutral"): HTMLElement {
  const card = node("article", `stat-card ${tone}`);
  card.append(
    node("span", "stat-label", label),
    node("strong", "stat-value", String(value ?? "—")),
    node("span", "stat-detail", detail),
  );
  return card;
}

function renderShell(): void {
  const [title, subtitle] = viewTitle(state.view);
  appRoot.replaceChildren();
  const shell = node("div", "shell");
  const sidebar = node("aside", "sidebar");
  const brand = node("div", "brand");
  brand.append(
    node("span", "brand-mark", "A1"),
    node("div", "brand-copy", "Action1 MCP"),
    node("span", "brand-tag", "ADMIN"),
  );
  sidebar.append(brand);
  const nav = node("nav", "nav");
  const navItems: Array<[View, string, string] | { group: string }> = [
    ["overview", "Overview", "⌂"],
    { group: "Action1 resources" },
    ["scripts", "Scripts", "◇"],
    ["automations", "Automations", "↗"],
    { group: "Policy" },
    ["exclusions", "Global exclusions", "⊘"],
    ["patching", "Patching", "◈"],
    ["policies", "Advanced (JSON)", "{ }"],
    ["settings", "Settings", "⚙"],
    ["revisions", "Revisions", "◷"],
  ];
  for (const entry of navItems) {
    if ("group" in entry) {
      nav.append(node("div", "nav-group", entry.group));
      continue;
    }
    const [view, label, icon] = entry;
    const item = button("", "nav-item child");
    item.setAttribute("aria-current", state.view === view ? "page" : "false");
    item.append(node("span", "nav-icon", icon), node("span", undefined, label));
    item.addEventListener("click", () => {
      state.view = view;
      state.selectedDefinition = null;
      state.focusProfileId = "";
      render();
    });
    nav.append(item);
  }
  sidebar.append(nav);
  const sidebarFooter = node("div", "sidebar-footer");
  sidebarFooter.append(node("span", "live-dot"), node("span", undefined, "Local admin session"));
  const logout = node("form");
  logout.method = "post";
  logout.action = "/admin/logout";
  const logoutButton = button("Sign out", "logout-button");
  logoutButton.type = "submit";
  const csrf = document.createElement("input");
  csrf.type = "hidden";
  csrf.name = "csrf";
  csrf.value = state.config?.csrf ?? state.status?.csrf ?? "";
  logout.append(csrf, logoutButton);
  sidebarFooter.append(logout);
  sidebar.append(sidebarFooter);

  const main = node("main", "main");
  const topbar = node("header", "topbar");
  const heading = node("div", "heading");
  heading.append(
    node("div", "eyebrow", "ACTION1 CONTROL PLANE"),
    node("h1", undefined, title),
    node("p", "subtitle", subtitle),
  );
  const actions = node("div", "top-actions");
  const refresh = button("Refresh", "button secondary");
  refresh.addEventListener("click", () => void refreshData());
  actions.append(refresh);
  topbar.append(heading, actions);
  main.append(topbar);
  if (state.config?.restartRequired) {
    main.append(
      node(
        "div",
        "restart-banner",
        "Operational settings were saved and require an MCP server restart. Use Restart MCP server in Settings when no work is active.",
      ),
    );
  }
  if (state.restartRequested) {
    main.append(
      node(
        "div",
        "restart-banner",
        "Restart requested. The connection will briefly close while the service supervisor starts MCP again.",
      ),
    );
  }
  if (state.config && state.lastSaved) {
    const saved = node(
      "div",
      "saved-banner",
      `Saved ${state.lastSaved} · revision ${state.config.revision}`,
    );
    main.append(saved);
  }
  const content = node("section", "content");
  main.append(content);
  shell.append(sidebar, main);
  appRoot.append(shell);
  try {
    if (state.busy) content.append(node("div", "loading", "Loading admin data…"));
    else if (state.view === "overview") renderOverview(content);
    else if (state.view === "scripts") renderActions(content, "script");
    else if (state.view === "automations") renderActions(content, "automation");
    else if (state.view === "exclusions") renderGlobalExclusions(content);
    else if (state.view === "patching") renderPatching(content);
    else if (state.view === "policies") renderPolicies(content);
    else if (state.view === "settings") renderSettings(content);
    else renderRevisions(content);
  } catch (error) {
    console.error("Admin view render failed", error);
    const failure = node("article", "panel");
    failure.append(
      node("div", "panel-heading", "This view could not be displayed"),
      node(
        "p",
        "warning-list",
        "The server and Admin UI may be on different versions. Refresh after the deployment finishes; if this continues, inspect the browser console and server logs.",
      ),
    );
    content.replaceChildren(failure);
  }
}

function renderOverview(parent: HTMLElement): void {
  const status = state.status ?? {};
  const config = state.config;
  const actions = config?.executionPolicy.actions ?? [];
  const profiles = config?.patchPolicy.profiles ?? [];
  const connected = status.connected ?? status.healthy;
  const stats = node("div", "stats-grid");
  stats.append(
    statCard(
      "Action1 connection",
      connected === undefined ? "Unknown" : connected ? "Connected" : "Offline",
      connected ? "API credentials accepted" : "Check API settings",
      statusTone(connected),
    ),
    statCard(
      "Approved actions",
      actions.length,
      `${actions.filter((entry) => entry.kind === "script").length} scripts · ${actions.filter((entry) => entry.kind === "automation").length} automations`,
    ),
    statCard(
      "Patch profiles",
      profiles.length,
      config?.patchPolicy.enabled ? "Patch policy enabled" : "Patch policy disabled",
      config?.patchPolicy.enabled ? "good" : "neutral",
    ),
    statCard(
      "Current revision",
      config?.revision ?? "—",
      state.lastSaved ? `Saved ${state.lastSaved}` : "No changes in this session",
    ),
  );
  parent.append(stats);

  const grid = node("div", "overview-grid");
  const health = node("article", "panel");
  health.append(node("div", "panel-heading", "System posture"));
  const posture = node("div", "posture-list");
  const values: Array<[string, unknown, string]> = [
    [
      "Execution runtime",
      config?.executionRuntimeEnabled === undefined
        ? "Unknown (restart to synchronize UI and server)"
        : config.executionRuntimeEnabled
          ? "Enabled"
          : "Disabled (ACTION1_EXECUTION_ENABLED was not true at startup)",
      config?.executionRuntimeEnabled === undefined
        ? "neutral"
        : config.executionRuntimeEnabled
          ? "good"
          : "warning",
    ],
    [
      "Execution policy",
      config?.executionPolicy.enabled ? "Enabled" : "Disabled",
      config?.executionPolicy.enabled ? "good" : "neutral",
    ],
    [
      "Approval mode",
      config?.runtimeSettings?.approvalMode ?? config?.settings.approvalMode ?? "human",
      (config?.runtimeSettings?.approvalMode ?? config?.settings.approvalMode) === "agent"
        ? "warning"
        : "good",
    ],
    [
      "API rate limit",
      config?.settings.maxRpm ? `${config.settings.maxRpm} RPM` : "Default",
      "neutral",
    ],
    [
      "Default organization",
      config?.settings.defaultOrganizationId
        ? organizationName(config.settings.defaultOrganizationId)
        : "Not set",
      "neutral",
    ],
  ];
  for (const [label, value, tone] of values) {
    const row = node("div", "posture-row");
    row.append(node("span", undefined, label), node("span", `pill ${tone}`, String(value)));
    posture.append(row);
  }
  health.append(posture);
  if (config?.executionPolicy.enabled && config.executionRuntimeEnabled === false)
    health.append(
      helpText(
        "The managed execution policy is enabled, but this process cannot execute it. Start the execution-enabled stack or set ACTION1_EXECUTION_ENABLED=true with its required policy and state paths, then recreate the service.",
      ),
    );
  if (config && config.executionRuntimeEnabled === undefined)
    health.append(
      helpText(
        "This running server does not report runtime capability yet. Restart it after the current build completes before trusting this status.",
      ),
    );
  const next = node("article", "panel");
  next.append(node("div", "panel-heading", "Quick actions"));
  const links = node("div", "quick-links");
  const linksData: Array<[View, string, string]> = [
    ["scripts", "Browse scripts", "Find Action1 scripts and see what is approved"],
    ["patching", "Configure patching", "Build patch profiles from approved actions"],
    ["revisions", "Review history", "Inspect or restore a revision"],
  ];
  for (const [view, label, description] of linksData) {
    const link = button("", "quick-link");
    link.append(
      node("strong", undefined, label),
      node("span", undefined, description),
      node("span", "arrow", "→"),
    );
    link.addEventListener("click", () => {
      state.view = view;
      render();
    });
    links.append(link);
  }
  next.append(links);
  grid.append(health, next);

  const notice = node("article", "callout");
  notice.append(
    node("span", "callout-icon", "i"),
    node(
      "div",
      undefined,
      "Secrets, listener settings, and the deployment approval ceiling remain environment-controlled. This console manages reviewed policy data only.",
    ),
  );
  parent.append(grid, notice);
}

function selectControl(
  label: string,
  options: Array<[string, string]>,
  value: string,
  onChange: (value: string) => void,
): HTMLElement {
  const wrap = node("label", "field");
  wrap.append(node("span", "field-label", label));
  const select = document.createElement("select");
  for (const [optionValue, text] of options) {
    const option = new Option(text, optionValue, false, optionValue === value);
    select.append(option);
  }
  select.addEventListener("change", () => onChange(select.value));
  wrap.append(select);
  return wrap;
}

function organizationName(id: string): string {
  return state.organizations.find((org) => org.id === id)?.name ?? id;
}

/** The Action1 console display name, resolved from a health check or the catalog. */
function action1NameFor(action: PolicyEntry): string {
  const checked = state.health[action.id]?.sourceName;
  if (checked) return checked;
  if (state.selectedOrganizationId === action.organizationId) {
    const pool = action.kind === "script" ? state.scripts : state.automations;
    const match = pool.find((item) => discoveredId(item) === action.sourceId);
    if (match) return String(match.name ?? match.title ?? "—");
  }
  return "—";
}

function discoveredId(item: DiscoveredItem): string {
  return String(item.id ?? item.scriptId ?? item.automationId ?? "");
}

function kindLabel(kind: ActionKind): string {
  return kind === "script" ? "Action1 script" : "Action1 automation";
}

function helpText(text: string): HTMLElement {
  return node("p", "help-text", text);
}

function detailRow(label: string, value: string, tone?: string): HTMLElement {
  const row = node("div", "detail-row");
  row.append(node("dt", undefined, label), node("dd", tone ? `mono pill ${tone}` : "mono", value));
  return row;
}

function statusLight(readiness: Readiness): HTMLElement {
  const light = node("span", `light ${readiness.tone}`);
  light.title = `${readiness.label} — ${readiness.detail}`;
  light.setAttribute("role", "img");
  light.setAttribute("aria-label", `${readiness.label}. ${readiness.detail}`);
  return light;
}

function renderActions(parent: HTMLElement, kind: ActionKind): void {
  const controls = node("div", "action-toolbar");
  const orgOptions: Array<[string, string]> = [
    ["", "Select an organization"],
    ...state.organizations.map((org): [string, string] => [org.id, org.name]),
  ];
  controls.append(
    selectControl("Organization", orgOptions, state.selectedOrganizationId, (value) => {
      selectOrganization(value);
      void discover();
    }),
  );
  const refresh = button("Refresh catalog", "button accent");
  refresh.disabled = !state.selectedOrganizationId;
  refresh.addEventListener("click", () => void discover(true));
  controls.append(refresh);
  parent.append(controls);
  renderExecutionControls(parent);
  renderOrphanStrip(parent, kind);

  parent.append(
    renderCatalog(
      kind === "script" ? "Scripts" : "Automations",
      kind,
      kind === "script" ? state.scripts : state.automations,
    ),
  );
  const definitionPanel = node("article", "panel definition-panel");
  const heading = node("div", "panel-heading");
  heading.append(
    node("span", undefined, "Resolved definition"),
    node("span", "muted", state.selectedDefinition?.label ?? "Select an item above"),
  );
  definitionPanel.append(heading);
  if (state.selectedDefinition) {
    const pre = node("pre", "definition-viewer", pretty(state.selectedDefinition.value));
    definitionPanel.append(pre);
  } else {
    definitionPanel.append(
      node(
        "div",
        "empty",
        "Choose View definition on a catalog item to inspect the server-resolved snapshot.",
      ),
    );
  }
  parent.append(definitionPanel);
}

function renderCatalog(title: string, kind: ActionKind, items: DiscoveredItem[]): HTMLElement {
  const panel = node("article", "panel catalog-panel wide");
  const head = node("div", "panel-heading");
  head.append(node("span", undefined, title), node("span", "count", String(items.length)));
  panel.append(head);
  if (!state.selectedOrganizationId) {
    panel.append(node("div", "empty", "Select an organization to discover resources."));
    return panel;
  }
  if (items.length === 0) {
    panel.append(node("div", "empty", `No ${title.toLowerCase()} returned for this organization.`));
    return panel;
  }
  const policyEnabled = state.config?.executionPolicy.enabled ?? false;
  const list = node("div", "catalog-list");
  for (const item of items) {
    const id = discoveredId(item);
    const approvals = state.config
      ? approvalsFor(state.config.executionPolicy.actions, kind, id, state.selectedOrganizationId)
      : [];
    const row = node("div", "catalog-item");
    const info = node("div", "catalog-info");
    const nameRow = node("div", "catalog-name");
    nameRow.append(node("strong", undefined, String(item.name ?? item.title ?? id)));
    nameRow.append(
      approvals.length === 0
        ? node("span", "pill neutral", "Not approved")
        : node(
            "span",
            "pill good",
            approvals.length === 1 ? "Approved" : `Approved (${approvals.length})`,
          ),
    );
    info.append(nameRow, node("span", "muted", String(item.description ?? id)));
    for (const approval of approvals) {
      const line = node("div", "approval-line");
      const label = node("div", "approval-label");
      label.append(
        statusLight(
          actionReadiness(
            approval,
            policyEnabled,
            state.health[approval.id],
            executionRuntimeEnabled(),
          ),
        ),
        node("span", "approval-name", approval.name),
        node("span", "muted", scopeSummary(approval)),
        node("span", "mono tiny-id", approval.id),
      );
      line.append(label, cogButton(approval));
      info.append(line);
    }
    const actions = node("div", "item-actions");
    const view = button("View definition", "button tiny");
    view.addEventListener("click", () => void loadDefinition(kind, id, String(item.name ?? id)));
    const use = button(
      approvals.length ? "Add another scoped approval" : "Add to policy",
      "button tiny outline",
    );
    use.addEventListener("click", () => void addDiscoveredAction(kind, item, id, approvals));
    actions.append(view, use);
    row.append(info, actions);
    list.append(row);
  }
  panel.append(list);
  return panel;
}

async function loadDefinition(kind: ActionKind, sourceId: string, label: string): Promise<void> {
  const organizationId = state.selectedOrganizationId;
  if (!organizationId) return;
  const pending = { label: "Loading…", value: {} };
  try {
    state.selectedDefinition = pending;
    render();
    const value = await api<unknown>(
      `/admin/api/definitions/${encodeURIComponent(kind)}/${encodeURIComponent(organizationId)}/${encodeURIComponent(sourceId)}`,
    );
    if (state.selectedDefinition !== pending) return;
    state.selectedDefinition = { label, value };
    render();
  } catch (error) {
    if (state.selectedDefinition !== pending) return;
    state.selectedDefinition = null;
    render();
    showToast(error instanceof Error ? error.message : "Unable to load definition", "error");
  }
}

async function addDiscoveredAction(
  kind: ActionKind,
  item: DiscoveredItem,
  sourceId: string,
  approvals: PolicyEntry[],
): Promise<void> {
  const organizationId = state.selectedOrganizationId;
  const config = state.config;
  if (!config || !organizationId) return;
  // An existing approval is not an error: scopes may deliberately differ. Warn,
  // name what already exists, and only continue when the administrator confirms.
  if (approvals.length) {
    const existing = approvals
      .map((entry) => `  • ${entry.name} — ${scopeSummary(entry)}`)
      .join("\n");
    const confirmed = window.confirm(
      `This Action1 ${kind} already has ${approvals.length === 1 ? "an approval" : `${approvals.length} approvals`}:\n\n${existing}\n\nContinuing adds a separate approval with its own scope and limits. Edit the existing approval instead if you only meant to change its scope.\n\nAdd another approval?`,
    );
    if (!confirmed) return;
  }
  const name = String(item.name ?? item.title ?? sourceId);
  let hash: string;
  try {
    const definition = await api<JsonObject>(
      `/admin/api/definitions/${encodeURIComponent(kind)}/${encodeURIComponent(organizationId)}/${encodeURIComponent(sourceId)}?refresh=1`,
    );
    if (organizationId !== state.selectedOrganizationId || config !== state.config) return;
    hash = String(definition.definitionHash ?? "");
    state.selectedDefinition = { label: name, value: definition };
  } catch (error) {
    showToast(error instanceof Error ? error.message : "Unable to inspect definition", "error");
    return;
  }
  if (!/^[a-f0-9]{64}$/.test(hash)) {
    showToast("Action1 did not return a valid definition hash.", "error");
    return;
  }
  // A slug collision is only an identifier problem; suffix it rather than refuse.
  const id = uniqueActionId(
    slugifyActionId(name, kind, sourceId),
    state.config.executionPolicy.actions.map((entry) => entry.id),
  );
  state.config.executionPolicy.actions.push({
    id,
    name,
    kind,
    sourceId,
    organizationId,
    definitionHash: hash,
    allowedEndpointIds: [],
    allowedGroupNames: [],
    maxEndpoints: 5,
    executionWindowMinutes: 30,
    parameters: {},
  });
  showToast(`${name} added as a draft. Add an endpoint or group before saving.`, "success");
  render();
  openApprovalEditor(id);
}

function textareaField(
  label: string,
  value: string,
  className = "json-editor",
): { wrap: HTMLElement; input: HTMLTextAreaElement } {
  const wrap = node("label", "field");
  wrap.append(node("span", "field-label", label));
  const input = document.createElement("textarea");
  input.className = className;
  input.value = value;
  input.spellcheck = false;
  wrap.append(input);
  return { wrap, input };
}

function checkboxField(label: string, checked: boolean, onChange: (value: boolean) => void) {
  const wrap = document.createElement("label");
  wrap.className = "check-field";
  const input = document.createElement("input");
  input.type = "checkbox";
  input.checked = checked;
  input.addEventListener("change", () => onChange(input.checked));
  wrap.append(input, node("span", undefined, label));
  return wrap;
}

function compactInput(
  label: string,
  value: string,
  onChange: (value: string) => void,
  type = "text",
  bounds?: { min: number; max: number },
  help?: string,
): HTMLElement {
  const field = inputField(label, value, type);
  if (bounds) {
    field.input.min = String(bounds.min);
    field.input.max = String(bounds.max);
  }
  field.input.addEventListener("input", () => onChange(field.input.value));
  if (help)
    field.wrap.append(helpText(bounds ? `${help} Allowed: ${bounds.min}–${bounds.max}.` : help));
  return field.wrap;
}

function listEditor(
  label: string,
  values: string[],
  onChange: (values: string[]) => void,
  help?: string,
  readOnly = false,
): HTMLElement {
  const field = textareaField(label, values.join("\n"), "list-editor");
  field.input.readOnly = readOnly;
  field.input.disabled = readOnly;
  if (!readOnly)
    field.input.addEventListener("input", () =>
      onChange(
        field.input.value
          .split(/\r?\n/)
          .map((value) => value.trim())
          .filter(Boolean),
      ),
    );
  if (help) field.wrap.append(helpText(help));
  return field.wrap;
}

/**
 * Two-pane picker: everything still available on the left, everything chosen on
 * the right. A selected item leaves the available list so the two panes always
 * read as "can pick" and "picked", and one mis-click can no longer wipe the set
 * the way a native multi-select does.
 */
function dualList(
  label: string,
  options: Array<{ value: string; label: string }>,
  selected: string[],
  onChange: (values: string[]) => void,
  help?: string,
  labels: { available: string; chosen: string } = {
    available: "Available groups",
    chosen: "Allowed groups",
  },
): HTMLElement {
  const wrap = node("div", "field dual-list");
  wrap.append(node("span", "field-label", label));
  if (help) wrap.append(helpText(help));
  const grid = node("div", "dual-grid");
  wrap.append(grid);

  // Options the policy references but Action1 no longer returns must stay visible
  // and removable, so the chosen pane is built from the stored values.
  const labelFor = new Map(options.map((option) => [option.value, option.label] as const));
  let chosen = options.filter((option) => selected.includes(option.value)).map((o) => o.value);
  for (const value of selected) if (!labelFor.has(value)) chosen.push(value);

  const commit = (next: string[]): void => {
    chosen = next;
    onChange([...chosen]);
    draw();
  };

  const pane = (
    title: string,
    values: string[],
    empty: string,
    move: (value: string) => void,
    bulk: { label: string; run: () => void },
    tone: "available" | "chosen",
  ): HTMLElement => {
    const panel = node("div", `dual-pane ${tone}`);
    const head = node("div", "dual-head");
    head.append(node("span", undefined, title), node("span", "count", String(values.length)));
    panel.append(head);
    const items = node("div", "dual-items");
    if (values.length === 0) items.append(node("div", "dual-empty", empty));
    for (const value of values) {
      const row = button("", "dual-item");
      row.append(
        node("span", "dual-mark", tone === "available" ? "+" : "−"),
        node("span", "dual-text", labelFor.get(value) ?? value),
      );
      row.title =
        tone === "available"
          ? `Allow ${labelFor.get(value) ?? value}`
          : `Remove ${labelFor.get(value) ?? value}`;
      row.addEventListener("click", () => move(value));
      items.append(row);
    }
    panel.append(items);
    const action = button(bulk.label, "button tiny outline");
    action.disabled = values.length === 0;
    action.addEventListener("click", bulk.run);
    panel.append(action);
    return panel;
  };

  function draw(): void {
    const available = options.filter((option) => !chosen.includes(option.value));
    grid.replaceChildren(
      pane(
        labels.available,
        available.map((option) => option.value),
        options.length
          ? "Everything is already allowed."
          : "No groups were returned for this organization.",
        (value) => commit([...chosen, value]),
        {
          label: "Allow all",
          run: () => commit([...chosen, ...available.map((option) => option.value)]),
        },
        "available",
      ),
      pane(
        labels.chosen,
        chosen,
        "Nothing selected yet.",
        (value) => commit(chosen.filter((entry) => entry !== value)),
        { label: "Remove all", run: () => commit([]) },
        "chosen",
      ),
    );
  }
  draw();
  return wrap;
}

function savePolicies(): void {
  if (!state.config) return;
  void saveConfig(
    pretty(state.config.executionPolicy),
    pretty(state.config.patchPolicy),
    state.config.settings,
  );
}

function scopeNotice(organizationId: string): HTMLElement {
  const notice = node("div", "scope-notice");
  notice.append(
    node(
      "span",
      undefined,
      `The endpoint list for ${organizationName(organizationId)} could not be loaded, so you are editing raw comma-separated values.`,
    ),
  );
  const load = button("Retry", "button tiny outline");
  load.addEventListener("click", () => {
    delete state.scopes[organizationId];
    state.scopesFailed.delete(organizationId);
    render();
  });
  notice.append(load);
  return notice;
}

function scopesFor(organizationId: string): ScopeData | null {
  return state.scopes[organizationId] ?? null;
}

/**
 * Loads the endpoint list for an organization on demand, so a picker is never
 * reduced to raw ID entry just because a different organization is selected on
 * the resources pages. Cached per organization and guarded against repeats,
 * since render is called often and the Action1 rate budget is small.
 */
async function ensureScopes(organizationId: string, done: () => void): Promise<void> {
  if (
    !organizationId ||
    state.scopes[organizationId] ||
    state.scopesLoading.has(organizationId) ||
    state.scopesFailed.has(organizationId)
  )
    return;
  state.scopesLoading.add(organizationId);
  try {
    state.scopes[organizationId] = await api<ScopeData>(
      `/admin/api/scopes?organizationId=${encodeURIComponent(organizationId)}`,
    );
  } catch (error) {
    state.scopesFailed.add(organizationId);
    showToast(error instanceof Error ? error.message : "Unable to load the endpoint list", "error");
  } finally {
    state.scopesLoading.delete(organizationId);
    done();
  }
}

/** Placeholder shown while an organization's endpoint list is being fetched. */
function scopeLoading(organizationId: string): HTMLElement {
  return node(
    "div",
    "scope-notice",
    `Loading the endpoint list for ${organizationName(organizationId)}…`,
  );
}

function groupField(
  label: string,
  organizationId: string,
  selected: string[],
  onChange: (values: string[]) => void,
  help?: string,
): HTMLElement {
  const scope = scopesFor(organizationId);
  if (scope)
    return dualList(
      label,
      scope.groups.map((group) => ({ value: group, label: group })),
      selected,
      onChange,
      help,
    );
  if (state.scopesLoading.has(organizationId)) return node("div", "field");
  return compactInput(`${label} (comma separated)`, selected.join(", "), (value) =>
    onChange(splitList(value)),
  );
}

function splitList(value: string): string[] {
  return value
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

function renderGlobalExclusions(parent: HTMLElement): void {
  if (!state.config) {
    parent.append(node("div", "empty", "Configuration is unavailable."));
    return;
  }
  const execution = state.config.executionPolicy;
  const patch = state.config.patchPolicy;
  const supported = state.config.capabilities?.globalExclusions === true;
  if (!supported)
    parent.append(
      node(
        "div",
        "restart-banner",
        "The Admin UI is newer than the running server. Restart the MCP service to load the global-exclusions schema before editing or saving this page.",
      ),
    );
  const updatePanel = node("article", "panel");
  updatePanel.append(node("div", "panel-heading", "Blocked updates"));
  updatePanel.append(
    helpText(
      "These exclusions apply to every patch profile and are rechecked against fresh update evidence immediately before dispatch. Profiles may add exclusions but cannot remove these.",
    ),
  );
  if (
    !patch.globalUpdateExclusions.excludeNames.length &&
    !patch.globalUpdateExclusions.excludePackageIds.length
  )
    updatePanel.append(
      node(
        "div",
        "warning-list",
        "No updates are globally excluded. VMware Tools and PDF-XChange are configurable here and are not protected by special code-level rules.",
      ),
    );
  const updateGrid = node("div", "form-grid");
  updateGrid.append(
    listEditor(
      "Globally excluded update names (one per line)",
      patch.globalUpdateExclusions.excludeNames,
      (values) => {
        patch.globalUpdateExclusions.excludeNames = values;
      },
      "Matched case-insensitively against update names. * is a wildcard.",
    ),
    listEditor(
      "Globally excluded package IDs (one per line)",
      patch.globalUpdateExclusions.excludePackageIds,
      (values) => {
        patch.globalUpdateExclusions.excludePackageIds = values;
      },
      "Exact Action1 package IDs that no patch profile may install.",
    ),
  );
  updatePanel.append(updateGrid);
  parent.append(updatePanel);

  const targetPanel = node("article", "panel catalog-panel wide");
  targetPanel.append(node("div", "panel-heading", "Protected targets"));
  targetPanel.append(
    helpText(
      "Protected endpoints remain visible to read-only reporting, but every script, automation, patch, diagnostic, and reboot mutation is refused. Group membership is fetched fresh and failures are handled closed.",
    ),
  );
  const organizationIds = [
    ...new Set([
      ...state.organizations.map((organization) => organization.id),
      ...execution.globalTargetExclusions.map((entry) => entry.organizationId),
    ]),
  ];
  if (!organizationIds.length)
    targetPanel.append(node("div", "empty", "No Action1 organizations are available."));
  const selectedOrganizationId = organizationIds.includes(state.selectedOrganizationId)
    ? state.selectedOrganizationId
    : (organizationIds[0] ?? "");
  if (selectedOrganizationId)
    targetPanel.append(
      selectControl(
        "Organization",
        organizationIds.map((id) => [id, organizationName(id)]),
        selectedOrganizationId,
        (value) => {
          selectOrganization(value);
          render();
        },
      ),
    );
  for (const organizationId of selectedOrganizationId ? [selectedOrganizationId] : []) {
    let exclusion = execution.globalTargetExclusions.find(
      (entry) => entry.organizationId === organizationId,
    );
    const values = () =>
      exclusion ?? { organizationId, endpointIds: [] as string[], groupNames: [] as string[] };
    const commit = (field: "endpointIds" | "groupNames", selected: string[]): void => {
      const next = { ...values(), [field]: selected };
      execution.globalTargetExclusions = execution.globalTargetExclusions.filter(
        (entry) => entry.organizationId !== organizationId,
      );
      if (next.endpointIds.length || next.groupNames.length) {
        execution.globalTargetExclusions.push(next);
        exclusion = next;
      } else exclusion = undefined;
    };
    const section = node("section", "scope-block");
    section.append(node("div", "subheading", organizationName(organizationId)));
    const scope = scopesFor(organizationId);
    if (scope) {
      section.append(
        dualList(
          "Protected groups",
          scope.groups.map((group) => ({ value: group, label: group })),
          values().groupNames,
          (selected) => commit("groupNames", selected),
          "Any current or future endpoint in one of these native Action1 groups is protected.",
          { available: "Available groups", chosen: "Protected groups" },
        ),
        dualList(
          "Protected endpoints",
          scope.endpoints.map((endpoint) => ({
            value: endpoint.id,
            label: `${endpoint.name || endpoint.id}${endpoint.status ? ` · ${endpoint.status}` : ""}`,
          })),
          values().endpointIds,
          (selected) => commit("endpointIds", selected),
          "Endpoint IDs remain protected even if names or group membership change.",
          { available: "Available endpoints", chosen: "Protected endpoints" },
        ),
      );
    } else {
      if (!state.scopesLoading.has(organizationId)) void ensureScopes(organizationId, render);
      section.append(
        state.scopesLoading.has(organizationId)
          ? scopeLoading(organizationId)
          : scopeNotice(organizationId),
        listEditor("Protected group names (one per line)", values().groupNames, (selected) =>
          commit("groupNames", selected),
        ),
        compactInput(
          "Protected endpoint IDs (comma separated)",
          values().endpointIds.join(", "),
          (value) => commit("endpointIds", splitList(value)),
        ),
      );
    }
    targetPanel.append(section);
  }
  parent.append(targetPanel);
  const save = button("Validate & save global exclusions", "button accent");
  save.disabled = !supported;
  if (!supported) save.title = "Restart the MCP service to load the matching server schema";
  save.addEventListener("click", () => savePolicies());
  parent.append(save);
}

function renderExecutionControls(parent: HTMLElement): void {
  if (!state.config) return;
  const execution = state.config.executionPolicy;
  const panel = node("article", "panel");
  const header = node("div", "panel-heading");
  header.append(node("span", undefined, "Execution policy"));
  const check = button("Check Action1 definitions", "button tiny outline");
  check.disabled = execution.actions.length === 0;
  check.addEventListener("click", () => void checkPolicyHealth());
  header.append(check);
  panel.append(header);
  panel.append(
    helpText(
      "An approved action pins one Action1 script or automation by its source ID and a hash of its resolved definition, and limits where it may run. Open one with the cog beside it in the catalog below.",
    ),
  );
  if (state.healthCheckedAt)
    panel.append(node("div", "muted", `Definitions last checked ${state.healthCheckedAt}.`));
  const controls = node("div", "compact-controls");
  controls.append(
    checkboxField("Execution policy enabled", execution.enabled, (value) => {
      execution.enabled = value;
      render();
    }),
    compactInput(
      "Reboot concurrency",
      String(execution.rebootConcurrency),
      (value) => {
        execution.rebootConcurrency = Number(value);
      },
      "number",
      LIMITS.rebootConcurrency,
    ),
  );
  const save = button("Validate & save policy", "button accent");
  save.addEventListener("click", () => savePolicies());
  panel.append(controls, save);
  parent.append(panel);
}

/**
 * Approvals whose Action1 resource has no catalog row cannot be reached from the
 * catalog, so they would otherwise be invisible and uneditable. Surface them.
 */
function renderOrphanStrip(parent: HTMLElement, kind: ActionKind): void {
  if (!state.config || !state.selectedOrganizationId) return;
  const items = kind === "script" ? state.scripts : state.automations;
  if (!items.length) return;
  const catalogued = new Set(items.map((item) => discoveredId(item)));
  const orphans = state.config.executionPolicy.actions.filter(
    (action) =>
      action.kind === kind &&
      action.organizationId === state.selectedOrganizationId &&
      !catalogued.has(action.sourceId),
  );
  if (!orphans.length) return;
  const strip = node("div", "orphan-strip");
  strip.append(
    node(
      "div",
      "orphan-title",
      `${orphans.length === 1 ? "1 approval has" : `${orphans.length} approvals have`} no matching Action1 ${kind} in this organization. The source may have been deleted, or the API credential may no longer see it.`,
    ),
  );
  const rows = node("div", "orphan-rows");
  for (const action of orphans) {
    const row = node("div", "approval-line");
    const label = node("div", "approval-label");
    label.append(
      statusLight(
        actionReadiness(
          action,
          state.config.executionPolicy.enabled,
          state.health[action.id],
          executionRuntimeEnabled(),
        ),
      ),
      node("span", "approval-name", action.name),
      node("span", "muted", `${kindLabel(action.kind)} · ${action.sourceId}`),
      node("span", "mono tiny-id", action.id),
    );
    row.append(label, cogButton(action));
    rows.append(row);
  }
  strip.append(rows);
  parent.append(strip);
}

function cogButton(action: PolicyEntry): HTMLButtonElement {
  const cog = button("⚙", "button tiny outline cog");
  cog.title = `Open the ${action.name} approval`;
  cog.setAttribute("aria-label", `Open the ${action.name} approval`);
  cog.addEventListener("click", () => openApprovalEditor(action.id));
  return cog;
}

/** Editable body of one approval, rebuilt in place when its own state changes. */
function approvalEditorBody(action: PolicyEntry, redraw: () => void): HTMLElement[] {
  if (!state.config) return [];
  const execution = state.config.executionPolicy;
  const patch = state.config.patchPolicy;
  const readiness = actionReadiness(
    action,
    execution.enabled,
    state.health[action.id],
    executionRuntimeEnabled(),
  );
  const parts: HTMLElement[] = [];
  const status = node("p", `readiness ${readiness.tone}`);
  status.append(statusLight(readiness), node("span", undefined, readiness.detail));
  parts.push(status);

  const references = profilesReferencing(patch.profiles, action.id);
  const roles = [...new Set(references.map((reference) => reference.roleLabel))];
  parts.push(
    node(
      "p",
      "card-summary",
      roles.length
        ? `Used by ${references.length === 1 ? "1 patch profile" : `${references.length} patch profiles`} for: ${roles.join(", ")}.`
        : "Not used by any patch profile. It can still be run as a standalone approved action.",
    ),
  );
  if (references.length) {
    const chips = node("div", "ref-chips");
    for (const reference of references) {
      const chip = button(`${reference.profileName} · ${reference.roleLabel}`, "chip-button");
      chip.addEventListener("click", () => {
        state.view = "patching";
        state.focusProfileId = reference.profileId;
        closeModal();
      });
      chips.append(chip);
    }
    parts.push(chips);
  }
  if (references.some((reference) => reference.field === "nativeActionId"))
    parts.push(helpText(PATCH_ROLES[0]!.help));

  const details = document.createElement("details");
  details.className = "tech-details";
  const summary = document.createElement("summary");
  summary.textContent = "Technical details";
  const list = node("dl", "detail-grid");
  const badge = healthLabel(state.health[action.id]);
  list.append(
    detailRow("MCP policy ID", action.id),
    detailRow("Action1 resource type", action.kind),
    detailRow("Action1 display name", action1NameFor(action)),
    detailRow("Action1 source ID", action.sourceId),
    detailRow(
      "Organization",
      `${organizationName(action.organizationId)} (${action.organizationId})`,
    ),
    detailRow("Pinned definition hash", `${action.definitionHash.slice(0, 16)}…`),
    detailRow("Definition status", badge.text, badge.tone),
  );
  details.append(summary, list);
  parts.push(details);

  const grid = node("div", "form-grid");
  grid.append(
    compactInput("Display name", action.name, (value) => {
      action.name = value;
    }),
    compactInput(
      "Maximum endpoints",
      String(action.maxEndpoints),
      (value) => {
        action.maxEndpoints = Number(value);
      },
      "number",
      LIMITS.actionMaxEndpoints,
      "The most endpoints a single run of this action may target.",
    ),
    compactInput(
      "Execution window (minutes)",
      String(action.executionWindowMinutes),
      (value) => {
        action.executionWindowMinutes = Number(value);
      },
      "number",
      LIMITS.actionWindowMinutes,
      "How long an approved run stays valid before it must be approved again.",
    ),
  );
  const scope = scopesFor(action.organizationId);
  if (!scope) {
    void ensureScopes(action.organizationId, redraw);
    parts.push(
      state.scopesLoading.has(action.organizationId)
        ? scopeLoading(action.organizationId)
        : scopeNotice(action.organizationId),
    );
  }
  if (scope) {
    grid.append(
      dualList(
        "Allowed groups",
        scope.groups.map((group) => ({ value: group, label: group })),
        action.allowedGroupNames,
        (values) => {
          action.allowedGroupNames = values;
          redraw();
        },
        "Endpoints in these Action1 groups may be targeted by this action.",
      ),
      dualList(
        "Explicitly allowed endpoints",
        scope.endpoints.map((endpoint) => ({
          value: endpoint.id,
          label: `${endpoint.name || endpoint.id}${endpoint.status ? ` · ${endpoint.status}` : ""}`,
        })),
        action.allowedEndpointIds,
        (values) => {
          action.allowedEndpointIds = values;
          redraw();
        },
        "Individual endpoints allowed regardless of their group membership.",
        { available: "Available endpoints", chosen: "Allowed endpoints" },
      ),
    );
  } else if (!state.scopesLoading.has(action.organizationId)) {
    grid.append(
      compactInput(
        "Allowed groups (comma separated)",
        action.allowedGroupNames.join(", "),
        (value) => {
          action.allowedGroupNames = splitList(value);
        },
      ),
      compactInput(
        "Allowed endpoint IDs (comma separated)",
        action.allowedEndpointIds.join(", "),
        (value) => {
          action.allowedEndpointIds = splitList(value);
        },
      ),
    );
  }
  parts.push(grid);

  const remove = button("Remove approval", "button tiny danger");
  remove.addEventListener("click", () => {
    if (references.length) {
      showToast(
        `${action.name} is still used by ${references.length === 1 ? "a patch profile" : "patch profiles"}. Clear those roles first.`,
        "error",
      );
      return;
    }
    if (!window.confirm(`Remove the approval "${action.name}"?`)) return;
    execution.actions = execution.actions.filter((candidate) => candidate.id !== action.id);
    closeModal();
  });
  parts.push(remove);
  return parts;
}

let activeModal: HTMLDialogElement | null = null;

function closeModal(): void {
  activeModal?.close();
}

/**
 * Shared modal shell. The dialog lives outside the app root so a re-render cannot
 * tear it down mid-edit; `build` is re-run whenever the body needs refreshing.
 */
function openModal(
  title: () => string,
  pill: string,
  build: (redraw: () => void) => HTMLElement[],
): void {
  closeModal();
  const dialog = document.createElement("dialog");
  dialog.className = "modal";
  const head = node("div", "modal-head");
  const heading = node("span", "modal-title", title());
  head.append(heading, node("span", "pill neutral", pill));
  const close = button("✕", "button tiny outline cog");
  close.title = "Close";
  close.setAttribute("aria-label", "Close");
  close.addEventListener("click", () => dialog.close());
  head.append(close);
  const body = node("div", "modal-body");
  const redraw = (): void => {
    heading.textContent = title();
    body.replaceChildren(...build(redraw));
  };
  redraw();
  const foot = node("div", "modal-foot");
  const cancel = button("Close", "button secondary");
  cancel.addEventListener("click", () => dialog.close());
  const save = button("Validate & save policy", "button accent");
  save.addEventListener("click", () => {
    savePolicies();
    dialog.close();
  });
  foot.append(cancel, save);
  dialog.append(head, body, foot);
  dialog.addEventListener("close", () => {
    dialog.remove();
    if (activeModal === dialog) activeModal = null;
    render();
  });
  document.body.append(dialog);
  activeModal = dialog;
  dialog.showModal();
}

function openApprovalEditor(actionId: string): void {
  const action = state.config?.executionPolicy.actions.find(
    (candidate) => candidate.id === actionId,
  );
  if (!action) return;
  openModal(
    () => action.name,
    kindLabel(action.kind),
    (redraw) => approvalEditorBody(action, redraw),
  );
}

function openProfileEditor(profileId: string): void {
  const profile = state.config?.patchPolicy.profiles.find(
    (candidate) => candidate.id === profileId,
  );
  if (!profile) return;
  openModal(
    () => profile.name,
    "Patch profile",
    (redraw) => profileEditorBody(profile, redraw),
  );
}

function roleField(
  profile: PatchProfile,
  field: RoleField,
  actions: PolicyEntry[],
  redraw: () => void,
): HTMLElement {
  const role = PATCH_ROLES.find((candidate) => candidate.field === field)!;
  const wrap = node("div", "role-row");
  const current = typeof profile[field] === "string" ? (profile[field] as string) : "";
  const candidates = roleCandidates(field, actions, profile, state.health);
  const eligible = candidates.filter((candidate) => candidate.fit.eligible);

  const label = node("span", "field-label", `${role.label}${role.required ? "" : " (optional)"}`);
  const select = document.createElement("select");
  const placeholder = new Option(
    eligible.length
      ? role.required
        ? "— Choose an approved action —"
        : "— Not configured —"
      : "— No approved action can fill this role —",
    "",
    false,
    current === "",
  );
  select.append(placeholder);
  // Ineligible actions stay listed but unselectable, with the reason inline: a
  // silently shortened list makes an administrator hunt for a missing action.
  for (const { action, fit } of candidates) {
    const option = new Option(
      fit.eligible ? action.name : `${action.name} — ${fit.reason}`,
      action.id,
      false,
      action.id === current,
    );
    option.disabled = !fit.eligible;
    select.append(option);
  }
  if (current && !candidates.some((candidate) => candidate.action.id === current))
    select.append(new Option(`${current} — not an approved action`, current, false, true));
  select.addEventListener("change", () => {
    if (select.value) profile[field] = select.value;
    else delete profile[field];
    redraw();
  });
  const holder = node("label", "field");
  holder.append(label, select);
  wrap.append(holder);

  const needs = node("p", "help-text", `Needs ${role.needs}.`);
  if (candidates.length && !eligible.length)
    needs.textContent = `No approved action in this organization can fill this role. It needs ${role.needs}.`;
  wrap.append(needs);

  const unverified = candidates.filter((candidate) => candidate.fit.unverified);
  if (unverified.length)
    wrap.append(
      node(
        "p",
        "help-text",
        `${unverified.length === 1 ? "One option has" : `${unverified.length} options have`} not been checked against Action1 yet, so they may still be rejected. Use Check Action1 definitions on the Action1 resources page.`,
      ),
    );

  const details = document.createElement("details");
  details.className = "tech-details";
  const summary = document.createElement("summary");
  summary.textContent = "What this role does";
  details.append(summary, helpText(role.help));
  wrap.append(details);

  const action = candidates.find((candidate) => candidate.action.id === current)?.action;
  if (action) {
    const chain = node("div", "chain");
    chain.append(
      node("span", "chain-step", `${kindLabel(action.kind)} "${action1NameFor(action)}"`),
      node("span", "chain-arrow", "→"),
      node("span", "chain-step", `approved action "${action.name}"`),
      node("span", "chain-arrow", "→"),
      node("span", "chain-step strong", `role: ${role.label}`),
    );
    const scopeLine = node("div", "muted scope-line");
    scopeLine.append(
      node("span", undefined, `Approval scope — ${scopeSummary(action)}`),
      cogButton(action),
    );
    wrap.append(chain, scopeLine);
  }
  return wrap;
}

/**
 * The update-selection rules the profile owns. These decide which missing updates
 * are installed; the profile scope block decides where.
 */
function updateSelectionBlock(
  selection: UpdateSelection,
  profile: PatchProfile,
  changed: () => void,
): HTMLElement {
  const block = node("div", "scope-block");
  block.append(node("div", "subheading", "Which updates are installed"));
  block.append(
    helpText(
      "Applied to every missing update found on a target endpoint. Global exclusions are inherited and cannot be removed here; this path never reboots on its own.",
    ),
  );
  const global = state.config?.patchPolicy.globalUpdateExclusions;
  const inherited = node("div", "inherited-exclusions");
  inherited.append(
    node("span", "field-label", "Inherited global exclusions"),
    node(
      "span",
      "muted",
      "Shown below in disabled fields. Change these only from the Global exclusions page.",
    ),
  );
  const editGlobal = button("Edit global exclusions", "button tiny outline");
  editGlobal.addEventListener("click", () => {
    closeModal();
    state.view = "exclusions";
    render();
  });
  inherited.append(editGlobal);
  block.append(inherited);
  const filterChecklist = (
    label: string,
    options: readonly string[],
    selected: string[] | undefined,
    onChange: (values: string[] | undefined) => void,
  ): HTMLElement => {
    const field = node("fieldset", "filter-checklist");
    field.append(node("legend", "field-label", label));
    const selectedValues = new Set(selected ?? options);
    const choices = node("div", "filter-options");
    for (const option of options) {
      const choice = document.createElement("label");
      choice.className = "check-field compact";
      const input = document.createElement("input");
      input.type = "checkbox";
      input.checked = selectedValues.has(option);
      input.addEventListener("change", () => {
        if (input.checked) selectedValues.add(option);
        else selectedValues.delete(option);
        const values = options.filter((value) => selectedValues.has(value));
        onChange(values.length === options.length ? undefined : values);
        changed();
      });
      choice.append(input, node("span", undefined, option));
      choices.append(choice);
    }
    field.append(
      choices,
      helpText("All selected means no restriction. Clear all to install none."),
    );
    return field;
  };
  const grid = node("div", "form-grid");
  const selectedSeverities =
    selection.includeSecuritySeverities ??
    (profile.mode === "critical" ? ["Critical"] : [...SECURITY_SEVERITIES]);
  grid.append(
    listEditor(
      "Inherited global update names (read-only)",
      global?.excludeNames ?? [],
      () => undefined,
      "Applied before this profile's additional exclusions.",
      true,
    ),
    listEditor(
      "Inherited global package IDs (read-only)",
      global?.excludePackageIds ?? [],
      () => undefined,
      "Exact package IDs blocked across all patch profiles.",
      true,
    ),
    filterChecklist("Security severities", SECURITY_SEVERITIES, selectedSeverities, (values) => {
      if (values?.length === 1 && values[0] === "Critical") {
        profile.mode = "critical";
        delete selection.includeSecuritySeverities;
      } else {
        profile.mode = "all";
        if (values) selection.includeSecuritySeverities = values;
        else delete selection.includeSecuritySeverities;
      }
    }),
    filterChecklist("Update types", UPDATE_TYPES, selection.includeUpdateTypes, (values) => {
      if (values) selection.includeUpdateTypes = values;
      else delete selection.includeUpdateTypes;
    }),
    filterChecklist("Update sources", UPDATE_SOURCES, selection.includeUpdateSources, (values) => {
      if (values) selection.includeUpdateSources = values;
      else delete selection.includeUpdateSources;
    }),
    listEditor(
      "Additional excluded update names (one per line)",
      selection.excludeNames,
      (values) => {
        selection.excludeNames = values;
        changed();
      },
      "Matched against the update name. * is a wildcard, for example *VMware Tools*.",
    ),
    listEditor(
      "Additional excluded package IDs (one per line)",
      selection.excludePackageIds,
      (values) => {
        selection.excludePackageIds = values;
        changed();
      },
      "Exact Action1 package IDs to never install.",
    ),
    compactInput(
      "Install delay (days)",
      String(selection.installDelayDays),
      (value) => {
        selection.installDelayDays = Number(value);
        changed();
      },
      "number",
      { min: 0, max: 365 },
      "Skip updates released more recently than this.",
    ),
  );
  grid.append(
    checkboxField(
      "Only install updates approved in the Action1 catalog",
      selection.requireCatalogApproval,
      (value) => {
        selection.requireCatalogApproval = value;
        changed();
      },
    ),
  );
  block.append(grid);
  return block;
}

/** Editable body of one patch profile, rebuilt in place when its state changes. */
function profileEditorBody(profile: PatchProfile, redraw: () => void): HTMLElement[] {
  if (!state.config) return [];
  const patch = state.config.patchPolicy;
  const actions = state.config.executionPolicy.actions;
  const parts: HTMLElement[] = [];
  const readiness = profileReadiness(
    profile,
    actions,
    patch.enabled,
    state.health,
    executionRuntimeEnabled(),
  );
  const status = node("p", `readiness ${readiness.tone}`);
  status.append(statusLight(readiness), node("span", undefined, readiness.detail));
  parts.push(status);
  parts.push(
    node(
      "p",
      "card-summary",
      `${modeLabel(profile.mode, profile.updateSelection)} for endpoints in ${organizationName(profile.organizationId)}.`,
    ),
  );

  const findingsBox = node("div", "findings");
  const drawFindings = (): void => {
    const findings = profileScopeWarnings(profile, actions, state.health);
    const lists: HTMLElement[] = [];
    for (const severity of ["warning", "note"] as const) {
      const matching = findings.filter((finding) => finding.severity === severity);
      if (!matching.length) continue;
      const list = node("ul", severity === "warning" ? "warning-list" : "note-list");
      for (const finding of matching) list.append(node("li", undefined, finding.message));
      lists.push(list);
    }
    findingsBox.replaceChildren(...lists);
  };
  drawFindings();
  parts.push(findingsBox);

  if (profile.updateSelection)
    parts.push(updateSelectionBlock(profile.updateSelection, profile, drawFindings));
  else
    parts.push(
      node(
        "div",
        "warning-list",
        "This profile reads its update rules from a linked Action1 automation. Nothing in the Action1 console shows that the automation is used this way. Save the profile to move the rules here.",
      ),
    );

  const roles = node("div", "role-list");
  roles.append(node("div", "subheading", "Which approved action installs each kind of update"));
  for (const role of rolesFor(profile))
    roles.append(roleField(profile, role.field, actions, redraw));
  parts.push(roles);

  const scopeBlock = node("div", "scope-block");
  scopeBlock.append(node("div", "subheading", "Profile scope"));
  scopeBlock.append(
    helpText(
      "A patch job runs against one requested group. That group must be listed here, and every endpoint in it must also be permitted by each approved action above. Whichever limit is lower applies.",
    ),
  );
  const grid = node("div", "form-grid");
  grid.append(
    compactInput("Display name", profile.name, (value) => {
      profile.name = value;
    }),
    compactInput(
      "Maximum endpoints",
      String(profile.maxEndpoints),
      (value) => {
        profile.maxEndpoints = Number(value);
        drawFindings();
      },
      "number",
      LIMITS.profileMaxEndpoints,
      "The most endpoints one patch job may target.",
    ),
    compactInput(
      "Per-install limit (minutes)",
      String(profile.executionWindowMinutes),
      (value) => {
        profile.executionWindowMinutes = Number(value);
      },
      "number",
      LIMITS.profileWindowMinutes,
      "Each catalog or browser installation gets its own window. A shorter approved action limit still applies.",
    ),
    compactInput(
      "Job dispatch window (minutes, optional)",
      String(profile.dispatchWindowMinutes ?? ""),
      (value) => {
        if (value === "") delete profile.dispatchWindowMinutes;
        else profile.dispatchWindowMinutes = Number(value);
      },
      "number",
      LIMITS.profileWindowMinutes,
      "How long an ordinary job can submit new actions. Leave blank to use the per-install limit. Submitted installations can continue past this cutoff. Campaigns have a separate deadline.",
    ),
    groupField(
      "Allowed groups",
      profile.organizationId,
      profile.allowedGroupNames,
      (values) => {
        profile.allowedGroupNames = values;
        drawFindings();
      },
      "Patch jobs may only run against a group listed as allowed.",
    ),
  );
  if (!scopesFor(profile.organizationId)) {
    void ensureScopes(profile.organizationId, redraw);
    scopeBlock.append(
      state.scopesLoading.has(profile.organizationId)
        ? scopeLoading(profile.organizationId)
        : scopeNotice(profile.organizationId),
    );
  }
  scopeBlock.append(
    grid,
    checkboxField(
      "Retry temporary Windows download failures",
      profile.retryTransientDownloads === true,
      (value) => {
        if (value) profile.retryTransientDownloads = true;
        else delete profile.retryTransientDownloads;
      },
    ),
    helpText(
      "Allows one delayed retry only after a confirmed temporary Windows download failure. This setting never triggers a reboot.",
    ),
  );
  parts.push(scopeBlock);

  const attest = node("div", "scope-block");
  attest.append(node("div", "subheading", "Attestations"));
  attest.append(
    helpText(
      "These bind to this profile and to the pinned definition hashes of the actions it uses. Re-review them whenever an approved action changes.",
    ),
    checkboxField(
      "Scripts reviewed: no reboot and no bypass of exclusions",
      profile.scriptsReviewedNoRebootOrExcludedProducts,
      (value) => {
        profile.scriptsReviewedNoRebootOrExcludedProducts = value;
      },
    ),
    checkboxField(
      "Browser process closure approved",
      profile.browserProcessClosureApproved,
      (value) => {
        profile.browserProcessClosureApproved = value;
      },
    ),
  );
  attest.append(
    checkboxField(
      "Allow reviewed Chrome script to install the latest vendor version",
      profile.chromeLatestScriptApproved === true,
      (value) => {
        profile.chromeLatestScriptApproved = value;
      },
    ),
    helpText(
      "Chrome uses its approved script rather than catalog deployment. This explicitly permits the latest Chrome release regardless of catalog approval; native and Edge updates retain their catalog settings. Browser closure approval and all other exclusions still apply.",
    ),
  );
  if (!profile.nativePackagesOnly) parts.push(attest);

  const remove = button("Remove profile", "button tiny danger");
  remove.addEventListener("click", () => {
    if (!window.confirm(`Remove the patch profile "${profile.name}"?`)) return;
    patch.profiles = patch.profiles.filter((candidate) => candidate.id !== profile.id);
    closeModal();
  });
  parts.push(remove);
  return parts;
}

function renderPatching(parent: HTMLElement): void {
  if (!state.config) {
    parent.append(node("div", "empty", "Configuration is unavailable."));
    return;
  }
  const patch = state.config.patchPolicy;
  const actions = state.config.executionPolicy.actions;
  const panel = node("article", "panel");
  panel.append(node("div", "panel-heading", "Patch controls"));
  panel.append(
    helpText(
      "A patch profile decides which updates are deployed and where. It does not contain any Action1 resource itself — it points at approved actions, one per role.",
    ),
  );
  const controls = node("div", "compact-controls");
  controls.append(
    checkboxField("Patch policy enabled", patch.enabled, (value) => {
      patch.enabled = value;
      render();
    }),
    checkboxField("Campaigns enabled", patch.campaigns.enabled, (value) => {
      patch.campaigns.enabled = value;
    }),
    compactInput(
      "Campaign endpoint limit",
      String(patch.campaigns.maxEndpoints),
      (value) => {
        patch.campaigns.maxEndpoints = Number(value);
      },
      "number",
      LIMITS.campaignMaxEndpoints,
    ),
    compactInput(
      "Endpoints per wave (optional)",
      String(patch.campaigns.waveSize ?? ""),
      (value) => {
        if (value === "") delete patch.campaigns.waveSize;
        else patch.campaigns.waveSize = Number(value);
      },
      "number",
      LIMITS.campaignWaveSize,
    ),
    compactInput(
      "Campaign window (minutes)",
      String(patch.campaigns.windowMinutes),
      (value) => {
        patch.campaigns.windowMinutes = Number(value);
      },
      "number",
      LIMITS.campaignWindowMinutes,
    ),
  );
  const save = button("Validate & save policy", "button accent");
  save.addEventListener("click", () => {
    if (controls.querySelector<HTMLInputElement>("input:invalid")?.reportValidity() === false)
      return;
    savePatchPolicy();
  });
  panel.append(
    controls,
    helpText(
      "Enter 1–100 endpoints per wave. Leave blank to use the profile maximum. The profile and campaign limits always apply.",
    ),
    save,
  );
  parent.append(panel);

  const list = node("article", "panel catalog-panel wide");
  const head = node("div", "panel-heading");
  head.append(
    node("span", undefined, "Patch profiles"),
    node("span", "count", String(patch.profiles.length)),
  );
  const add = button("Add patch profile", "button tiny outline");
  add.disabled = !state.selectedOrganizationId;
  add.title = state.selectedOrganizationId
    ? `Create a profile in ${organizationName(state.selectedOrganizationId)}`
    : "Set a default organization in Settings, or select one on a resources page";
  add.addEventListener("click", () => addPatchProfile());
  head.append(add);
  list.append(head);
  if (!patch.profiles.length) list.append(node("div", "empty", "No patch profiles yet."));
  else {
    const rows = node("div", "catalog-list");
    for (const profile of patch.profiles) {
      const readiness = profileReadiness(
        profile,
        actions,
        patch.enabled,
        state.health,
        executionRuntimeEnabled(),
      );
      const row = node("div", "catalog-item");
      if (state.focusProfileId === profile.id) {
        row.classList.add("focused");
        window.setTimeout(() => row.scrollIntoView({ block: "center", behavior: "smooth" }), 0);
      }
      const info = node("div", "catalog-info");
      const nameRow = node("div", "catalog-name");
      nameRow.append(
        statusLight(readiness),
        node("strong", undefined, profile.name),
        node("span", "pill neutral", modeLabel(profile.mode, profile.updateSelection)),
        node("span", `pill ${readiness.tone}`, readiness.label),
      );
      info.append(
        nameRow,
        node(
          "span",
          "muted",
          `${profile.allowedGroupNames.length === 1 ? "1 group" : `${profile.allowedGroupNames.length} groups`} · max ${profile.maxEndpoints} · ${profileTimingSummary(profile)}`,
        ),
        node("span", "mono tiny-id", profile.id),
      );
      const cog = button("⚙", "button tiny outline cog");
      cog.title = `Open the ${profile.name} profile`;
      cog.setAttribute("aria-label", `Open the ${profile.name} profile`);
      cog.addEventListener("click", () => openProfileEditor(profile.id));
      const actionsCell = node("div", "item-actions");
      actionsCell.append(cog);
      row.append(info, actionsCell);
      rows.append(row);
    }
    list.append(rows);
  }
  parent.append(list);
  state.focusProfileId = "";
}

/** Patch saves additionally refuse a role that would fail when a job is built. */
function savePatchPolicy(): void {
  if (!state.config) return;
  const actions = state.config.executionPolicy.actions;
  const blocking = state.config.patchPolicy.profiles.flatMap((profile) =>
    rolesFor(profile).flatMap((role) => {
      const selected = profile[role.field];
      if (typeof selected !== "string" || !selected)
        return role.required ? [`${profile.name}: ${role.label} is not set`] : [];
      const action = actions.find((candidate) => candidate.id === selected);
      if (!action) return [`${profile.name}: ${role.label} points at a missing action`];
      const fit = roleFit(role.field, action, profile, state.health[action.id]);
      return fit.eligible ? [] : [`${profile.name}: ${role.label} — ${fit.reason}`];
    }),
  );
  if (blocking.length) {
    showToast(`Fix these roles first — ${blocking.join("; ")}`, "error");
    return;
  }
  savePolicies();
}

function addPatchProfile(): void {
  if (!state.config) return;
  const profiles = state.config.patchPolicy.profiles;
  const id = uniqueActionId(
    "patch-profile",
    profiles.map((profile) => profile.id),
  );
  profiles.push({
    id,
    name: "New patch profile",
    mode: "all",
    organizationId: state.selectedOrganizationId,
    allowedGroupNames: [],
    updateSelection: {
      excludeNames: [],
      excludePackageIds: [],
      requireCatalogApproval: true,
      installDelayDays: 0,
    },
    chromeActionId: "",
    edgeActionId: "",
    scriptsReviewedNoRebootOrExcludedProducts: false,
    browserProcessClosureApproved: false,
    maxEndpoints: 5,
    executionWindowMinutes: 30,
  });
  render();
  openProfileEditor(id);
}

function renderPolicies(parent: HTMLElement): void {
  if (!state.config) {
    parent.append(node("div", "empty", "Configuration is unavailable."));
    return;
  }
  const form = document.createElement("form");
  form.className = "editor-form";
  const exec = textareaField("Execution policy JSON", pretty(state.config.executionPolicy));
  const patch = textareaField("Patch policy JSON", pretty(state.config.patchPolicy));
  const hint = node(
    "div",
    "editor-hint",
    "Advanced JSON editing is intentional: every field is validated server-side, and the current schema remains the source of truth. Use Action1 resources and Patching for routine changes.",
  );
  const buttons = node("div", "form-actions");
  const save = button("Validate & save policies", "button accent");
  save.type = "submit";
  const reset = button("Discard changes", "button secondary");
  // Re-fetch rather than re-render: structured edits already mutated state.config,
  // so a plain render() would not actually discard them.
  reset.addEventListener("click", () => void refreshData());
  buttons.append(reset, save);
  form.append(
    fieldset("Execution", [exec.wrap]),
    fieldset("Patching", [patch.wrap]),
    hint,
    buttons,
  );
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    void saveConfig(exec.input.value, patch.input.value);
  });
  parent.append(form);
}

async function checkPolicyHealth(): Promise<void> {
  try {
    state.busy = true;
    render();
    const result = await api<{ items?: ActionHealth[] }>("/admin/api/policy-health?refresh=1");
    state.health = Object.fromEntries(
      (result.items ?? []).map((item) => [item.actionId, item] as const),
    );
    state.healthCheckedAt = new Date().toLocaleTimeString();
    const problems = (result.items ?? []).filter((item) => !item.resolved || !item.hashMatches);
    if (problems.length)
      showToast(
        `${problems.length} approved ${problems.length === 1 ? "action needs" : "actions need"} review.`,
        "error",
      );
    else showToast("All approved actions still match Action1.", "success");
  } catch (error) {
    showToast(error instanceof Error ? error.message : "Unable to check definitions", "error");
  } finally {
    state.busy = false;
    render();
  }
}

function fieldset(title: string, children: HTMLElement[]): HTMLElement {
  const fieldset = document.createElement("fieldset");
  fieldset.append(node("legend", undefined, title), ...children);
  return fieldset;
}

function inputField(
  label: string,
  value: string,
  type = "text",
): { wrap: HTMLElement; input: HTMLInputElement } {
  const wrap = node("label", "field");
  wrap.append(node("span", "field-label", label));
  const input = document.createElement("input");
  input.type = type;
  input.value = value;
  wrap.append(input);
  return { wrap, input };
}

async function requestServiceRestart(): Promise<void> {
  if (
    !window.confirm(
      "Restart the MCP server now? New work will be unavailable briefly, and the request is refused while execution work is active or unresolved.",
    )
  )
    return;
  const currentPassword =
    window.prompt("Re-enter the administrator password to restart the MCP server:") ?? "";
  if (!currentPassword) return;
  try {
    state.busy = true;
    render();
    await api<{ restarting: boolean }>("/admin/api/restart", {
      method: "POST",
      body: JSON.stringify({ currentPassword }),
    });
    state.restartRequested = true;
    showToast("MCP server restart requested.", "success");
    window.setTimeout(() => window.location.reload(), 7000);
  } catch (error) {
    showToast(error instanceof Error ? error.message : "Unable to restart MCP server", "error");
  } finally {
    state.busy = false;
    render();
  }
}

function renderSettings(parent: HTMLElement): void {
  if (!state.config) {
    parent.append(node("div", "empty", "Configuration is unavailable."));
    return;
  }
  const settings = state.config.settings;
  const form = document.createElement("form");
  form.className = "settings-form panel";
  const grid = node("div", "form-grid");
  const savedOrg = String(settings.defaultOrganizationId ?? "");
  const orgOptions: Array<[string, string]> = [
    ["", "Not set — every tool call must name an organization"],
    ...state.organizations.map((entry): [string, string] => [entry.id, entry.name]),
  ];
  // A stored organization the credential can no longer see must not be silently
  // replaced by whatever happens to be first in the list.
  if (savedOrg && !state.organizations.some((entry) => entry.id === savedOrg))
    orgOptions.push([savedOrg, `${savedOrg} — not visible to this credential`]);
  const org = selectControl("Default organization", orgOptions, savedOrg, () => undefined);
  const rpm = inputField("Maximum API requests / minute", String(settings.maxRpm ?? 25), "number");
  rpm.input.required = true;
  rpm.input.min = "1";
  rpm.input.max = "29";
  const log = selectControl(
    "Log level",
    [
      ["error", "Error"],
      ["warn", "Warn"],
      ["info", "Info"],
      ["debug", "Debug"],
    ],
    String(settings.logLevel ?? "info"),
    () => undefined,
  );
  const mode = selectControl(
    "Approval mode",
    [
      ["human", "Human approval"],
      ["agent", "Agent execution"],
    ],
    String(settings.approvalMode ?? "human"),
    () => undefined,
  );
  const modeInput = mode.querySelector("select");
  const agentOption = modeInput?.querySelector<HTMLOptionElement>('option[value="agent"]');
  if (agentOption && state.config.approvalModeCeiling !== "agent") agentOption.disabled = true;
  const retry = document.createElement("label");
  retry.className = "check-field";
  const retryInput = document.createElement("input");
  retryInput.type = "checkbox";
  retryInput.checked = settings.longRateLimitRetry === true;
  retry.append(retryInput, node("span", undefined, "Enable long GET retry"));
  grid.append(org, rpm.wrap, log, mode, retry);
  const note = node(
    "div",
    "callout",
    "API credentials, listener address, and the administrator password are deliberately not editable here. Approval mode can only be raised to the deployment ceiling set by the environment.",
  );
  const actions = node("div", "form-actions");
  const save = button("Save settings", "button accent");
  save.type = "submit";
  actions.append(save);
  form.append(node("div", "panel-heading", "Runtime defaults"), grid, note, actions);
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const logSelect = log.querySelector("select") as HTMLSelectElement | null;
    const modeSelect = mode.querySelector("select") as HTMLSelectElement | null;
    const next: Settings = {
      ...settings,
      maxRpm: Number(rpm.input.value),
      logLevel: logSelect?.value ?? "info",
      approvalMode: modeSelect?.value ?? "human",
      longRateLimitRetry: retryInput.checked,
    };
    const orgSelect = org.querySelector("select") as HTMLSelectElement | null;
    const chosen = orgSelect?.value.trim() ?? "";
    if (chosen) next.defaultOrganizationId = chosen;
    else delete next.defaultOrganizationId;
    void saveConfig(pretty(state.config?.executionPolicy), pretty(state.config?.patchPolicy), next);
  });
  const restartPanel = node("article", "panel restart-panel");
  restartPanel.append(node("div", "panel-heading", "Restart MCP server"));
  restartPanel.append(
    node(
      "p",
      state.config.restartRequired ? "readiness warning" : "muted",
      state.config.restartRequired
        ? "Restart required: saved operational settings are not active yet."
        : "No saved settings currently require a restart. You can still restart after planned maintenance.",
    ),
  );
  restartPanel.append(
    helpText(
      "The server shuts down cleanly and exits with a restart request. Docker or systemd must be configured to restart it; active or unresolved execution work blocks the request.",
    ),
  );
  const restart = button(
    state.restartRequested ? "Restart requested…" : "Restart MCP server",
    "button danger",
  );
  const restartSupported = state.config.capabilities?.restart === true;
  restart.disabled = state.restartRequested || !restartSupported;
  if (!restartSupported)
    restart.title = "This running server predates the restart endpoint; restart it externally once";
  restart.addEventListener("click", () => void requestServiceRestart());
  restartPanel.append(restart);
  parent.append(form, restartPanel);
}

function renderRevisions(parent: HTMLElement): void {
  const panel = node("article", "panel revisions-panel");
  const heading = node("div", "panel-heading", "Saved revisions");
  panel.append(heading);
  if (state.revisions.length === 0)
    panel.append(node("div", "empty", "No revision history returned."));
  else {
    const table = document.createElement("table");
    table.className = "revision-table";
    const head = document.createElement("tr");
    for (const label of ["Revision", "Saved", "Actor", "Summary", "Action"])
      head.append(node("th", undefined, label));
    const thead = document.createElement("thead");
    thead.append(head);
    table.append(thead);
    const body = document.createElement("tbody");
    for (const revision of state.revisions) {
      const row = document.createElement("tr");
      row.append(
        node("td", "mono", String(revision.revision ?? revision.id)),
        node(
          "td",
          undefined,
          formatDate(revision.timestamp ?? revision.createdAt ?? revision.updatedAt),
        ),
        node("td", undefined, String(revision.actor ?? "admin")),
        node(
          "td",
          undefined,
          String(revision.summary ?? revision.fingerprint ?? "Configuration change"),
        ),
      );
      const cell = document.createElement("td");
      const rollback = button("Rollback", "button tiny outline");
      rollback.disabled = state.config?.revision === Number(revision.revision ?? revision.id);
      rollback.addEventListener("click", () => void rollbackRevision(revision));
      cell.append(rollback);
      row.append(cell);
      body.append(row);
    }
    table.append(body);
    const scroll = node("div", "table-scroll");
    scroll.append(table);
    panel.append(scroll);
  }
  parent.append(panel);
}

async function saveConfig(
  executionText: string,
  patchText: string,
  settings = state.config?.settings,
): Promise<void> {
  if (!state.config || !settings || state.busy) return;
  let executionPolicy: Policy;
  let patchPolicy: PatchPolicy;
  try {
    executionPolicy = JSON.parse(executionText) as Policy;
    patchPolicy = JSON.parse(patchText) as PatchPolicy;
  } catch (error) {
    showToast(
      error instanceof Error
        ? `Policy JSON is not valid: ${error.message}`
        : "Policy JSON is not valid.",
      "error",
    );
    return;
  }
  // Keep the form and its edits intact on validation failure. Never install
  // unvalidated JSON into the structured editors.
  const previousOrg = state.config.settings.defaultOrganizationId;
  try {
    appRoot.inert = true;
    const enablingAgent =
      state.config.settings.approvalMode !== "agent" && settings.approvalMode === "agent";
    const currentPassword = enablingAgent
      ? (window.prompt("Re-enter the administrator password to enable agent mode:") ?? "")
      : undefined;
    const agentModeAcknowledgement = enablingAgent
      ? (window.prompt("Type ENABLE AGENT MODE to confirm direct execution:") ?? "")
      : undefined;
    const result = await api<ConfigResponse>("/admin/api/config", {
      method: "PUT",
      body: JSON.stringify({
        revision: state.config.revision,
        executionPolicy,
        patchPolicy,
        settings,
        ...(enablingAgent ? { currentPassword, agentModeAcknowledgement } : {}),
      }),
    });
    state.config = compatibleConfig(result);
    const savedOrg = result.settings.defaultOrganizationId;
    if (savedOrg && savedOrg !== previousOrg) selectOrganization(savedOrg);
    state.lastSaved = new Date().toLocaleTimeString();
    render();
    try {
      await loadRevisions();
      showToast("Configuration saved and validated.", "success");
    } catch {
      showToast("Configuration saved. Refresh to reload revision history.", "info");
    }
  } catch (error) {
    showToast(error instanceof Error ? error.message : "Unable to save configuration", "error");
  } finally {
    appRoot.inert = false;
  }
}

async function rollbackRevision(revision: Revision): Promise<void> {
  if (!state.config) return;
  const id = revision.id ?? revision.revision;
  if (
    id === undefined ||
    !window.confirm(
      `Restore revision ${String(revision.revision ?? id)}? This creates a new revision.`,
    )
  )
    return;
  try {
    state.busy = true;
    render();
    const enablingAgent =
      state.config.settings.approvalMode !== "agent" && revision.approvalMode === "agent";
    const currentPassword = enablingAgent
      ? (window.prompt("Re-enter the administrator password to restore agent mode:") ?? "")
      : undefined;
    const agentModeAcknowledgement = enablingAgent
      ? (window.prompt("Type ENABLE AGENT MODE to confirm direct execution:") ?? "")
      : undefined;
    state.config = compatibleConfig(
      await api<ConfigResponse>(`/admin/api/revisions/${encodeURIComponent(String(id))}/rollback`, {
        method: "POST",
        body: JSON.stringify({
          revision: state.config.revision,
          ...(enablingAgent ? { currentPassword, agentModeAcknowledgement } : {}),
        }),
      }),
    );
    state.lastSaved = new Date().toLocaleTimeString();
    await loadRevisions();
    showToast("Revision restored.", "success");
  } catch (error) {
    showToast(error instanceof Error ? error.message : "Unable to restore revision", "error");
  } finally {
    state.busy = false;
    render();
  }
}

async function discover(force = false): Promise<void> {
  const organizationId = state.selectedOrganizationId;
  if (!organizationId) {
    state.scripts = [];
    state.automations = [];
    render();
    return;
  }
  try {
    state.busy = true;
    render();
    const [scripts, automations, scopes] = await Promise.all([
      api<unknown>(`/admin/api/scripts${force ? "?refresh=1" : ""}`),
      api<unknown>(
        `/admin/api/automations?organizationId=${encodeURIComponent(organizationId)}${force ? "&refresh=1" : ""}`,
      ),
      api<ScopeData>(
        `/admin/api/scopes?organizationId=${encodeURIComponent(organizationId)}${force ? "&refresh=1" : ""}`,
      ),
    ]);
    if (state.selectedOrganizationId !== organizationId) return;
    state.scripts = listFromResponse(scripts, ["scripts", "items"]);
    state.automations = listFromResponse(automations, ["automations", "items"]);
    state.scopes[organizationId] = scopes;
  } catch (error) {
    showToast(
      error instanceof Error ? error.message : "Unable to discover Action1 resources",
      "error",
    );
  } finally {
    state.busy = false;
    render();
  }
}

async function loadRevisions(): Promise<void> {
  const result = await api<unknown>("/admin/api/revisions");
  state.revisions = listFromResponse(result, ["revisions", "items"]) as Revision[];
}

async function refreshData(): Promise<void> {
  try {
    state.busy = true;
    render();
    const [status, config, organizations] = await Promise.all([
      api<AppStatus>("/admin/api/status"),
      api<ConfigResponse>("/admin/api/config"),
      api<unknown>("/admin/api/organizations").catch(() => null),
    ]);
    state.status = status;
    state.status.connected = organizations !== null;
    state.config = compatibleConfig(config);
    state.organizations = organizationList(organizations);
    // The stored default is "" when unset, so ?? would never fall through to the
    // first visible organization and nothing would be selected at all.
    if (!state.selectedOrganizationId)
      selectOrganization(
        String(config.settings.defaultOrganizationId || state.organizations[0]?.id || ""),
      );
    if (config.csrf) state.status.csrf = config.csrf;
    await loadRevisions();
  } catch (error) {
    showToast(error instanceof Error ? error.message : "Unable to load admin data", "error");
  } finally {
    state.busy = false;
    render();
  }
}

function render(): void {
  const offset = window.scrollY;
  renderShell();
  if (offset) window.scrollTo(0, offset);
}

void refreshData();
