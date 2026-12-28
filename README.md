# Action1 MCP Server

Model Context Protocol server for Action1 endpoint, patch, audit trail, and automation-history analysis, with optional allowlisted execution over HTTP.

Stdio and the default configuration remain read-only. Optional HTTP execution supports administrator-allowlisted scripts and automations with human approval by default. Administrators can explicitly enable direct agent execution with `ACTION1_EXECUTION_APPROVAL_MODE=agent`. See [Execution setup and safeguards](docs/execution.md). No generic Action1 request or arbitrary script tool is exposed.

Optional [patch jobs](docs/patch-jobs.md) add group-targeted all/critical update planning, preferred Chrome/Edge scripts, durable monitoring, bounded diagnostics/retry, verification, and configurable global exclusions. New policies seed VMware Tools and PDF-XChange as editable global update exclusions. Set `ACTION1_PATCH_POLICY` in an execution-enabled HTTP deployment to expose the patch-job tools; existing deployments are unchanged until configured.

**HTTP upgrade:** `/mcp` now requires `MCP_BEARER_TOKEN` (at least 32 characters). Configure your client to send `Authorization: Bearer <token>` and set `MCP_PUBLIC_URL` to the public origin. Host/Origin checks reject other origins; set `MCP_ALLOWED_HOSTS` (comma separated) when one deployment is reached over more than one ingress path. The stdio configuration is unchanged.

## What It Does

The server exposes MCP tools that help answer:

- Who most likely ran a specific automation?
- Which devices are missing critical updates?
- Which endpoints are stale or disconnected?
- What is the patch risk summary for an organization?
- What evidence exists in Action1 audit trail and automation history?
- Which devices in an Action1 group need a particular update?
- Which approved script or automation can be prepared for human review?

See [Read-only evidence](docs/read-only-evidence.md) for inventory coverage, API version selection and example queries. The server also includes four interactive display widgets, Docker/Portainer deployment and optional execution workflows. For script and automation setup, start with [the execution examples](docs/execution-examples.md).

## Required Action1 Permissions

Create a dedicated read-only Action1 API credential with the smallest useful role.

Include:

- View Audit Trail
- View Automations and History
- View Endpoints
- View Updates
- View Vulnerabilities (`view_vulnerabilities`), for vulnerability filters, controls and CVE exposure
- View Software Repository (`view_software_repository`), for exact version metadata
- View Reports
- View Users
- View Dashboards, optional

Do not include for a read-only deployment:

- Run Automations
- Manage Automations
- Approve Updates
- Manage Scripts
- Use Scripts
- Manage Endpoints
- Remote Connect
- Manage Software Repository

The optional execution deployment uses a separate credential with narrowly scoped run permissions. See [execution permissions and authentication](docs/execution.md#authentication-and-deployment); the administrator creating library content needs different permissions from the runtime.

## Exact CVE exposure

Call `action1_get_cve_exposure` with an exact organization UUID and CVE, for example
`{"organizationId":"11111111-2222-3333-8444-555555555555","cveId":"CVE-2005-2300"}`.
The tool reads the organization's CVE detail and affected-endpoint pages using the caller's
existing Action1 authorization. It groups installed products and versions by endpoint ID.
Use `affectedEndpointCount` only when `complete` is true. Partial results expose the observed
count separately. A complete empty list means Action1 reported no affected endpoints in that
scope. Endpoint scan time is unknown when the vulnerability response omits it.

## Environment

Copy `.env.example` to `.env` and fill in the credential values:

```bash
ACTION1_BASE_URL=https://app.action1.com/api/3.0
ACTION1_READ_API_VERSION=3.0
ACTION1_CLIENT_ID=
ACTION1_CLIENT_SECRET=
ACTION1_DEFAULT_ORG_ID=
ACTION1_MAX_RPM=25
ACTION1_LOG_LEVEL=info
ACTION1_LEGACY_FULL_TEXT=false
```

Configuration is loaded from environment variables, with local `.env` loading through dotenv. Keep credentials out of committed client configurations.

Keep `ACTION1_BASE_URL` on your regional `/api/3.0` URL. `ACTION1_READ_API_VERSION` defaults to `3.0`. Set it to `4.0` for v4 reporting or `auto` for authenticated enterprise discovery. OAuth, administration, patch planning and execution keep their existing API contract.

`ACTION1_DEFAULT_ORG_ID` is optional: reporting tools use an explicit `organizationId`, then this default, or automatically select the sole visible organization. Multiple visible organizations require an explicit choice. Execution policy entries always name an organization.

`ACTION1_MAX_RPM` defaults to 25 and accepts 1–29. Optional `ACTION1_LONG_RATE_LIMIT_RETRY=true` adds one longer retry for rate-limited GET requests; execution submissions are never retried. Endpoint listings are cached for 30 seconds for the same organization and limit.

High-volume tools return compact model-facing summaries by default. Use `responseMode: "full"` on reporting tools or `includeEvidence: true` on patch/execution status tools when complete records are needed. `ACTION1_LEGACY_FULL_TEXT=true` temporarily restores full, pretty-printed text for older clients; it increases token use and is intended only as a migration aid.

## Fresh-client contract

The server is designed to remain usable without a host-specific system prompt. Both stdio and HTTP advertise a concise operating contract during MCP initialization. Tool discovery supplies semantic parameter descriptions and output schemas; endpoint search results explain that downstream `endpointIds` inputs consume exact `endpoint.id` values, never names or FQDNs. Patch tools return stable non-retryable rejection codes with a corrective `nextAction`, and durable job/campaign results identify their valid next tool call.

Clients should still honor the following compatibility boundary: MCP hosts may present initialization instructions differently, so safety does not depend on those instructions alone. Input validation, allowlists, immutable plans, request identity, and mutation guards remain server-enforced.

## Local Run

```bash
npm ci
npm run build
npm run start
```

Generic MCP client config shape:

```json
{
  "mcpServers": {
    "action1": {
      "command": "node",
      "args": ["C:/Projects/Action1_MCP/dist/index.js"],
      "env": {
        "ACTION1_BASE_URL": "https://app.action1.com/api/3.0",
        "ACTION1_CLIENT_ID": "REDACTED",
        "ACTION1_CLIENT_SECRET": "REDACTED",
        "ACTION1_DEFAULT_ORG_ID": "OPTIONAL"
      }
    }
  }
}
```

## HTTP and Docker deployment

HTTP uses `POST /mcp` with a bearer token, and `GET /health` returns unauthenticated liveness only. A healthy container does not verify credentials or Action1 connectivity. Set the HTTP values in your private `.env` file using [.env.example](.env.example) as a template, then run:

```bash
npm run start:http
```

For remote access, set `MCP_PUBLIC_URL=https://action1-mcp.example.com` and terminate HTTPS at a reverse proxy. `MCP_PUBLIC_URL` is an origin, without a path prefix. The proxy must preserve the public Host, or use an explicitly listed `MCP_ALLOWED_HOSTS` value. Browser Origin remains restricted to the public origin. The server implements static bearer authentication, not an OAuth login flow; the client or connector must support sending that header.

Example configuration for a client supporting HTTP `url` and `headers` entries (adapt the schema to your client):

```json
{
  "mcpServers": {
    "action1": {
      "url": "https://action1-mcp.example.com/mcp",
      "headers": {
        "Authorization": "Bearer REPLACE_WITH_YOUR_MCP_BEARER_TOKEN"
      }
    }
  }
}
```

Build and start the read-only Docker deployment:

```bash
docker build -t action1-mcp:latest .
docker compose up -d
```

[compose.yaml](compose.yaml) uses a prebuilt image; `docker compose up --build` alone does not build it. In Portainer, make the image available on the deployment host and supply the environment variables in the stack editor. The container binds port 3000; `MCP_HOST_PORT` controls the published host port. For a second ingress such as a tunnel sidecar, use `MCP_ALLOWED_HOSTS=action1-mcp:3000`.

For execution, configure the reviewed policy and separate human credentials first, then use [compose.execution.yaml](compose.execution.yaml) as described in [the execution guide](docs/execution.md). Keep its persistent state volume across container replacements.

The optional same-origin [web administrator interface](docs/admin.md) is served at `/admin` when explicitly enabled. It uses a dedicated administrator credential and a persistent `ACTION1_ADMIN_CONFIG_DIR`; all Compose examples mount the admin volume but keep `ACTION1_ADMIN_ENABLED=false` by default. Policy changes are validated and audited, while security-boundary settings remain environment-only.

## Reporting tools

| Task                                                 | Start with                                                                                               |
| ---------------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| Check native group membership                        | `action1_list_endpoint_groups`, then `action1_list_group_members`                                        |
| Assess patch impact and deadline risk                | `action1_get_update_impact` and `action1_get_patch_readiness`                                            |
| Investigate CVEs and recorded controls               | `action1_list_vulnerabilities`, `action1_get_cve_exposure` and `action1_list_vulnerability_remediations` |
| Inspect scheduled deployments and individual results | `action1_list_automation_schedules` and `action1_get_automation_deployment_statuses`                     |
| Review saved report generation and rows              | `action1_list_reports` and `action1_get_report_status`                                                   |

Use the [paging and drilldown examples](docs/read-only-evidence.md) to continue these queries. Inventory reports follow upstream pages beyond 500 devices. Check `coverage`, `warnings` and any unknown counts before treating a result as complete.

### Inventory and investigation tools

- `action1_get_endpoint_ip`
  Pass the exact `id` from `action1_search_endpoints` as `endpointId`. This read bypasses the MCP's 30-second inventory cache and returns the latest IPv4 address [reported by Action1](https://github.com/Action1Corp/PSAction1#querying-endpoints) as `ipAddress`, or `null` if unavailable. It does not poll the device. `lastSeen` records the agent check-in and `retrievedAt` records the API read. Neither timestamps an IP change. Confirm the source of any specific connection separately in firewall logs.
- `action1_list_organizations`
- `action1_list_groups`
  Discover native groups including empty groups. The existing `groups` field lists names and `groupDefinitions` supplies IDs.
- `action1_search_updates_across_group`
  Search missing update names/vendors within a group, with severity filtering and `offset`/`endpointLimit` paging. Results are bounded by the endpoint sample and per-endpoint update limit. Endpoints are skipped only when relevant summary counts explicitly show zero. `hasMore` describes endpoint paging only. `endpointInventoryMayBeTruncated` and `missingUpdatesMayBeTruncated`, with warnings, flag potentially incomplete scans; an empty result is not proof that every update was checked.
- `action1_list_available_updates`
  Read the organization update catalog, optionally filtering by severity and approval status.
- `action1_search_endpoints`
  Search endpoint name, user, OS, status, and Action1 group membership with `offset`/`limit` paging. Both summary and full responses include the last reported `ipAddress` when available. Use `responseMode: "full"` for complete endpoint records. Action1 tracks vulnerabilities (CVEs) separately from missing updates. An endpoint can have critical vulnerabilities with zero critical missing updates.
- `action1_get_endpoint_patch_status`
  Return patch status, risk and the last reported `ipAddress` when available for one endpoint by ID or exact name.
- `action1_get_endpoint_missing_updates`
  Return detailed missing-update records for one endpoint, including package name, vendor, severity, approval status, release date, SLA status, outdated version, and reboot-related metadata.
- `action1_list_devices_missing_critical_updates`
  Return endpoints with missing critical updates, sorted by critical update count.
- `action1_report_group_critical_updates`
  Build a group-level critical update report. The report filters by Action1 group, lists affected endpoints, aggregates detailed update packages for a bounded set of endpoints (`minSeverity` defaults to `Critical`), checks recent automation history, and separates true patch/software deployment failures from unrelated maintenance failures such as `gpupdate`.
- `action1_get_automation_history`
- `action1_search_audit_trail`
  Searches are bounded by a required time window. Because Action1 ignores some unknown audit query parameters, this server pages audit records newest-first and applies time, user, event, and free-text filtering locally.
- `action1_find_automation_runner`
- `action1_summarize_patch_risk`
- `action1_list_stale_or_disconnected_endpoints`

Successful reporting tools return:

```json
{ "ok": true, "data": {}, "evidence": [], "warnings": [] }
```

Failed reporting tools return:

```json
{
  "ok": false,
  "error": {
    "code": "ACTION1_AUTH_FAILED|ACTION1_RATE_LIMITED|ACTION1_NOT_FOUND|ACTION1_PERMISSION_DENIED|ACTION1_API_ERROR|ACTION1_CONFIG_ERROR",
    "message": "Human-readable message",
    "retryable": true
  }
}
```

## Optional execution tools

Registered only by HTTP when `ACTION1_EXECUTION_ENABLED=true`; a valid policy and execution configuration are required at startup. Policy `enabled: true` is additionally required to list actions or prepare/dispatch new runs.

| Tool                                     | Purpose                                                                             |
| ---------------------------------------- | ----------------------------------------------------------------------------------- |
| `action1_list_approved_actions`          | List allowed actions, endpoint IDs, and exact parameter choices.                    |
| `action1_prepare_approved_run`           | Save an exact plan and return a human approval URL, valid for 15 minutes.           |
| `action1_execute_approved_action`        | In agent mode, replaces preparation with direct execution of an allowlisted action. |
| `action1_get_approved_run_by_request_id` | Recover a durable run after a client timeout without repeating the mutation.        |
| `action1_get_approved_run`               | Inspect the run and Action1 results; optional `endpointId` retrieves script output. |

Execution successes use `{ "ok": true, "data": ... }`; failures use the same `{ "ok": false, "error": { "code", "message", "retryable" } }` envelope as reporting and patch tools, with MCP `isError: true`.

In default human mode, the AI prepares requests and a human authorizes each submission in the browser. In agent mode, the authenticated AI calls the direct execution tool with the same target and parameter restrictions, without a browser step. `submitted` means Action1 accepted the request, not that it succeeded. Unknown outcomes require reconciliation in Action1 before any new request.

See [setup and safeguards](docs/execution.md) and [script/automation examples with policy files](docs/execution-examples.md).

## UI-enabled MCP tools (MCP Apps widgets)

This server includes optional UI-enabled MCP tools for hosts that support the official
[MCP Apps extension](https://modelcontextprotocol.io/extensions/apps/build)
(`ACTION1_WIDGETS_ENABLED=true`; disabled by default because some hosts render every
tool result as a large card). Widget-enabled tools attach a `ui://` HTML resource via
`_meta.ui.resourceUri` and return the complete widget envelope as `structuredContent`.
The complete `structuredContent` remains available when widgets are disabled. The
text channel is a smaller projection for model context; `responseMode: "full"`
restores the complete text envelope when supported by that tool.

Widget-enabled tools:

| Tool                                            | Widget                                                            |
| ----------------------------------------------- | ----------------------------------------------------------------- |
| `action1_search_endpoints`                      | Endpoint inventory table (search, filter chips, sortable columns) |
| `action1_list_devices_missing_critical_updates` | Endpoint inventory table                                          |
| `action1_list_stale_or_disconnected_endpoints`  | Endpoint inventory table                                          |
| `action1_get_endpoint_missing_updates`          | Missing-updates table with summary stat tiles                     |
| `action1_get_automation_history`                | Automation run status view (status chips, durations, targets)     |
| `action1_report_group_critical_updates`         | Group report (stat tiles, top updates, per-endpoint accordion)    |

All widgets are **read-only and pure display**: filtering and sorting happen
client-side inside the sandboxed iframe, no tool calls are made from the widget,
and approval actions live on a separate authenticated page. Widgets never receive
credentials.

Widget development:

```bash
npm run build:widgets     # vite → self-contained dist/widgets/<name>/index.html
npm run preview:widgets   # local preview harness with sample data (dev only)
npm run typecheck:widgets
npm run typecheck:admin
```

Widget sources live in `widgets/`; each builds to a single self-contained HTML
file (no external network access, deny-by-default CSP). Resources are registered
in `src/tools/registerWidgets.ts`.

Use the Docker/HTTP deployment for remote connectors. Widget rendering also requires MCP Apps support in the chosen host.

## Action1 API Paths

Centralized path definitions live in `src/action1/endpoints.ts`.

Documented starting paths:

- `POST /oauth2/token`
  Uses `application/x-www-form-urlencoded` with `client_id` and `client_secret`.
- `GET /organizations`
- `GET /endpoints/managed/{organization_id}`
  Queried with `fields=*` for endpoint patch, reboot, and group fields.
- `GET /endpoints/managed/{organization_id}/{endpoint_id}`
- `GET /endpoints/managed/{organization_id}/{endpoint_id}/missing-updates`
- `GET /updates/{organization_id}`
- `GET /users`
- `GET /audit/events`
- `GET /audit/events/{id}`
- `GET /reports/all`
- `GET /reportdata/{organization_id}/{report_id}/data`
- `GET /automations/schedules/{organization_id}`
- `GET /automations/instances/{organization_id}`

Automation execution/history paths remain adapter-backed so future Action1 path changes do not affect MCP tool code. The history adapter currently tries `/automations/instances/{organization_id}` first, then older discovery candidates, and returns a warning if none are confirmed.

References:

- [Action1 API docs](https://app.action1.com/apidocs/)
- [How Action1 API Works](https://www.action1.com/api-documentation/how-action1-api-works/)
- [Action1 Authentication](https://www.action1.com/api-documentation/authentication/)
- [MCP TypeScript SDK](https://github.com/modelcontextprotocol/typescript-sdk)

## Safety Model

- Stdio and default HTTP deployments expose reporting tools only.
- No generic raw API tool.
- Optional HTTP execution writes a local run journal and submits through human approval by default, or direct allowlisted execution in explicitly enabled agent mode.
- No arbitrary script execution.
- No generic Action1 POST/PATCH/DELETE capability; agent-mode submission is restricted to validated allowlisted instances.
- Tool inputs are bounded with `zod` schemas.
- Audit searches require explicit bounded time windows.
- Audit search supports ISO timestamps, Action1 timestamps such as `2026-05-18_10-15-00`, date-only values, and relative day phrases such as `yesterday` or `last sunday`.
- Result limits are enforced on every list/search tool.
- Request rate defaults to 25 RPM, below Action1's documented 30 RPM guidance.
- Tokens, client secrets, authorization headers, and credential-like values are redacted from logs and errors.
- Reporting tool names, status, and duration are logged to stderr. Execution requests and human decisions are recorded in the private run journal.

## Development

```bash
npm run build
npm test
npm run lint
npm run typecheck:widgets
npm run typecheck:admin
```

`npm test` excludes live integration tests. Run `npm run test:integration` separately for optional read-only Action1 validation; it skips unless `ACTION1_CLIENT_ID` and `ACTION1_CLIENT_SECRET` are present. Mocked execution tests do not prove tenant permissions or live dispatch behavior.
