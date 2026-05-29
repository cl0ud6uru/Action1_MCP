# Action1 MCP Server

Read-only Model Context Protocol server for Action1 endpoint, patch, audit trail, and automation-history analysis.

V1 is an evidence and analysis layer only. It does not run automations, approve updates, deploy patches, execute scripts, or expose a generic Action1 API request tool.

## What It Does

The server exposes MCP tools that help answer:

- Who most likely ran a specific automation?
- Which devices are missing critical updates?
- Which endpoints are stale or disconnected?
- What is the patch risk summary for an organization?
- What evidence exists in Action1 audit trail and automation history?

## Required Action1 Permissions

Create a dedicated read-only Action1 API credential with the smallest useful role.

Include:

- View Audit Trail
- View Automations and History
- View Endpoints
- View Updates
- View Reports
- View Users
- View Dashboards, optional

Do not include for V1:

- Run Automations
- Manage Automations
- Approve Updates
- Manage Scripts
- Use Scripts
- Manage Endpoints
- Remote Connect
- Manage Software Repository

## Environment

Copy `.env.example` to `.env` and fill in the credential values:

```bash
ACTION1_BASE_URL=https://app.action1.com/api/3.0
ACTION1_CLIENT_ID=
ACTION1_CLIENT_SECRET=
ACTION1_DEFAULT_ORG_ID=
ACTION1_MAX_RPM=25
ACTION1_LOG_LEVEL=info
```

Secrets are read from environment variables only. They are not stored by the server.

## Local Run

```bash
npm install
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

## Tools

- `action1_list_organizations`
- `action1_search_endpoints`
  Search endpoint name, user, OS, status, and Action1 group membership. Returned endpoint facts include status, OS, last seen time, user, missing critical/other update counts, reboot-required state, and groups when Action1 returns those fields.
- `action1_get_endpoint_patch_status`
  Return patch status and risk for one endpoint by ID or exact name.
- `action1_get_endpoint_missing_updates`
  Return detailed missing-update records for one endpoint, including package name, vendor, severity, approval status, release date, SLA status, outdated version, and reboot-related metadata.
- `action1_list_devices_missing_critical_updates`
  Return endpoints with missing critical updates, sorted by critical update count.
- `action1_report_group_critical_updates`
  Build a group-level critical update report. The report filters by Action1 group, lists affected endpoints, aggregates detailed critical update packages for a bounded set of endpoints, checks recent automation history, and separates true patch/software deployment failures from unrelated maintenance failures such as `gpupdate`.
- `action1_get_automation_history`
- `action1_search_audit_trail`
  Searches are bounded by a required time window. Because Action1 ignores some unknown audit query parameters, this server pages audit records newest-first and applies time, user, event, and free-text filtering locally.
- `action1_find_automation_runner`
- `action1_summarize_patch_risk`
- `action1_list_stale_or_disconnected_endpoints`

Every successful tool returns:

```json
{ "ok": true, "data": {}, "evidence": [], "warnings": [] }
```

Every failed tool returns:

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
  Confirmed by live tenant testing as the automation execution/history path used by the history adapter.

Automation execution/history paths remain adapter-backed so future Action1 path changes do not affect MCP tool code. The history adapter currently tries `/automations/instances/{organization_id}` first, then older discovery candidates, and returns a warning if none are confirmed.

References:

- [Action1 API docs](https://app.action1.com/apidocs/)
- [How Action1 API Works](https://www.action1.com/api-documentation/how-action1-api-works/)
- [Action1 Authentication](https://www.action1.com/api-documentation/authentication/)
- [MCP TypeScript SDK](https://github.com/modelcontextprotocol/typescript-sdk)

## Safety Model

- Stdio transport only in V1.
- No generic raw API tool.
- No write tools.
- No arbitrary script execution.
- No Action1 POST/PATCH/DELETE capability exposed through MCP tools.
- Tool inputs are bounded with `zod` schemas.
- Audit searches require explicit bounded time windows.
- Audit search supports ISO timestamps, Action1 timestamps such as `2026-05-18_01-52-53`, date-only values, and relative day phrases such as `yesterday` or `last sunday`.
- Result limits are enforced on every list/search tool.
- Request rate defaults to 25 RPM, below Action1's documented 30 RPM guidance.
- Tokens, client secrets, authorization headers, and credential-like values are redacted from logs and errors.
- MCP tool calls are logged to stderr with sanitized inputs and status.

## Development

```bash
npm run build
npm test
npm run lint
```

Live Action1 validation is optional. Integration tests are skipped unless `ACTION1_CLIENT_ID` and `ACTION1_CLIENT_SECRET` are present in the environment.
