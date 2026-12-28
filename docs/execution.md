# Human-approved Action1 execution

Execution is opt-in and HTTP-only. Stdio remains read-only. The default `human` mode prepares exact runs and requires browser approval. Administrators can explicitly select `ACTION1_EXECUTION_APPROVAL_MODE=agent` to let the authenticated MCP client execute allowlisted actions directly. There is no approve, raw request, policy-editing, or script-text MCP tool.

## Direct execution by the agent

Set `ACTION1_EXECUTION_ENABLED=true`, `ACTION1_EXECUTION_APPROVAL_MODE=agent`, the policy path, and persistent state directory. The policy must also be enabled. Human approval credentials are not required in agent mode; MCP bearer authentication remains required. Restart after changing the mode and refresh the client's tool discovery.

Agent mode exposes `action1_execute_approved_action` instead of `action1_prepare_approved_run`. Use the same `actionId`, exact `endpointIds`, `parameters`, and unique UUID `requestId`. It validates and submits immediately, returns the run state/ID without an approval link, and records the MCP requester rather than claiming human approval. Use `action1_get_approved_run` with the run ID and endpoint ID to retrieve results. Listing actions reports `approvalMode`.

Reviewed hashes, endpoint/group membership, parameter allowlists, per-run limits, current policy, shared rate limits, durable journaling, and no automatic POST retries still apply. Retry the same intended request only with the same UUID. Unknown outcomes require reconciliation before any new request. Pending human-mode runs are not automatically executed after a mode change and cannot be converted by reusing their request IDs. There is no browser approval route in agent mode. Set the mode back to `human` and configure human credentials to restore browser approvals.

Anyone with this deployment's MCP bearer credential can run its allowlisted actions in agent mode. The administrator controls eligible sources and targets; there is no separate per-run human gate. The browser-approval instructions below apply to the default human mode.

## What this release supports

- Existing Action1 library scripts, identified by script ID and pinned to a reviewed definition hash. Each parameter must have an administrator-approved list of exact values; all parameters must be supplied explicitly.
- Existing automation schedules containing reviewed script actions, reboot actions, or `deploy_update` actions with `scope: Specified` and fixed package versions. The run copies their reviewed actions into a new instance; it does not modify or trigger the saved schedule. Original schedule targets and retry settings are replaced with the exact approved endpoints and an administrator-controlled `retry_minutes` execution window (30 minutes by default).
- A strictly validated `MatchingFilters` update template may be inspected for [patch jobs](patch-jobs.md). Individual execution tools cannot run this broad template. Patch jobs compile its reviewed selection rules into exact endpoint/package instances, enforce configurable global and profile exclusions, and preserve catalog approval requirements.
- Automations can contain inline scripts or references to library scripts. Library references are resolved into script-text snapshots during review and preparation. Changes to referenced script content or relevant automation settings invalidate the hash.
- Existing Action1 update approval remains required. The service never approves patches in Action1. Broad update filters, update rings, software installation/uninstallation actions, unknown fields on actions, and silent automatic reboot configurations are rejected. These need separate dependency/target validation before support can be added.
- Policies allow explicit endpoint IDs, exact Action1 endpoint group names, or both. Each prepared run still contains explicit endpoint IDs, with at most 50 per run and a default limit of five. Wildcard scopes and the special `all` scope are not accepted.

No scripts, automations, policies, credentials, or production deployments are enabled by the example configuration.

## Authentication and deployment

HTTP now requires `MCP_BEARER_TOKEN`, including read-only deployments. Set a random value of at least 32 characters and configure the MCP client to send it as an `Authorization: Bearer` header. Set `MCP_PUBLIC_URL` to the public origin, for example `https://action1-mcp.example.com`. Host and browser Origin headers must match it. Reverse proxies must preserve that Host header. Paths under an origin prefix are not supported.

When one deployment is reached over more than one ingress path — for example a reverse proxy on the public name plus a tunnel sidecar dialling the container name directly — list the additional Host values in `MCP_ALLOWED_HOSTS`, comma separated, as bare `host` or `host:port` entries:

```
MCP_PUBLIC_URL=https://action1-mcp.example.com
MCP_ALLOWED_HOSTS=action1-mcp:3000
```

Only the Host header is widened. Origin remains pinned to `MCP_PUBLIC_URL`, because the extra entries exist for server-to-server callers that send no Origin at all, and accepting their origins would weaken DNS-rebinding cover for no gain. Bearer authentication applies to every ingress path regardless.

Use HTTPS through a trusted reverse proxy for remote access. Plain HTTP is accepted only for loopback public URLs. Human approvals use browser HTTP Basic authentication with a different password of at least 32 characters, plus a form CSRF token. Never give the human approval credential to the AI or its tools. Keep the approval origin out of proxies' credential/header logging. This release supports one MCP identity (`mcp-client`) and one named human approver; it does not claim individual attribution for users sharing the MCP credential.

Run one HTTP process with one execution state directory and one Action1 credential. Its reporting, authentication, execution, and polling calls share a rate budget (default 25 RPM, configuration maximum 29). Do not share the same credential with another deployment or run the inspection CLI concurrently under that credential: independent processes do not share the in-memory limiter. Use a separate read-only inspection credential or inspect while the service is stopped.

For the execution deployment, use a dedicated Action1 credential restricted to the intended organizations/endpoints, separate from existing read-only deployments. It needs `Run Automations`, the required view permissions, and `Use Scripts` for the selected library scripts **and the Ad Hoc Script scope**. Fixed script snapshots are sent inline to eliminate the mutable-library race. This means native per-script permissions alone cannot constrain dispatch: the server's administrator-owned allowlist is essential. Do not grant `Manage Scripts`, `Manage Automations`, or `Approve Updates` for this workflow. Confirm actual role behavior in a test organization before production activation.

Official references checked September 10, 2026:

- [Action1 API](https://app.action1.com/apidocs/): `GET /scripts/all/{scriptId}`, `GET /automations/schedules/{orgId}/{automationId}`, and `POST /automations/instances/{orgId}` with `name`, `retry_minutes`, `actions`, and explicit `endpoints`.
- [Action1 permissions](https://www.action1.com/documentation/permissions/): Run Automations, Use Scripts, and script/ad-hoc scopes.

## Review and configure an action

For a complete walkthrough from the Action1 console to policy entries and MCP requests, see [script and automation examples](execution-examples.md). Downloadable examples remain disabled and contain placeholder IDs and hashes.

Build the server and discover candidate IDs using the administrator CLI. These commands only read Action1:

```bash
npm run build
npm run execution:inspect -- list-scripts
npm run execution:inspect -- list-automations ORGANIZATION_ID
npm run execution:inspect -- script ORGANIZATION_ID SCRIPT_ID
npm run execution:inspect -- automation ORGANIZATION_ID AUTOMATION_ID
```

In the runtime container, use `node dist/execution/inspect.js` with the same arguments instead of the npm command. The CLI returns the definition hash and the resolved actions to review. If redaction hides part of the code, review that part in Action1 before approval. The hash still covers the original definition. A hash detects changes; it does not prove a script is safe. Review script behavior and external dependencies, including any downloaded code. Script code can itself reboot a machine even with Action1 automatic reboot disabled. Do not embed credentials in scripts or parameters; use reviewed endpoint-side credential mechanisms where needed.

Copy `execution-policy.example.json` to a local `execution-policy.json`. Add a reviewed entry, using the hash produced by the CLI:

```json
{
  "version": 1,
  "enabled": true,
  "rebootConcurrency": 3,
  "globalTargetExclusions": [
    {
      "organizationId": "ORGANIZATION_ID",
      "endpointIds": [],
      "groupNames": ["Never Touch"]
    }
  ],
  "actions": [
    {
      "id": "collect-service-status",
      "name": "Collect service status",
      "kind": "script",
      "sourceId": "SCRIPT_ID_FROM_ACTION1",
      "organizationId": "ORGANIZATION_ID",
      "definitionHash": "REPLACE_WITH_64_CHARACTER_HASH_FROM_INSPECTION",
      "allowedEndpointIds": ["TEST_ENDPOINT_ID"],
      "maxEndpoints": 1,
      "parameters": { "Service": ["Spooler"] }
    }
  ]
}
```

Use the actual script's parameter names and reviewed values. Scripts without parameters use `{}`. Automation entries use `"kind": "automation"` and `"parameters": {}`; their parameters are fixed in the reviewed automation. Configuration uses strict validation and rejects unknown keys. The example hash above intentionally fails validation until replaced.

`rebootConcurrency` is the organization-wide limit for independently tracked reboot runs and defaults to `3`. Native reboot actions and saved script or update actions with `reboot_options.auto_reboot` set to `"yes"` all require a user prompt, `maxEndpoints: 1` and one connected Windows workstation with current or durable patch-job pending-reboot evidence. Action1 may reboot immediately if nobody is logged in. Standalone runs, patch jobs and campaigns share the same limit.

Protect the policy as administrator-owned and mount it read-only for the runtime. Policy is reread during preparation, approval, and immediately before dispatch. Missing, invalid, disabled or changed policy blocks new dispatch. Set `enabled` to `false` to revoke future dispatch without restarting; it cannot stop a request already sent to Action1. If using a single-file Docker bind mount, replacing the host file by rename may leave the container on the old inode: recreate the container after an atomic replacement, or mount an administrator-managed policy directory instead. Verify the effective policy with `action1_list_approved_actions`.

Set these environment variables, using absolute local paths:

```text
ACTION1_EXECUTION_ENABLED=true
ACTION1_EXECUTION_POLICY=/absolute/path/execution-policy.json
ACTION1_EXECUTION_STATE_DIR=/absolute/path/execution-state
ACTION1_APPROVAL_USERNAME=admin
ACTION1_APPROVAL_PASSWORD=<different random password, at least 32 characters>
MCP_BEARER_TOKEN=<random token, at least 32 characters>
MCP_PUBLIC_URL=https://action1-mcp.example.com
```

Both the environment flag and policy `enabled: true` are required. Run `npm run start:http`. For Docker, build `docker build -t action1-mcp:latest .`, then opt in with `docker compose -f compose.yaml -f compose.execution.yaml up -d`. The override mounts the local policy read-only and a persistent named state volume. Keep the state volume when replacing the container. Configure secrets through your deployment's secret management; `.env` files are ignored by Git.

## Endpoint group permissions

Instead of maintaining endpoint IDs for each action, use `"allowedGroupNames": ["MCP Diagnostics", "Application Servers"]`. You can omit `allowedEndpointIds` when using groups. At least one of these lists must be nonempty. If both are configured, membership in either list grants scope; an explicitly allowed endpoint remains allowed even after removal from a group. The same fields work for scripts and saved automations.

Names match exactly, including case, within the action's `organizationId`. Only Action1's native `group_membership` field counts. AD security groups, fuzzy matches, wildcards and group IDs are not accepted. Execution verifies native membership again before dispatch. Administrators who can change membership or create/recreate a group with the same name can change the eligible scope. Use controlled group names and membership management.

The AI discovers candidate endpoints with reporting tools, then passes exact `endpointIds` to `action1_prepare_approved_run`. There is no “run on every current member” dispatch payload. New members can be selected in future requests without editing the policy; they never join a pending run automatically. Groups with more than 50 members require separately prepared and human-approved batches. `maxEndpoints` limits each run, not the total eligible group size.

`globalTargetExclusions` is an organization-scoped deny layer above every action allowlist. Exact endpoint IDs and native Action1 group names are supported; matching either blocks all MCP mutations while leaving read-only discovery available. Group exclusions also protect future members. Protection is checked during preparation, approval, and immediately before queued dispatch; a policy change invalidates pending authorization, and unavailable membership evidence fails closed.

Preparation and human approval preflight each fetch uncached organization inventory with `fields=*`, through the shared rate limiter. Missing, malformed or nonmatching membership blocks group-derived authorization. API errors, duplicate endpoint identities and inventory reaching the 2,000-endpoint scan limit fail closed. Endpoint-only authorization does not require group inventory. Membership is checked after endpoint identity validation during preflight, before dispatch is queued; Action1 provides no atomic membership-check-and-submit operation, so later upstream membership changes cannot be guaranteed to revoke an in-flight request. Policy and approval expiry are still rechecked after the dispatch rate-limit wait.

Existing endpoint-only policies continue to load. This schema adds default fields to the policy fingerprint, so pending runs prepared by an older image may be blocked after upgrade; prepare fresh approvals. See the [Check DNS Settings template](../examples/execution/check-dns-group-policy.example.json).

## Using approvals

1. AI calls `action1_list_approved_actions` and selects an allowed action.
2. AI calls `action1_prepare_approved_run` with `actionId`, exact `endpointIds`, `parameters`, and a new UUID `requestId`. Retries must reuse the request ID. Preparation makes read-only Action1 calls and stores a pending run; it cannot dispatch.
3. Open the returned `/approvals/<runId>` URL and authenticate as the human approver. Review exact endpoint IDs, code, parameters, update versions, reboot behavior and the 15-minute expiration. Click **Approve and run once** or **Reject**. Every run needs this interaction.
4. Approval rechecks policy, endpoint existence in the organization and definition hashes. It dispatches the stored snapshot with fixed targets. Concurrent clicks cannot submit twice. A plan changed or expired during preflight is blocked. Queued dispatch checks policy and expiration again after rate limiting.
5. AI calls `action1_get_approved_run` to read the Action1 instance and per-endpoint results. Supply an `endpointId` belonging to that run to retrieve script output and detailed results (up to 100 records, with a truncation flag). Reporting tools can independently refresh missing updates/patch status. Application health needs separately reviewed checks; an Action1 success result is not proof of application health.

Approval pages show the local run journal. The status MCP tool fetches upstream results on demand. Action1 may deliver to an endpoint that reconnects within the configured execution window. The MCP never automatically resubmits a run. A pending reboot, offline endpoint, missing result or failed installation must not be described as verified success. The run starts as `submitted` after acceptance. Status polling persists complete terminal endpoint results as `succeeded` or `failed` and returns detailed evidence separately. Terminal execution success does not establish current patch inventory.

The HTTP execution worker checks up to three unsettled reboot runs per pass, rotating through the queue at startup, every 30 seconds and before admitting a reboot. After observing terminal success, it opens a 30-minute verification window. The slot remains reserved until the worker sees a connected endpoint with a cleared reboot flag and a `last_seen` timestamp newer than completion, or until it records a timeout. If verification times out, the worker marks the reboot `unconfirmed` and releases the slot without resubmitting. An unknown submission keeps its reservation until reconciled.

## Durability and uncertain outcomes

Run journals contain reviewed script snapshots and approval attribution. They are written atomically with file and directory sync, using mode 0600 in a private directory. Treat the directory as sensitive, back it up, and keep it outside repositories. Journals are retained until an administrator archives them; there is no automatic retention deletion.

Before dispatch, the service durably records `dispatching`. There is no automatic retry for POST, including 429, timeouts or 5xx. A response lost after acceptance can make a run `unknown`; a crash while dispatching is recovered the same way. New runs use `MCP: Action name [first 8 characters of run UUID]` as the Action1 display name. The full UUID and exact submitted name remain in the journal; the status response includes `automationName`. Use the upstream instance ID when available and correlate the name, targets, and timestamps before requesting another run. The short suffix is a search aid, not a globally unique identifier. Older runs retain their original full-UUID names. This provides at-most-one dispatch attempt per approved run, not a promise of exactly-once execution by Action1.

The state directory has an exclusive process lock. After an unclean shutdown, startup refuses to break it automatically. Verify the old process/container is fully stopped, inspect uncertain Action1 submissions, and then remove only `execution.lock` from the state directory before restarting. Never delete journals or the state volume to bypass this protection. Interrupted preflight becomes `blocked`; interrupted dispatch becomes `unknown`.

Stop/cancel and rollback are not exposed in this release. If a submitted run must be stopped, use Action1's administrator console; stopping a run does not guarantee that already completed changes are undone.

## Validation before activation

Automated tests use mocked Action1 responses and a local HTTP server. They cover policy/definition changes, scope and parameter restrictions, CSRF/authentication, duplicate requests/clicks, expired approvals, POST failures, durable restart recovery, rate budgets and hostile pagination URLs. No live execution test is run automatically.

Before adding production actions, use one disposable/test endpoint and a reviewed diagnostic script. Check the native Action1 role, preview, approval, exact target, results and audit correlation. Then test a rejected request and a definition edit between preview and approval. Tenant execution has not been exercised by the implementation tests.

## Execution window

Each action can set `executionWindowMinutes` (integer 1–1440, default 30). It is sent to Action1 as `retry_minutes` and is included in policy fingerprints, action listings, previews and the durable payload. Agents cannot override it. This is Action1’s delivery/completion window, separate from the 15-minute human approval expiry and from HTTP request retries. An offline endpoint may execute when it returns within the window; revocation after submission cannot retract the upstream instance.

New requests use a positive window. Existing journals and submitted instances retain their original values and are never automatically replayed. Prepare a fresh request after confirming the old outcome. Pending approvals from before this policy-schema change may be blocked and need fresh preparation.

Library-script snapshots now include an explicit empty condition and its platform-appropriate language. Live Action1 initialization rejected a missing condition language even when there was no condition code. Existing script hashes from before this correction need fresh review because the resolved payload now includes these fields; the library script itself is not changed.
