# Patch jobs: deploy, monitor, and verify

Patch jobs are an opt-in HTTP capability. Stdio and default HTTP stay read-only. The worker uses the same `Action1Client` as reporting and individual execution, sharing the default 25-RPM budget. No generic write, script-text, catalog approval, policy-edit, or reboot tool is added.

## Setup

1. Inspect the saved automation and both browser scripts with an administrator's read-only credential. Stop other processes sharing this credential during inspection to avoid independent rate limiters.

   ```bash
   npm run patch:inspect -- ORGANIZATION_ID AUTOMATION_ID CHROME_SCRIPT_ID EDGE_SCRIPT_ID "REPLACE_EXACT_ACTION1_GROUP_NAME" > patch-inspection.json
   ```

   The inspector prints **disabled** execution and patch policy candidates plus the resolved source definitions. It never changes Action1 or the runtime allowlist. Keep this file private; it contains script code. The file is gitignored.

2. Review the generated definitions, hashes, exact group, and limits. Merge the candidate `executionPolicy.actions` into your existing execution policy without removing other approved actions. Save the candidate `patchPolicy` as `patch-policy.json`. The [example](../examples/patch/patch-policy.example.json) shows the two profiles. If a separately reviewed reboot action should be available for targets that reach `pending_reboot`, add its execution-policy ID as `rebootActionId` on the profile.
3. After reviewing the scripts for reboot behavior and excluded-product changes, set `scriptsReviewedNoRebootOrExcludedProducts: true`. Set `browserProcessClosureApproved: true` only when the browser closures described below are acceptable. These are administrator settings; MCP tools cannot change them. Set the patch policy `enabled: true` and ensure the underlying execution policy is enabled.
4. Add `ACTION1_PATCH_POLICY=/absolute/path/patch-policy.json` to the existing execution-enabled HTTP deployment. In Docker, mount that file read-only and point the environment variable at the container path. Keep `ACTION1_EXECUTION_STATE_DIR` on its existing persistent volume. Jobs live under its `patch-jobs/` subdirectory. Do not run separate workers with the same credential or state directory.
5. Recreate the server/container. `action1_list_patch_profiles` should show both profiles. Use `endpointIds` to narrow the first job to one explicitly selected test workstation before group rollout. No recurring schedules are created.

Profiles can filter by severity, update type, source, name, package ID, catalog approval and install delay. Browser entries must be parameterless library **scripts**. Each batch targets one endpoint with at most 100 native packages. The profile limits distinct endpoints across the entire job (default 5, maximum 500).

## Dispatch and installation windows

**New ordinary jobs give each endpoint installation its own Action1 window.** With the default profile, a job started at 20:00 stops accepting submissions at 20:30. A deployment sent at 20:27 still gets 30 minutes for delivery, download and installation together. Action1 can continue work after the MCP dispatch deadline.

| Administrator setting            | Effect                                                                                                                                                                                          |
| -------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Profile `executionWindowMinutes` | Per-installation maximum in minutes (1–1440, default 30). For ordinary jobs a shorter approved browser or legacy automation limit takes precedence.                                             |
| Profile `dispatchWindowMinutes`  | Optional ordinary job dispatch period in minutes (1–1440). Omit to inherit `executionWindowMinutes`. Starts on `action1_start_patch_job`.                                                       |
| Campaign `windowMinutes`         | Separate hard deadline. A new installation must fit its full authorized action window, including after approval and throttling. Otherwise the server withholds it and records `patch_deadline`. |

Review both limits before starting work. To give a profile-owned Windows deployment 60 minutes while keeping dispatch open for 30 minutes, set `executionWindowMinutes` to 60 and `dispatchWindowMinutes` to 30. MCP callers cannot override either setting. Plans and individual approvals still expire after 15 minutes. The server checks the deadline again immediately before sending to Action1. Existing journaled steps, reboots and diagnostics keep their prior time limits.

At `deadline`, queued work is cancelled and pending approvals are revoked. Follow `nextAction` while `monitoring` is true. The worker retains reservations for unresolved submissions and allows up to 30 minutes for fresh inventory after the last ordinary installation settles. The job keeps its `deadline` state. Check individual endpoint results for verified completion.

## Update selection

A profile that owns its rules is authorized by **itself**: its organization, allowed groups, endpoint limit and execution window bound every native deployment. The patch engine synthesises an in-memory `native_updates` authorization from the profile. That authorization can never appear in an execution policy document, and its identifier is refused if it would shadow an approved action, so it is unreachable from the standalone execution tool. Because there is no Action1 object behind it, there is no definition hash to re-resolve; the run instead pins a fingerprint of the exact payload being dispatched, re-checked before dispatch.

The legacy template shape stays valid so existing immutable revisions remain rollbackable. A profile must carry exactly one of `updateSelection` or `nativeActionId`.

The strict adapter still accepts the observed filter shape for legacy profiles. It rejects unknown selectors, automatic catalog approval, and automatic reboot. The standalone execution tool cannot dispatch a `MatchingFilters` template: only patch jobs can compile it into bounded instances. Both the source definition and allowlist entry are checked again for each execution of a hash-pinned action.

Global update-name and package-ID exclusions apply before each profile's own exclusions. New policies seed `*VMware*Tools*` and `*PDF*XChange*`, preserving the prior protection while making it visible and editable in policy; no product is special-cased in code. `patch-critical` selects only records explicitly classified `Critical`; all other or unknown severities stay out of that job. A profile may allow installation of unapproved updates. The server never grants catalog approval. An approved-only template skips unapproved updates and refuses latest-fetching browser scripts, which cannot enforce exact approved versions.

Native deployments contain exact selected package IDs and version strings, with metadata fingerprints checked against fresh missing-update records before submission. Windows Update records sometimes use literal `Latest`; that value is allowed **only for the identified Windows Update package**, whose ID and full version metadata are captured and rechecked. Arbitrary application `latest`, ambiguous multi-version records, malformed records, and incomplete pagination are rejected. This Windows API representation cannot guarantee an immutable downloadable artifact; live pilot validation is still required.

### Browser review

Review the behavior of each script before allowing it to close browser processes. Check how it handles pending restarts and per-user installations. Successful exit alone cannot verify a browser update.

Chrome and Edge are routed away from the native package list. A critical-only job invokes a browser script only when an eligible critical update for that browser was found. These scripts fetch latest vendor releases, so the installed release may exceed the inventory target. Review this behavior before enabling them. Changes to either script invalidate its allowlisted hash.

## MCP workflow

| Tool                          | Behavior                                                                                                                                                            |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `action1_list_patch_profiles` | Show concise profiles, exact groups, and limits; set `includeEvidence` for complete policy details.                                                                 |
| `action1_plan_patch_job`      | Accept `profileId`, `groupName`, UUID `requestId`, and optional narrowing `endpointIds`; capture targets, updates, exclusions, and proposed steps without dispatch. |
| `action1_start_patch_job`     | Accept `jobId`; reserve endpoints and start the deadline. Repeated calls do not restart a job.                                                                      |
| `action1_get_patch_job`       | Read concise persisted progress; set `includeEvidence` for target baselines, packages, complete events, execution output, and verification evidence.                |
| `action1_stop_patch_job`      | Stop future dispatch and revoke pending approvals; already-submitted work may continue.                                                                             |

Example planning input:

```json
{
  "profileId": "patch-critical",
  "groupName": "REPLACE_EXACT_ACTION1_GROUP_NAME",
  "endpointIds": ["REPLACE_WITH_PILOT_ENDPOINT_ID"],
  "requestId": "GENERATE_A_FRESH_UUID"
}
```

Reuse a request UUID for identical retries, never for a different request. Plans and starts are serialized. Group membership is captured using native Action1 membership only (not AD groups), and checked again before dispatch. New members are not added to an existing job. Globally protected endpoints are omitted from group plans and reported by ID; an explicitly selected protected pilot is rejected. A globally protected requested group is rejected outright.

In **human mode**, the worker prepares individual runs and returns their approval URLs through `get_patch_job`. Only the authenticated human approval route dispatches them. Browser approval remains required for retries and diagnostics too. In **agent mode**, administrator-allowlisted steps can execute in the background. Ordinary patch jobs do not dispatch reboots; opt-in campaigns use the separately reviewed reboot path described below. A pending reboot ends further patch dispatch to that endpoint. When `rebootActionId` names a separately allowlisted reboot automation, that action may target the reserved endpoint only after the endpoint is marked `pending_reboot` and its patch steps have settled. Other standalone work remains blocked. Recheck the endpoint and use a new patch job after the reboot.

A reservation prevents overlapping patch jobs and standalone execution on an endpoint. Existing unresolved standalone runs prevent job start. Stopped, expired, and uncertain jobs retain reservations for still-unresolved submissions; they do not silently free a machine that may still be updating.

## Verification, recovery, and limits

Endpoint results distinguish `verified_current`, `pending_reboot`, `offline`, `failed`, `excluded`, and `awaiting_fresh_inventory`, alongside queued/running states. A `completed` job has verified-current or excluded-only endpoints; other settled jobs finish as `completed_with_residuals`. Examine endpoint states to distinguish exclusions from fully current inventory.

Verification needs complete post-run missing-update inventory and, for browsers, complete installed-version output. `last_seen` and successful submission alone are not proof of current inventory. The adapter accepts a post-completion `last_update_scan` timestamp, an observed scan-in-progress to success transition, or a successful post-completion inventory delta in which every exactly selected package disappears and no eligible update remains. Browser routes additionally require verified installed versions and reject per-user warnings, truncated output, unrelated disappearing records, and newly surfaced eligible updates. A zero-update initial sample is not proof of compliance. Action1 documents [real-time endpoint information rather than periodic assessment](https://www.action1.com/documentation/getting-started-with-action1/).

Offline targets remain pending until the deadline without blocking connected targets. The worker polls every 15 seconds, serializes ticks, and shares API throttling. GET errors defer checks; unknown submissions are never retried. Diagnostic output is bounded and redacted. It is evidence, not instructions.

For a blocked run, check `preflightFailure.stage`, `code` and `message` on the job step or run. A local rejection before the POST is `blocked`. A lost response after a possible submission stays `unknown` and requires reconciliation. A provider's `providerRetryable` flag describes the failed read only. The server never resubmits a blocked or uncertain request automatically.

For a failed native installation, the summary flags reported time limits, applicability messages and `0x800F081F` when present. Check the actual installed Windows build, fresh missing-update inventory and the relevant servicing logs before replanning. These hints do not establish the cause or authorize another attempt.

A confirmed MSI 1618 failure can receive one retry. The optional profile setting `retryTransientDownloads: true` also permits a retry after five minutes for a single fixed Windows package. The instance and exact endpoint must both report terminal failure. Complete, consistent structured results must identify one of [Microsoft's Windows Update errors](https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference) for loss of network access (`0x80246005`), service unavailability (`0x80244022`) or load shedding (`0x8024402D`). Text alone, a batch of packages, `Latest`, extra actions, incomplete evidence, monitoring timeouts, servicing failures and applicability conflicts cannot authorize a download retry.

Both retry paths share a single additional attempt. The worker journals a fresh request ID, the reason and any `retryAt` delay. Check `queuedRetries` on campaigns or the job's step summary. Other workstations can proceed during the delay. The worker rechecks scope, package identity, catalog eligibility, policy, definition hashes and time limits. Human mode requires new approval. If the retry fails, a separately configured diagnostic can still run.

Optionally upload and review [collect-patch-diagnostics.ps1](../examples/patch/collect-patch-diagnostics.ps1), inspect and allowlist it as a parameterless script, and set `diagnosticActionId` in both profiles. It collects service state, free space, pending reboot indicators, and bounded installer events; it makes no repairs. No diagnostic action is enabled by default. Additional repairs require separate allowlisting and a new explicitly requested action.

State is saved atomically with fsync before dispatch and includes the execution request ID. After a graceful server restart, monitoring resumes without redispatch. The existing fail-closed process lock remains: after a crash or forced shutdown, an operator must verify the prior process is stopped before removing stale execution and patch-job locks. Unknown submissions retain their reservation; reconcile them against Action1 history and exact run identity before any operator journal recovery. Do not simply delete an unknown job to allow another update run.

No Action1 schedules, deployment-stop calls, proactive notifications, or automatic repair scripts are created by these tools. Run-time closure approval, reboot authorization, and catalog approval are separate controls.

## Durable campaigns

Global update exclusions sit at the patch-policy root and apply to every profile. Omitting the field during migration seeds the prior VMware Tools and PDF-XChange protections; save empty arrays explicitly to remove them:

```json
{
  "globalUpdateExclusions": {
    "excludeNames": ["*VMware*Tools*", "*PDF*XChange*"],
    "excludePackageIds": []
  }
}
```

The four campaign tools are available on the opt-in HTTP patch service:

- `action1_plan_patch_campaign` accepts the same exact group, optional pilot endpoint IDs, profile and UUID request ID as job planning, plus `allowReboots` (default `false`). It immediately returns a durable ID in `planning` state while the server assembles inventory. It captures only members currently reported connected. Initially disconnected IDs are recorded as skipped and never join the campaign.
- `action1_start_patch_campaign` accepts only a fully `planned` campaign and requires the administrator's campaign switch. Agent mode dispatches reviewed patch actions; human mode prepares individual approval links. Reboot actions are possible only when the immutable plan has `allowReboots: true`.
- `action1_get_patch_campaign` accepts `campaignId` and optional `includeEvidence`. The default returns planning/execution state, immutable reboot permission, catalog-approval requirement, counts, wave/pass progress, deadline, permanently skipped IDs, recommended polling delay and pending approval links. Detailed evidence preserves the existing job/run views and excludes action bodies.
- `action1_stop_patch_campaign` revokes pending approvals and stops future dispatch. It does not cancel remote work or release unknown-submission reservations.

Add this optional object to the private patch policy. Existing policy files load with these defaults:

```json
{
  "campaigns": {
    "enabled": false,
    "maxEndpoints": 100,
    "windowMinutes": 720
  }
}
```

Set `campaigns.waveSize` to cap each wave independently of ordinary job size. The smallest of the profile limit, campaign limit and optional wave size applies. Omitting the field preserves the previous cap. The [disabled workstation example](../examples/patch/workstation-policy.example.json) uses 25 per wave, up to 100 connected workstations over 12 hours. Its explicit severity list selects Critical and Important. Keep the existing organization's allowlist, exclusions, approval requirements and reviewed action IDs when applying these fields.

Only one wave advances at a time. The worker admits one action per tick and reserves captured endpoints through catch-up and reconnect verification. The durable `planning` state lets clients poll a single ID while inventory is assembled. The final preflight shares one complete fleet read for membership and eligibility. Approval still requires a fresh check. The worker refreshes verified targets again when their wave settles.

Mixed profiles perform one catch-up pass for newly surfaced package IDs. Previously selected IDs stay in the attempt ledger even if metadata changes. Native-only profiles retain their frozen package list. A browser script that cannot honor a campaign's catalog approval requirement is listed as excluded, so unrelated Windows updates can proceed. Ordinary jobs still reject that incompatible configuration. An explicitly approved Chrome exception only applies to the reviewed Chrome script.

A summary/detail count disagreement produces `inventory_conflict` and no patch dispatch for that inventory. Empty eligible selections create no no-op automation. Unused plans expire after 15 minutes. Once a wave's remote work settles, verification has a 30-minute grace period. Remaining unverifiable records then finalize as residuals. Final campaign states are `completed`, `completed_with_residuals`, `deadline`, and `stopped`; an unused plan may become `expired`. Endpoint evidence additionally distinguishes `residual_failed`, `inventory_conflict`, `prerequisite_missing`, `reboot_unconfirmed`, `excluded_only`, and `unknown_execution`. Terminal Action1 endpoint outcomes are persisted in run journals as `succeeded` or `failed`; they do not establish fresh patch inventory.

Campaign reboots are disabled by default. They require immutable `allowReboots: true`, a separately reviewed prompted action limited to one endpoint, a connected Windows workstation, a current positive reboot flag and selected package work. The worker checks the flag again after reading package evidence. Script messages alone never authorize a reboot. Campaign and standalone runs share the organization-wide `rebootConcurrency` limit, which defaults to three. With reboots disabled, work requiring a restart remains pending.

After a verified campaign reboot the worker requeues only unsent steps explicitly deferred for that reboot, within the same wave. It rechecks the original package metadata, current eligibility and deadline before submission. Earlier successes, failures, rejected approvals and unknown submissions are never replayed by the reboot.

The server never approves updates in the Action1 catalog. That is distinct from approved-only installation: only a profile reporting `catalogApprovalRequired: true` filters installation to catalog-approved updates. Clients must not describe `automaticCatalogApproval: false` as proof of approved-only installation.

Completion requires fresh endpoint evidence. The pinned reboot must succeed, the endpoint must be connected with a cleared reboot flag, and `last_seen` must be newer than completion. A successful run that cannot be verified within 30 minutes becomes `reboot_unconfirmed`; its slot is released without an automatic retry. A prompt's configured countdown applies when an interactive user receives it; **Action1 can reboot immediately with nobody logged in**. It does not guarantee a 30-minute delay. See [Action1's reboot behavior](https://www.action1.com/documentation/updates-and-reboot-win/).

Group membership remains the source of scope authorization. Review unexpected members before deployment. Hostname conventions neither expand nor narrow an allowlist.

Rejections include `duplicate_endpoint_ids`, `endpoint_scope_mismatch`, `endpoint_protected`, `group_not_allowed`, `request_id_conflict`, `endpoint_reserved`, `plan_expired`, `inventory_incomplete`, `definition_changed`, and `execution_unresolved`, plus `request_rejected` for other policy/input failures. Safe responses identify the affected field, whether retry is permitted, bounded details such as rejected caller-supplied IDs, and a corrective `nextAction` where one exists. They do not return internal exception text, scripts or credentials.

`endpointIds` always means exact Action1 endpoint IDs returned in the `id` field from `action1_search_endpoints`; endpoint names and FQDNs are display/search values and are rejected as plan targets. Durable plan and status results expose the next valid start or status tool call so a client does not need an external workflow prompt to infer state transitions.

### Chrome revision and rollout gates

[update-chrome-validated.ps1](../examples/patch/update-chrome-validated.ps1) is a candidate parameterless Windows x64 library-script revision. It downloads before closing Chrome, attempts bounded WebRequest and BITS downloads, checks MSI format/product and trusted Google Authenticode signature, then closes Chrome and starts Windows Installer with reboot suppressed. It prints bounded diagnostics and the installer exit code. An installer monitoring timeout is unresolved work, not permission to rerun it. Per-user installations remain outside its update scope and prevent verified browser completion.

The worker does not upload or allowlist this file. Review and test the script on a controlled Windows device before approving it. Inspect the uploaded library definition with `execution:inspect` and verify its hash. Confirm that downloads, signature checks and installation succeed in your environment before a group rollout.

### Chrome latest-version script approval

A profile may explicitly set `chromeLatestScriptApproved: true` to use its existing hash-pinned Chrome script for the latest vendor release. This applies only to Chrome: native and Edge updates retain `requireCatalogApproval`. Chrome remains subject to critical/severity selection, exclusions, release-delay rules, exact action scope, script review and browser-process-closure approval. Planning, dispatch revalidation and campaign catch-up use the same selection rule. Installed Chrome must still pass browser-version and fresh-inventory verification.

Mixed profiles report `catalogApprovalRequired: false`, `nativeCatalogApprovalRequired` separately, and `chromeLatestScriptApproved: true`; clients must not describe these as catalog-approved-only deployments. The administrator UI exposes the explicit Chrome approval. The default is false, preserving prior policy behavior.

For opt-in routine native packages, see the [policy example, fixed-version workflow, API limitations and coverage matrix](action1-api-coverage.md). These profiles use a frozen package list across all waves. The legacy browser-routing and catch-up behavior above applies to existing profiles.
