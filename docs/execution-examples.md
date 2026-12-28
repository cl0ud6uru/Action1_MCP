# Configure scripts and automations for human-approved runs

These examples connect an existing Action1 library script or saved automation to the MCP allowlist. Administrators create and review the Action1 content and policy. The AI selects an allowed action and exact endpoints; a human approves every run in the browser. No Action1 tags are needed.

Complete [authentication and deployment](execution.md#authentication-and-deployment) first. The examples do not activate execution or create anything in Action1. The JSON files configure this MCP server, not an Action1 import API.

| Example                         | Local policy template                                                                      | Action1 source                                                     |
| ------------------------------- | ------------------------------------------------------------------------------------------ | ------------------------------------------------------------------ |
| Parameterized diagnostic script | [script-policy.example.json](../examples/execution/script-policy.example.json)             | Library script with `Service` restricted to `Spooler` or `W32Time` |
| Fixed diagnostic automation     | [automation-policy.example.json](../examples/execution/automation-policy.example.json)     | Saved Run Script automation with `Service=W32Time`                 |
| Fixed update deployment         | [fixed-update-policy.example.json](../examples/execution/fixed-update-policy.example.json) | Saved Deploy Update automation with specific packages and versions |
| Prompted Windows reboot         | Administrator-owned policy entry                                                           | Saved, unscheduled native Reboot automation with a required prompt |

All templates use `enabled: false`, one placeholder endpoint, and an intentionally invalid placeholder hash. Replace IDs and the hash before loading the policy, even when disabled: startup validates the entire file. Keep only reviewed entries. Do not compute the hash from a local script file; use `execution:inspect`, which includes the source identity and resolved Action1 definition.

## 1. Create the diagnostic library script in Action1

Using an administrator with **Manage Scripts**, open **Configuration → Script Library → New Script**. Name it `MCP - Collect Windows service status`, select Windows/PowerShell, and upload [collect-service-status.ps1](../examples/execution/collect-service-status.ps1). Add a parameter named `Service`, type `String`, default `Spooler`. Leave reboot exit codes empty. Use the wizard's test step only on your chosen test Windows endpoint, then save the script. The test step executes code. See [Action1's script creation instructions](https://www.action1.com/documentation/add-edit-delete-scripts/).

The script reads service state and emits JSON. It never starts, stops, or restarts a service. It exits 0 when collection succeeds, including when the service is stopped, and 1 when collection fails. Interpret the returned `Status` separately from the exit code. Action1 supplies `$Service` from the library parameter; no `param()` declaration or embedded credential is required in this example.

Discover the library ID and inspect its resolved definition:

```bash
npm run execution:inspect -- list-scripts
npm run execution:inspect -- script ORGANIZATION_ID SCRIPT_ID
```

Use a separate read-only inspection credential, or stop the server while inspecting with its credential, so independent processes do not exceed the shared Action1 request budget. In a runtime container, substitute `node dist/execution/inspect.js` for `npm run execution:inspect --`.

Copy the script template to the ignored local policy path:

```bash
cp examples/execution/script-policy.example.json execution-policy.json
```

Replace `sourceId` with the library script ID, `organizationId` with its execution organization, `allowedEndpointIds` with the exact test endpoint ID, and `definitionHash` with the inspection result. Alternatively, replace `allowedEndpointIds` with `allowedGroupNames` containing exact native Action1 group names; see [group permissions](execution.md#endpoint-group-permissions). Find endpoint IDs with `action1_search_endpoints`; each preparation still targets exact IDs. Review the inspected code and parameters against the saved Action1 definition.

The template permits `Service=Spooler` or `Service=W32Time`. Remove either value if unnecessary. Every library parameter must be constrained in policy and explicitly supplied in the request, even if the library defines a default. Parameter names are case sensitive, must start with a letter, and can contain only letters, digits, or underscores (up to 64 characters). Credential-like names are rejected. A parameterless script uses `"parameters": {}` in policy and requests.

After review, set policy `enabled` to `true`, configure the execution environment described in [the setup guide](execution.md#review-and-configure-an-action), and start HTTP. Both activation switches are required. Have the agent call `action1_list_approved_actions`, then `action1_prepare_approved_run` with arguments like:

```json
{
  "actionId": "collect-service-status",
  "endpointIds": ["REPLACE_TEST_ENDPOINT_ID"],
  "parameters": { "Service": "Spooler" },
  "requestId": "00000000-0000-4000-8000-000000000011"
}
```

Generate a new UUID for each intended run, for example with `node -e 'console.log(require("node:crypto").randomUUID())'`. Reuse that UUID only when retrying the same preparation request. The sample UUID illustrates the shape; do not reuse it for subsequent runs.

Example agent prompt:

> Prepare Collect Windows service status for endpoint REPLACE_TEST_ENDPOINT_ID with Service=Spooler. Show me the exact target and approval link. After I approve, retrieve its result and report the service state.

Open the returned approval URL yourself and authenticate with the human approval credentials. Review the target, script, and parameters before approving. Never put those credentials into the agent prompt or MCP client configuration. Approval expires after 15 minutes.

To inspect output, call `action1_get_approved_run` with the actual returned run UUID:

```json
{
  "runId": "REPLACE_WITH_RETURNED_RUN_UUID",
  "endpointId": "REPLACE_TEST_ENDPOINT_ID"
}
```

This example's `runId` is intentionally a placeholder, not a valid request until replaced. Read `resultDetails` for output and errors. A local state of `submitted` only means Action1 accepted the instance.

## 2. Save an automation with fixed script parameters

Using an administrator with **Manage Automations** and access to the script, open **Automations → New Automation → Run Script**. Choose the library script from example 1 and explicitly set `Service=W32Time`. Disable automatic reboot, select only the test endpoint, name the automation `MCP - Collect Windows Time service status`, and choose **Not scheduled**. Save it for on-demand use. **Run Now** creates history rather than a reusable saved automation. See [Action1's automation creation instructions](https://www.action1.com/documentation/creating-an-automation/).

Inspect the saved automation, not a history instance ID:

```bash
npm run execution:inspect -- list-automations ORGANIZATION_ID
npm run execution:inspect -- automation ORGANIZATION_ID AUTOMATION_ID
```

Use [automation-policy.example.json](../examples/execution/automation-policy.example.json). Replace IDs and its own inspection hash. To allow both examples, append this entry to the existing policy's `actions` array instead of overwriting the script entry. Each `id` must be unique. Leave automation policy `parameters` as `{}`: the AI cannot override saved automation parameters.

After activation, prepare with:

```json
{
  "actionId": "collect-time-service-status",
  "endpointIds": ["REPLACE_TEST_ENDPOINT_ID"],
  "parameters": {},
  "requestId": "00000000-0000-4000-8000-000000000012"
}
```

The MCP copies reviewed actions into a new instance. It replaces the saved targets with the approved IDs and sets the administrator-controlled execution window (30 minutes by default); it does not start or edit the original schedule. Existing native schedules remain independent of MCP approvals, which is why this example uses **Not scheduled**. Referenced library scripts are resolved into pinned inline code. Editing either the automation or its referenced script requires fresh inspection and administrator review before replacing the hash and preparing a new run.

## 3. Allow a fixed update automation

Create a saved **Deploy Update** automation for a specific, already-approved update/version on one test endpoint, with no automatic reboot and **Not scheduled**. Inspect it as above. Use [fixed-update-policy.example.json](../examples/execution/fixed-update-policy.example.json) with that automation's ID and definition hash.

The current adapter only accepts a bounded deployment whose inspected action resembles the following. This is an illustration of resolved action fields, not a payload to submit manually:

```json
{
  "name": "Deploy reviewed update",
  "template_id": "deploy_update",
  "params": {
    "scope": "Specified",
    "packages": [{ "REPLACE_PACKAGE_ID": "1.2.3" }],
    "reboot_options": { "auto_reboot": "no" },
    "require_update_approval": "yes",
    "automatic_approve_updates": "no"
  }
}
```

Use the actual package ID and fixed version returned by inspection; `1.2.3` is illustrative. `latest`, wildcard versions, broad update filters, update rings, and software install/uninstall templates are unsupported by this individual execution path. [Patch jobs](patch-jobs.md) separately support the inspected `MatchingFilters` template by compiling it into bounded package selections. If inspection rejects a saved definition, it cannot be allowlisted merely by choosing a hash. Review its fields and adapter support first. Action1 update approval is separate from MCP human run approval; this server never approves catalog updates.

Prepare `actionId=deploy-reviewed-update` with the exact test endpoint, `parameters={}`, and a fresh request UUID. Review the package/version and reboot settings in the human approval page. After submission, check endpoint results and refresh missing updates independently. Automatic reboot being disabled does not mean the installed update will not require a later reboot.

## 4. Allow an explicitly targeted Windows reboot

Create a saved native **Reboot** automation with no schedule and no saved endpoints. Enable the user message, supply nonempty warning text, and choose a countdown of at least one minute. Inspect the saved automation and add it to the execution policy as an `automation` with `parameters: {}`. Use `allowedGroupNames` or exact endpoint IDs for eligibility and keep `maxEndpoints` small; setting it to `1` enforces one workstation per request.

The adapter rejects silent native reboots. Action1 returns the prompt fields both at the reboot-action level and inside `reboot_options`; the two copies must agree. The MCP replaces saved targets with the exact `endpointIds` in the request, rechecks group-derived authorization before submission, and does not create or modify an Action1 schedule. Keep patch-job automatic reboot disabled so patch deployment and disruptive restart authorization remain separate decisions. A patch profile may name this policy entry with `rebootActionId`; that permits only this pinned reboot action to overlap an active job, only for one of its targets already marked `pending_reboot` with no unsettled patch step.

## Troubleshooting

| Symptom                            | Check                                                                                                                                                                                         |
| ---------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Execution tools absent             | Use HTTP and set `ACTION1_EXECUTION_ENABLED=true`; stdio always remains read-only.                                                                                                            |
| Approved action list empty         | Check the effective policy's `enabled` value and `actions`.                                                                                                                                   |
| Startup rejects a template         | Replace every placeholder, especially the hash; validation runs even when policy is disabled.                                                                                                 |
| Inspection fails                   | Verify source kind, organization/ID, view permissions, and supported definition fields in [snapshot.ts](../src/execution/snapshot.ts). The CLI intentionally emits a generic failure message. |
| Preparation rejected               | Match exact endpoint IDs, all parameter names/values, and the latest reviewed definition hash.                                                                                                |
| Run becomes `blocked`              | Recheck policy, source definition, endpoint access, and expiry, then prepare a new request after review.                                                                                      |
| Run becomes `unknown`              | Inspect Action1 history using the returned `automationName` and instance ID before any new submission. Never retry automatically.                                                             |
| New policy not reflected in Docker | Recreate after replacing a single bind-mounted policy file by rename, or use an administrator-managed directory mount.                                                                        |

These are setup examples, not live-validated tenant configurations. Start with the diagnostic script and one test endpoint. [The execution guide](execution.md#durability-and-uncertain-outcomes) covers state retention, process locks, and recovery.
