# Web administrator interface

The optional administrator interface is served by the same HTTP process at `/admin`. It is a local control plane for the server's administrator-owned policy and non-secret operational settings; it is not an MCP tool and it does not provide a generic Action1 API proxy.

## Enablement and bootstrap configuration

The interface is disabled unless `ACTION1_ADMIN_ENABLED=true`. Configure these values through the deployment environment or secret manager:

```dotenv
ACTION1_ADMIN_ENABLED=true
ACTION1_ADMIN_USERNAME=administrator
ACTION1_ADMIN_PASSWORD=<a dedicated random password, at least 32 characters>
ACTION1_ADMIN_CONFIG_DIR=/app/admin-config
```

Use credentials dedicated to the admin UI. Do not reuse `MCP_BEARER_TOKEN`, `ACTION1_APPROVAL_PASSWORD`, or an Action1 API secret. The config directory must be writable persistent storage. The supplied Compose example mounts an `admin-config` volume while leaving the feature disabled by default.

When execution and the admin UI are both enabled, configure the human approval username and password even when the deployment ceiling is `agent`. This keeps the UI's safer human-mode choice usable after restart.

The admin boundary itself remains environment-controlled: credentials, Action1 client secrets and base URL, listener/public URL, MCP bearer token, allowed hosts, execution-state path, and the master `ACTION1_EXECUTION_ENABLED` switch are not editable in the UI. Keep the service behind the existing HTTPS ingress and restrict access to trusted administrators.

## First startup and managed files

When the admin UI is enabled and its config directory is empty, the server imports the existing configured execution and patch policy files, validates them, and records the result as the initial revision. Import does not modify the source files. After import, the managed copies in `ACTION1_ADMIN_CONFIG_DIR` are authoritative.

The server checks each revision against its recorded fingerprint before applying schema defaults. A mismatch blocks use of that revision, including startup if it is current, and prevents rollback to a changed snapshot. Restore the original files and matching metadata from a trusted backup with the service stopped.

`ACTION1_EXECUTION_POLICY` is optional when the admin interface is enabled. If it is omitted on an empty managed volume, revision 1 starts with execution and patching disabled so policy can be built through the UI. Keep the path for the first startup when importing an existing policy; it is no longer read after the managed revision exists.

The directory should be backed up with the service stopped or before a policy change. It contains administrator-owned policy, operational settings, revision snapshots, and audit metadata. Protect it as sensitive data: the directory is intended to have mode `0700` and files mode `0600`; never commit it or expose it through the web server.

The server holds `admin.lock` while it owns the managed directory. After an unclean stop, first confirm the old process or container is gone and inspect `CURRENT` plus any higher-numbered revision directory. Then remove only `admin.lock`; never delete `CURRENT` or revision history to bypass startup protection. A complete revision written just before a failed pointer swap remains audit evidence, and the next successful save safely advances past its number.

## Layout

| View              | Purpose                                                                  |
| ----------------- | ------------------------------------------------------------------------ |
| Overview          | Policy health, Action1 connectivity, and changes waiting for a restart.  |
| Action1 resources | Discovery catalog with approval status, plus the approved-action editor. |
| Global exclusions | Protected endpoint groups/endpoints and updates blocked across profiles. |
| Patching          | Global patch controls and the guided patch-profile editor.               |
| Advanced (JSON)   | The raw execution and patch policy documents.                            |
| Settings          | Non-secret operational defaults and guarded service restart.             |
| Revisions         | Immutable history and validated rollback.                                |

## Action1 discovery and policy editing

The UI can query visible organizations, scripts, automations, groups, and endpoints through fixed-purpose server routes. Discovery is on demand, cached briefly, and shows when data was fetched. It does not edit Action1 library content, accept arbitrary script text, or require `Manage Scripts`.

Every discovered script and automation shows whether it is already approved. Approval is matched on the Action1 resource type, organization, and source ID—never on display-name text, which administrators can rename freely. Each matching approval is listed inline with its scope and a direct link to edit it. Approving the same resource twice is permitted, because scopes and limits may intentionally differ, but requires confirming a warning that names the approvals that already exist.

Selecting an Action1 script or automation requires reviewing its resolved definition. The saved policy contains the Action1 identifier, exact scope and parameter restrictions, and the computed definition hash—not browser-supplied source. The server rechecks the definition and validates the complete candidate policy before saving it.

Invalid or stale submissions leave the active configuration untouched. A successful save is atomic and creates an immutable revision with the actor, timestamp, fingerprints, structured diff, and restorable snapshot. Rollback is itself a new validated revision; history is not rewritten or silently deleted.

### Approved actions and patch profiles

Three things are deliberately distinct, and the UI labels them separately:

- The **Action1 resource** — a script or automation that exists in the Action1 console, identified by its Action1 display name and source ID.
- The **approved action** — an MCP execution-policy entry that pins one Action1 resource by source ID and definition hash and limits where it may run. Its `MCP policy ID` is internal and generated from the display name; it is not an Action1 name. `patch-native`, for example, does not exist anywhere in the Action1 console.
- The **patch profile** — a policy entry that references approved actions by role and decides which updates are deployed and where.

Each approved-action card names all four identifiers under **Technical details**, shows which patch profiles reference it and in which role, and reports whether the pinned definition still resolves and matches. That check costs one Action1 API call per approved action against the configured rate limit, so it only runs when **Check Action1 definitions** is pressed.

The patch editor starts from the profile. A profile answers two separate questions:

- **Which updates are installed** — optional Action1 severity, update-type, and update-source allowlists; additional excluded update names and package IDs; catalog-approval requirement; and install delay. Profiles inherit the editable global update exclusions shown directly in the editor and cannot override them.
- **Where they are installed, and by what** — allowed groups, endpoint limit, execution window, and an approved action for each browser/reboot/diagnostic role, picked from approved actions in the same organization.

Under **Patching**, **Per-install limit** sets the maximum minutes for each installation in a new ordinary job. **Job dispatch window** controls how long the worker can submit new actions. Leave it blank to inherit the per-install limit. Submitted actions can continue after dispatch closes. See [dispatch and installation windows](patch-jobs.md#dispatch-and-installation-windows) for campaign limits and examples.

For workstation campaigns, choose **Critical** and **Important** under **Security severities** and retain catalog approval for native packages. **Endpoints per wave** sets an optional cap of 1–100 within the profile and campaign limits. **Retry temporary Windows download failures** allows one revalidated attempt after five minutes for a single fixed Windows package. Both controls can be left unset to preserve prior settings. Campaign reboots require separate permission in each plan. Review the [workstation example](../examples/patch/workstation-policy.example.json) alongside your existing protected groups, exclusions and reviewed actions.

The catalog-update path has **no Action1 automation behind it**. Earlier versions read the update rules from a saved automation used as a hash-pinned template; that coupling was invisible from the Action1 console and misleading in this UI, so it was removed. Profiles that still use it are marked legacy and migrate on save. See [patch jobs](patch-jobs.md).

Profile scope and approval scope are separate and both apply. A patch job runs against one requested group; that group must be listed on the profile, and every target endpoint must also be permitted by each referenced approved action's own allowlist. Whichever endpoint limit is lower applies. The profile card warns when a profile group is not covered by a role's approval, because that combination silently yields zero targets.

Global target exclusions are stored per Action1 organization. An excluded endpoint ID or membership in any excluded native Action1 group blocks every MCP mutation, including standalone scripts and automations, patching, diagnostics, and reboots. Read-only discovery still shows protected endpoints. Membership and policy are checked again before dispatch; unavailable or incomplete protection evidence fails closed. New configurations seed `*VMware*Tools*` and `*PDF*XChange*` as editable global update-name exclusions rather than relying on special code-level product checks. Profile editors show inherited global exclusions in disabled fields; redundant legacy copies are removed from the profile-specific lists during validation.

## Live changes and restart-required settings

Validated execution and patch policy changes take effect for new authorization checks without a restart. New global exclusions invalidate pending approvals and prevent future job steps from dispatching. They cannot cancel an Action1 request already submitted; submitted work remains monitored.

Some operational settings are persisted by the UI but require a service/container restart. The interface displays a restart-required warning and offers **Restart MCP server** in Settings. The endpoint requires the administrator password again, refuses the request while execution or patch work is active or unresolved, closes journals and locks cleanly, and exits with code 75. Docker `restart: unless-stopped`, systemd `Restart=on-failure`, or an equivalent supervisor must bring the process back up; without a supervisor the process stops instead of restarting. Follow [the execution recovery guidance](execution.md#durability-and-uncertain-outcomes) before manually recovering an unclean stop.

`ACTION1_EXECUTION_APPROVAL_MODE` is a deployment authority ceiling. If the environment value is `human`, the UI cannot select agent mode. If it is `agent`, the UI may select either mode. Approval-mode changes still require an external restart to become active. Moving toward agent mode requires password reauthentication and typed confirmation, and is refused while active campaigns, patch jobs, pending approvals, dispatches, or unresolved executions exist. Existing human approvals are never converted into direct executions.

The Overview distinguishes the deployment master switch from the managed execution-policy flag. An enabled policy is not reported as operational when `ACTION1_EXECUTION_ENABLED` was false at startup.

The server advertises Admin UI capabilities in `/admin/api/config`. This matters during an in-place build: the single-file Admin UI is read from disk on each request, while the Node process keeps its already-loaded server schema until restart. If a new UI is temporarily served by an older process, Global Exclusions displays a restart-required warning and disables saving instead of sending unsupported policy fields or rendering a blank page.

Profile-owned filters mirror Action1's current Deploy Update contract. Leaving every value selected stores no restriction and preserves existing profiles' behavior. The patch engine derives type and source from fresh missing-update records, includes those fields in the metadata fingerprint, and checks the configured allowlists again immediately before dispatch.

## Security and recovery checklist

- Keep `ACTION1_ADMIN_ENABLED=false` in read-only deployments.
- Use a dedicated administrator password and store it in the deployment secret manager.
- Put `/admin` behind HTTPS and an access-controlled ingress; do not publish it broadly.
- Keep the admin volume persistent across container replacement and include it in backups.
- Review the displayed resolved Action1 definition, exact organization, native group, endpoint scope, parameters, limits, and hash before saving an action.
- Use the revision history for rollback; do not manually delete policy or state files to recover from a bad change.
- After policy changes, verify effective behavior with the read-only inspection tools and check the service logs for redacted errors.

The interface does not change stdio behavior, the default read-only MCP deployment, or the human approval route when disabled.
