# Read-only Action1 evidence

Start with `action1_list_organizations`. Copy an organization ID visible to the reporting credential. The examples use synthetic identifiers. All these tools run over stdio and HTTP. None starts an automation, approves a patch, changes a control or forces an endpoint refresh.

## Configure the reporting API

Keep `ACTION1_BASE_URL` on the regional URL ending in `/api/3.0`. Restart the server after changing `ACTION1_READ_API_VERSION`.

| Value  | Behavior                                                                                                                                                                                                                                                                     |
| ------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `3.0`  | Default. Send reporting GETs to the existing base URL.                                                                                                                                                                                                                       |
| `4.0`  | Use the same host and path prefix with `/api/4.0` for reporting GETs.                                                                                                                                                                                                        |
| `auto` | Probe authenticated `GET /api/4.0/enterprise` on first use. Select 4.0 for `etp_enabled=yes`, and 3.0 for `no`, a recognized legacy enterprise or an authenticated 404. Authentication errors and unexpected responses fail the read. A subsequent call can retry discovery. |

The reader shares OAuth and the request budget with the existing client. The default budget is 25 requests per minute. Administration, planning, dispatch and reconciliation keep their existing client. The reader accepts flat and nested version data and rejects conflicting fields. Reporting compatibility does not establish support for signed v4 automation submissions.

## 1. Check inventory coverage

Call `action1_summarize_patch_risk` with `{"includeEndpoints":true}`. A scan follows up to 20 pages of at most 500 devices. Some group tools use smaller limits. First windows with no read error can be cached for 30 seconds.

1. Check `coverage.complete`, `observedEndpointCount` and `reportedEndpointCount`. An exact count of `null` means the source could not establish that count. In a risk summary, `summary.observed` records known matches and `summary.unknown` counts missing signals.
2. In search, critical-device and stale-device lists, first follow `pagination.nextOffset` as `offset`. For free-text group update search, advance `offset` by `summary.pageSize` while `summary.hasMore` is true.
3. When the window is exhausted, pass `nextCursor` as `cursor` with the same tool, organization and filters. Reset `offset` to zero if the tool accepts it. Continue through empty filtered pages. A restart invalidates cursors.
4. Treat a continuation as a separate window. A null `nextCursor` ends paging. On a continuation, `complete` stays false because earlier rows are outside the response. Deduplicate IDs across windows. A changed inventory can move records during paging. Retry the original query after a failed page to obtain fresh totals.

When `modelRowsTruncated` is true, use the structured result or repeat that page with `responseMode: "full"` before advancing. Text summaries show up to 25 rows.

For exact group membership, use `action1_list_endpoint_groups`, then `action1_list_group_members` with `{"groupId":"group-1"}`. Native discovery includes empty groups. Planning tools that request `groupName` still require the exact name.

## 2. Check a specific update or a deadline

Use `action1_list_available_updates` or `action1_get_endpoint_missing_updates` for discovery. Copy the same row's `id` to `packageId` and its `versionId` to `versionId`. A display version cannot substitute for the version ID.

Call `action1_get_update_impact` with an optional native group restriction.

```json
{ "packageId": "pkg-1", "versionId": "ver-2", "groupId": "group-1", "limit": 50 }
```

Check `completeEndpoints` before using `affectedEndpointCount`. Page the organization's affected devices with `cursor` and version CVEs independently with `cveCursor` from `nextCveCursor`. The group filter retains only verified member IDs. Repository metadata and the affected-device list have separate permissions. Inspect `issues` if either read fails.

Call `action1_get_patch_readiness` for one to three distinct native groups and a deadline with a time zone.

```json
{ "groupIds": ["group-1"], "deadline": "2027-01-31T18:00:00-05:00", "severity": "Critical" }
```

The check combines up to 300 members per group by ID, scans up to 100 latest updates at the selected severity and checks up to five candidates with the earliest known SLA deadlines. Each candidate checks up to 100 affected endpoints. New lookups stop after 30 seconds or a rate-limit response. A request already in progress can take longer.

Inspect `scan`, `issues`, `complete` and each candidate's approval, deadline risk, connectivity, pending reboots and server status. Missing evidence can leave a decision unknown. An empty list cannot establish readiness. Deployment still requires the configured policy and fresh endpoint verification.

## 3. Investigate vulnerabilities

Call `action1_list_vulnerabilities` to find high-severity entries on the CISA Known Exploited Vulnerabilities list with overdue remediation.

```json
{ "severity": "High", "cisaKev": "Yes", "remediationStatus": "Overdue" }
```

Other filters include `endpointId`, up to 20 distinct `cveIds`, `remediable`, `remediationDaysMin` and `remediationDaysMax`. Check `nestedEvidencePartial` for shortened product or version lists. Use `action1_get_cve_exposure` with an explicit organization UUID and `cveId` for affected devices. Use `action1_list_vulnerability_remediations` with `cveId` for recorded compensating controls.

## 4. Trace a scheduled deployment

1. Find `automationId` using `action1_list_automation_schedules` with an optional name `query`.
2. Pass `automationId` to `action1_get_automation_deployment_statuses` for schedule-level results.
3. Copy `lastInstanceId` or a `runId` from `action1_get_automation_history` into `instanceId` for `action1_get_automation_instance_status`.
4. Page `action1_get_automation_instance_results` with that `instanceId`. Pass both `instanceId` and a returned `endpointId` to `action1_get_automation_endpoint_details`.

An unavailable history source leaves outcomes unknown. The detail reader returns selected step fields and excludes script bodies and raw output. Verify successful patching against current inventory.

## 5. Inspect saved reports

1. Use `action1_list_reports` with optional `query` or `categoryId`. This requires a visible organization. The saved definitions visible to the credential are enterprise-wide.
2. Supply `reportId` to `action1_get_report_status` for generation counters and categorized errors. A completed generation covers the requests Action1 sent. It cannot establish fleet coverage or scan freshness.
3. Use `action1_get_report_snapshot` with that `reportId`. Set `liveOnly: true` to keep confirmed live responses. This filter never starts another collection.
4. Pass a summary `rowId` as `parentRowId` with the same `reportId` to `action1_get_report_drilldown`. Row IDs apply only to the report. Only recognized status and count fields are shown.

See the [permission matrix](action1-api-coverage.md#coverage-matrix) for individual routes and the [Action1 MCP reference](https://github.com/Action1Corp/Action1-MCP/tree/11823ca202073efc9bbb42e4dc235e4aeed50970) for the upstream implementation reviewed.
