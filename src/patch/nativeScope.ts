import { z } from "zod";
import type { Action1Client } from "../action1/client.js";
import { fingerprint, identifier } from "../execution/policy.js";
import { ExecutionRejection } from "../execution/rejections.js";
import type { PatchJob } from "./service.js";
import { nativeGroups, time } from "./evidence.js";
import type { PatchProfile } from "./policy.js";

export function checkPlanScope(profile: PatchProfile, input: PatchJob["input"]): void {
  if (input.groupName && !profile.allowedGroupNames.includes(input.groupName))
    throw new ExecutionRejection("group_not_allowed", "Exact group is not permitted by profile");
  if (!input.groupName && (!profile.nativePackagesOnly || !input.endpointIds?.length))
    throw new ExecutionRejection(
      "patch_scope_required",
      "Choose an exact group or explicit native endpoint IDs",
    );
  if (input.packageIds && !profile.nativePackagesOnly)
    throw new ExecutionRejection(
      "native_profile_required",
      "Exact package selection requires a native-only profile",
    );
}

export async function resolveNativeScope(
  client: Action1Client,
  profile: PatchProfile,
  groupName: string | undefined,
  rows: Record<string, unknown>[],
  endpointIds?: string[],
) {
  const path = `endpoints/groups/${encodeURIComponent(profile.organizationId)}`;
  const groups = await client.getAllPages<unknown>(path, { limit: 100 }, 2000, true);
  if (groups.length >= 2000) throw new Error("Group inventory may be truncated");
  const definitions = groups.map((g) => z.object({ id: identifier, name: z.string() }).parse(g));
  if (new Set(definitions.map((g) => g.id)).size !== definitions.length)
    throw new Error("Duplicate native group identity");
  const requested = new Set(endpointIds);
  const names = groupName
    ? [groupName]
    : [
        ...new Set(
          rows
            .filter((row) => requested.has(String(row.id)))
            .flatMap(nativeGroups)
            .filter((name) => profile.allowedGroupNames.includes(name)),
        ),
      ].sort();
  const covered = new Set<string>();
  const membership = [];
  for (const name of names) {
    const matches = definitions.filter((g) => g.name === name);
    if (matches.length !== 1)
      throw new ExecutionRejection("patch_scope_changed", "Ambiguous or missing native group");
    const group = matches[0]!;
    const contents = await client.getAllPages<unknown>(
      `${path}/${encodeURIComponent(group.id)}/contents`,
      { limit: 100 },
      2000,
      true,
    );
    const members = contents.map((row) => z.object({ id: identifier }).parse(row).id).sort();
    if (members.length >= 2000 || new Set(members).size !== members.length)
      throw new Error("Group inventory truncated or ambiguous");
    const reported = rows
      .filter((row) => nativeGroups(row).includes(name))
      .map((row) => String(row.id))
      .sort();
    if (fingerprint(members) !== fingerprint(reported))
      throw new ExecutionRejection("endpoint_scope_mismatch", "Group membership is inconsistent");
    const selected = endpointIds ? members.filter((id) => requested.has(id)) : members;
    for (const id of selected) covered.add(id);
    membership.push({ ...group, memberHash: fingerprint(selected) });
  }
  const invalidEndpointIds = endpointIds?.filter((id) => !covered.has(id));
  if (invalidEndpointIds?.length || !names.length)
    throw new ExecutionRejection(
      "endpoint_scope_mismatch",
      "Endpoint outside permitted native groups",
      { invalidEndpointIds },
    );
  return { groups: membership };
}

export function nativePackageEvidence(job: PatchJob) {
  return {
    packagesNotPending: job.input.packageIds
      ? job.targets.flatMap((t) => {
          const ids = job.input.packageIds!.filter(
            (id) => !t.baseline.updates.some((u) => u.id === id),
          );
          return ids.length
            ? [{ endpointId: t.id, packageIds: ids, reason: "Not pending at preview" }]
            : [];
        })
      : [],
    packageResults: job.targets.flatMap((target) => {
      const steps = job.steps.filter((s) => s.endpointId === target.id && s.kind === "native");
      const latest = new Map(steps.map((step) => [step.updates[0]!.id, step]));
      const skipped = new Map(
        job.excluded.filter((e) => e.endpointId === target.id).map((e) => [e.update.id, e.reason]),
      );
      return target.baseline.updates.map((update) => {
        const step = latest.get(update.id);
        const verification = target.verification;
        let outcome: string = step?.state ?? "deferred";
        if (step?.state === "succeeded") {
          const verified =
            verification &&
            verification.connected &&
            !verification.inventoryConflict &&
            /^(SUCCESS|COMPLETED)$/i.test(verification.scanStatus) &&
            time(verification.checkedAt) >= time(step.completedAt) &&
            !verification.updates.some((u) => u.id === update.id);
          outcome = verified ? "verified" : "awaiting_fresh_inventory";
        }
        if (!step || step.state === "cancelled" || step.state === "queued") {
          if (target.state === "offline") outcome = "offline";
          else if (target.state === "pending_reboot") outcome = "pending_reboot";
          else if (!step || step.state === "cancelled" || job.state === "blocked")
            outcome = "deferred";
        }
        return {
          endpointId: target.id,
          packageId: update.id,
          version: update.version,
          approval: update.approval,
          outcome,
          reason: skipped.get(update.id) ?? step?.error ?? target.note,
          runId: step?.runId,
        };
      });
    }),
  };
}
