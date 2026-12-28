import { z } from "zod";
import { securitySeverities } from "../patch/policy.js";
import { sanitizeObject } from "../security/redact.js";
import type { Endpoint } from "../types.js";
import type { Action1Client } from "./client.js";
import { readPage, safeSegment, scoped, verifyOrganization } from "./readPage.js";
import {
  affectedPage,
  EvidenceReads,
  groupTargets,
  updateId,
  versionEvidence,
} from "./updateImpact.js";

export const readinessSchema = z.strictObject({
  organizationId: safeSegment.optional(),
  groupIds: z
    .array(safeSegment)
    .min(1)
    .max(3)
    .refine((ids) => new Set(ids).size === ids.length)
    .describe(
      "One to three distinct native Action1 group IDs. Membership is combined by endpoint ID.",
    ),
  deadline: z.iso
    .datetime({ offset: true })
    .describe("Deadline with timezone, for example 2027-01-31T18:00:00-05:00."),
  severity: z
    .enum([...securitySeverities, "Other"])
    .default("Critical")
    .describe("Exact severity category."),
  includeUnknown: z
    .boolean()
    .default(true)
    .describe("Include candidates with incomplete membership or decision evidence."),
});

const missingUpdate = scoped.extend({
  id: updateId,
  name: z.string().min(1).max(512),
  reboot_needed: z.string().max(64).nullish(),
  versions: z.array(z.unknown()).length(1),
});

function slaTime(raw: string | null) {
  if (!raw) return null;
  // Action1 uses UTC for the compact underscore timestamp and unzoned SLA fields.
  const iso = raw.replace(/_(\d\d)-(\d\d)-(\d\d)$/, "T$1:$2:$3");
  const withZone = /^\d{4}-\d{2}-\d{2}$/.test(iso)
    ? iso + "T00:00:00Z"
    : /T\d\d:\d\d(:\d\d(\.\d+)?)?$/.test(iso)
      ? iso + "Z"
      : iso;
  return z.iso.datetime({ offset: true }).safeParse(withZone).success ? Date.parse(withZone) : null;
}

function parseCandidate(raw: unknown, organizationId: string) {
  const row = missingUpdate.parse(raw);
  verifyOrganization(row, organizationId);
  const version = versionEvidence(organizationId, row.id, row.versions[0]);
  return {
    packageId: row.id,
    name: row.name,
    rebootNeeded: row.reboot_needed ?? null,
    ...version,
    securityCves: version.securityCves?.slice(0, 25) ?? null,
    securityCveCount: version.securityCves?.length ?? null,
    slaTime: slaTime(version.updateSlaDeadline),
  };
}

function summarizeTargets(members: Endpoint[], complete: boolean) {
  const offline = members.filter((m) => /^(disconnected|offline)$/i.test(m.status ?? ""));
  const servers = members.filter((m) => /server/i.test(m.os ?? ""));
  const reboots = members.filter((m) => m.rebootRequired);
  const unknown = members.filter(
    (m) =>
      !/^(connected|disconnected|online|offline)$/i.test(m.status ?? "") ||
      m.rebootRequired === undefined ||
      !m.os ||
      /^unknown$/i.test(m.os),
  );
  const ids = (rows: Endpoint[]) => rows.slice(0, 10).map((m) => m.id);
  return {
    complete,
    affectedCount: complete ? members.length : null,
    observedAffectedCount: members.length,
    affectedIds: ids(members),
    offlineCount: offline.length,
    offlineIds: ids(offline),
    serverCount: servers.length,
    serverIds: ids(servers),
    rebootCount: reboots.length,
    rebootIds: ids(reboots),
    unknownCount: unknown.length,
    unknownIds: ids(unknown),
    idsTruncated: members.length > 10,
  };
}

const scanLimit = 100;
const impactLimit = 5;

export async function getPatchReadiness(
  client: Action1Client,
  organizationId: string,
  input: z.infer<typeof readinessSchema>,
) {
  safeSegment.parse(organizationId);
  const { groupIds, deadline, severity, includeUnknown } = readinessSchema.parse(input);
  const now = Date.now();
  const reads = new EvidenceReads();
  const groups = await groupTargets(client, organizationId, groupIds, reads);
  const page = await reads.collect("updates", organizationId, () =>
    readPage(
      client,
      `updates/${encodeURIComponent(organizationId)}`,
      { security_severity: severity, only_latest: "yes" },
      0,
      scanLimit,
    ),
  );
  const options = [];
  const seen = new Set<string>();
  let complete = groups.complete && page?.nextOffset === null;
  for (const raw of page?.items ?? []) {
    try {
      const item = parseCandidate(raw, organizationId);
      const key = JSON.stringify([item.packageId, item.versionId]);
      if (seen.has(key) || (item.securitySeverity && item.securitySeverity !== severity)) {
        complete = false;
        continue;
      }
      seen.add(key);
      options.push(item);
    } catch {
      complete = false;
    }
  }
  if (options.length !== page?.items.length && page)
    reads.issues.push({ source: "updates", code: "inconsistent_rows" });
  options.sort((a, b) => (a.slaTime ?? Infinity) - (b.slaTime ?? Infinity));
  const candidates = [];
  let checked = 0;
  if (options.length > impactLimit) complete = false;
  for (const { slaTime: due, ...update } of options.slice(0, impactLimit)) {
    if (reads.stopped || !groups.members.size) break;
    const { packageId, versionId, effectiveApproval } = update;
    const impact = await reads.collect(
      "affectedEndpoints",
      packageId,
      () => affectedPage(client, organizationId, packageId, versionId, 0, 100),
      versionId,
    );
    if (impact) checked++;
    const matched = impact?.endpoints.flatMap((e) => groups.members.get(e.id) ?? []) ?? [];
    const targets = summarizeTargets(matched, groups.complete && impact?.nextOffset === null);
    if (!matched.length && targets.complete) continue;
    const deadlineRisk =
      due === null
        ? "unknown"
        : due < now
          ? "overdue"
          : due <= Date.parse(deadline)
            ? "due_by_deadline"
            : "after_deadline";
    const unknown =
      !targets.complete ||
      !!targets.unknownCount ||
      !effectiveApproval ||
      !update.securitySeverity ||
      !update.version ||
      !["Never", "Always", "Possibly"].includes(update.rebootNeeded ?? "") ||
      due === null;
    const decisionState = !matched.length
      ? "unknown"
      : effectiveApproval === "Declined"
        ? "blocked"
        : unknown
          ? "unknown"
          : effectiveApproval === "Approved" &&
              !targets.offlineCount &&
              !targets.rebootCount &&
              !targets.serverCount &&
              update.rebootNeeded === "Never"
            ? "ready"
            : "review";
    const evidencePartial = unknown || (update.securityCveCount ?? 0) > 25;
    if (evidencePartial || targets.idsTruncated) complete = false;
    // An unavailable source must stay visible even when ordinary unknowns are hidden.
    if (!includeUnknown && decisionState === "unknown" && impact) continue;
    candidates.push({ ...update, deadlineRisk, decisionState, evidencePartial, targets });
  }
  return sanitizeObject({
    organizationId,
    groupIds,
    deadline,
    severity,
    includeUnknown,
    targetCount: groups.complete ? groups.members.size : null,
    observedTargetCount: groups.members.size,
    groupComplete: groups.complete,
    scan: {
      reportedTotal: page?.total ?? null,
      scanned: page?.items.length ?? 0,
      scanLimit,
      impactLimit,
      checked,
      order: "earliest_known_sla",
    },
    candidates,
    complete: complete && !reads.issues.length,
    issues: reads.issues,
    retrievedAt: new Date().toISOString(),
    sourceFreshness: "unknown",
  });
}
