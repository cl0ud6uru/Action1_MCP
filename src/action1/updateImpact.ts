import { z } from "zod";
import { Action1Error } from "../errors.js";
import { packageIdentifier } from "../patch/policy.js";
import { sanitizeObject } from "../security/redact.js";
import { normalizeEndpoint, parseSecurityCves } from "../services/normalize.js";
import type { Endpoint } from "../types.js";
import type { Action1Client } from "./client.js";
import { normalizeReadVersion } from "./compatibility.js";
import {
  pageCursor,
  pageOffset,
  readPage,
  safeSegment,
  scoped,
  verifyOrganization,
} from "./readPage.js";

// Catalog IDs may contain spaces, commas and parentheses. Only accept a single path segment.
export const updateId = packageIdentifier.refine((id) => !/[\\/%#\p{Cc}\p{Cs}]/u.test(id));
const text = z.string().max(512);
const identity = scoped.extend({ id: safeSegment, name: text.min(1) });
const approval = z.enum(["Approved", "Declined", "New"]);
const versionSchema = scoped.extend({
  id: updateId,
  // Enterprise package versions can be shared. The request always uses a concrete org.
  organization_id: z.preprocess((value) => (value === "all" ? null : value), safeSegment.nullish()),
  package_id: updateId.optional(),
  version: text.nullish(),
  security_severity: text.nullish(),
  release_date: text.nullish(),
  update_type: text.nullish(),
  update_sla_deadline: text.nullish(),
  update_sla_status: text.nullish(),
  minimum_required_agent_version: text.nullish(),
  approval_status: text.nullish(),
  scoped_approvals: z
    .array(
      z.object({
        type: z.enum(["Organization", "Enterprise"]).optional(),
        organization_id: safeSegment.nullish(),
        status: text.nullish(),
      }),
    )
    .max(1000)
    .nullish(),
  security_CVE: z.union([z.string().max(500_000), z.array(text).max(10_000)]).nullish(),
  security_cves: z.union([z.string().max(500_000), z.array(text).max(10_000)]).nullish(),
});

function verify(valid: boolean): void {
  if (!valid)
    throw new Action1Error(
      "ACTION1_API_ERROR",
      "Action1 returned inconsistent update or group evidence.",
    );
}

export class EvidenceReads {
  readonly issues: { source: string; code: string; id?: string; versionId?: string }[] = [];
  private readonly stopAt = Date.now() + 30_000;
  stopped = false;

  // Finish the active request under the client's timeout. Do not start another
  // lookup after throttling or expiration, or discard the preceding evidence.
  async collect<T>(
    source: string,
    id: string,
    read: () => Promise<T>,
    versionId?: string,
  ): Promise<T | null> {
    if (this.stopped) return null;
    if (Date.now() >= this.stopAt) {
      this.issues.push({ source, code: "time_budget" });
      this.stopped = true;
      return null;
    }
    try {
      return await read();
    } catch (error) {
      if (error instanceof Action1Error) {
        if (error.code === "ACTION1_AUTH_FAILED" || error.status === 401) throw error;
        if (error.code === "ACTION1_RATE_LIMITED" || error.status === 429) this.stopped = true;
      }
      const code = error instanceof Action1Error ? error.code : "invalid_or_unavailable";
      this.issues.push({ source, code, id, ...(versionId ? { versionId } : {}) });
      return null;
    }
  }
}

async function groupDefinition(client: Action1Client, organizationId: string, groupId: string) {
  const path = `endpoints/groups/${encodeURIComponent(safeSegment.parse(organizationId))}/${encodeURIComponent(safeSegment.parse(groupId))}`;
  const row = identity.parse(await client.get(path));
  verifyOrganization(row, organizationId);
  verify(row.id === groupId);
  return { path, group: { id: row.id, name: row.name } };
}

async function memberPage(
  client: Action1Client,
  organizationId: string,
  path: string,
  offset: number,
  limit: number,
) {
  const { items, total, nextOffset } = await readPage(
    client,
    `${path}/contents`,
    { fields: "*" },
    offset,
    limit,
  );
  const seen = new Set<string>();
  const members: Endpoint[] = items.map((item) => {
    const row = identity.parse(item);
    verifyOrganization(row, organizationId);
    verify(!seen.has(row.id));
    seen.add(row.id);
    const {
      status,
      os,
      rebootRequired,
      lastSeen,
      updateStatus,
      missingCriticalUpdates,
      missingOtherUpdates,
    } = normalizeEndpoint(item);
    return {
      id: row.id,
      name: row.name,
      status,
      os,
      rebootRequired,
      lastSeen,
      updateStatus,
      missingCriticalUpdates,
      missingOtherUpdates,
    };
  });
  return { members, total, nextOffset };
}

export async function getGroupMembers(
  client: Action1Client,
  organizationId: string,
  groupId: string,
  offset: number,
  limit: number,
) {
  const { group, path } = await groupDefinition(client, organizationId, groupId);
  return sanitizeObject({
    group,
    ...(await memberPage(client, organizationId, path, offset, limit)),
  });
}

/** Preserve confirmed membership when another group or a later page is unavailable. */
export async function groupTargets(
  client: Action1Client,
  organizationId: string,
  groupIds: string[],
  reads: EvidenceReads,
) {
  const members = new Map<string, Endpoint>();
  let complete = true;
  for (const id of groupIds) {
    const definition = await reads.collect("group", id, () =>
      groupDefinition(client, organizationId, id),
    );
    if (!definition) {
      complete = false;
      continue;
    }
    let offset = 0;
    let total: number | null = null;
    const seen = new Set<string>();
    for (let i = 0; i < 3; i++) {
      const page = await reads.collect("members", id, async () => {
        const value = await memberPage(client, organizationId, definition.path, offset, 100);
        verify(total === null || value.total === total);
        verify(!value.members.some((m) => seen.has(m.id)));
        return value;
      });
      if (!page) {
        complete = false;
        break;
      }
      total = page.total;
      for (const member of page.members) {
        seen.add(member.id);
        const previous = members.get(member.id);
        if (
          previous &&
          (previous.status !== member.status ||
            previous.rebootRequired !== member.rebootRequired ||
            previous.os !== member.os)
        ) {
          complete = false;
          members.set(member.id, { id: member.id, name: member.name });
        } else members.set(member.id, member);
      }
      if (page.nextOffset === null) break;
      offset = page.nextOffset;
      if (i === 2) complete = false;
    }
  }
  return { members, complete };
}

const affected = identity.extend({
  installed_version: text.nullish(),
  package_id: updateId.optional(),
  version_id: updateId.optional(),
});

export async function affectedPage(
  client: Action1Client,
  organizationId: string,
  packageId: string,
  versionId: string,
  offset: number,
  limit: number,
) {
  const path = `updates/${encodeURIComponent(organizationId)}/${encodeURIComponent(packageId)}/versions/${encodeURIComponent(versionId)}/endpoints`;
  const page = await readPage(client, path, {}, offset, limit);
  const seen = new Set<string>();
  const endpoints = page.items.map((item) => {
    const row = affected.parse(item);
    verifyOrganization(row, organizationId);
    verify(
      !seen.has(row.id) &&
        (row.package_id ?? packageId) === packageId &&
        (row.version_id ?? versionId) === versionId,
    );
    seen.add(row.id);
    return { id: row.id, name: row.name, installedVersion: row.installed_version ?? null };
  });
  return { endpoints, nextOffset: page.nextOffset, total: page.total };
}

/** An ambiguous approval is unknown. An explicit decline takes precedence. */
function effectiveApproval(organizationId: string, version: z.infer<typeof versionSchema>) {
  const scopes = version.scoped_approvals ?? [];
  const local = scopes.filter((a) => a.organization_id === organizationId);
  const global = scopes.filter((a) => a.type === "Enterprise");
  if (
    local.length > 1 ||
    global.length > 1 ||
    scopes.some((a) => (a.type === "Enterprise" ? !!a.organization_id : !a.organization_id))
  )
    return null;
  const raw = local[0] ?? global[0];
  if ([local[0]?.status, global[0]?.status, version.approval_status].includes("Declined"))
    return "Declined";
  return approval.safeParse(raw ? raw.status : version.approval_status).data ?? null;
}

export function versionEvidence(organizationId: string, packageId: string, raw: unknown) {
  const version = versionSchema.parse(normalizeReadVersion(raw, packageId, organizationId));
  verifyOrganization(version, organizationId);
  verify(version.package_id === undefined || version.package_id === packageId);
  return {
    versionId: version.id,
    version: version.version ?? null,
    securitySeverity: version.security_severity ?? null,
    releaseDate: version.release_date ?? null,
    updateType: version.update_type ?? null,
    updateSlaDeadline: version.update_sla_deadline ?? null,
    updateSlaStatus: version.update_sla_status ?? null,
    effectiveApproval: effectiveApproval(organizationId, version),
    minimumAgentVersion: version.minimum_required_agent_version ?? null,
    securityCves: parseSecurityCves(version.security_CVE ?? version.security_cves) ?? null,
  };
}

async function repositoryVersion(
  client: Action1Client,
  organizationId: string,
  packageId: string,
  versionId: string,
) {
  const path = `software-repository/${encodeURIComponent(organizationId)}/${encodeURIComponent(packageId)}`;
  const row = scoped
    .extend({
      id: updateId,
      name: text.optional(),
      versions: z.array(z.object({ id: updateId }).passthrough()).max(2000),
    })
    .parse(await client.get(path, { fields: "versions" }));
  verifyOrganization(row, organizationId);
  verify(row.id === packageId);
  const matches = row.versions.filter((v) => v.id === versionId);
  verify(matches.length === 1);
  return { name: row.name, ...versionEvidence(organizationId, packageId, matches[0]) };
}

export const impactSchema = z.strictObject({
  organizationId: safeSegment.optional(),
  packageId: updateId.describe("Exact package id from the missing update."),
  versionId: updateId.describe(
    "Exact versionId from the same update. Version text is a different field.",
  ),
  groupId: safeSegment
    .optional()
    .describe("Optional exact native group ID to restrict affected devices."),
  cursor: z
    .string()
    .min(1)
    .max(2048)
    .optional()
    .describe("nextCursor from the same affected endpoint search."),
  cveCursor: z
    .string()
    .min(1)
    .max(2048)
    .optional()
    .describe("nextCveCursor from the same version, for additional CVEs."),
  limit: z.number().int().min(1).max(100).default(50),
});

export async function getUpdateImpact(
  client: Action1Client,
  organizationId: string,
  input: z.infer<typeof impactSchema>,
) {
  safeSegment.parse(organizationId);
  const { packageId, versionId, groupId, cursor, limit, cveCursor } = impactSchema.parse(input);
  const scope = ["action1_get_update_impact", organizationId, packageId, versionId, groupId];
  const offset = pageOffset(scope, cursor);
  const reads = new EvidenceReads();
  const targets = groupId ? await groupTargets(client, organizationId, [groupId], reads) : null;
  const detail = await reads.collect(
    "repository",
    packageId,
    () => repositoryVersion(client, organizationId, packageId, versionId),
    versionId,
  );
  const cves = detail?.securityCves ?? null;
  const cveScope = [...scope, "cves", cves];
  const cveOffset = pageOffset(cveScope, cveCursor);
  const nextCveCursor = pageCursor(
    cveScope,
    cves && cves.length > cveOffset + 100 ? cveOffset + 100 : null,
  );
  // An empty or unresolved membership never authorizes a wider endpoint result.
  const page =
    targets && targets.members.size === 0
      ? null
      : await reads.collect(
          "affectedEndpoints",
          packageId,
          () => affectedPage(client, organizationId, packageId, versionId, offset, limit),
          versionId,
        );
  const matched = page?.endpoints.filter((e) => !targets || targets.members.has(e.id)) ?? [];
  const emptyGroup = targets?.complete && targets.members.size === 0;
  const completeEndpoints = Boolean(
    emptyGroup || (page && !offset && page.nextOffset === null && (!targets || targets.complete)),
  );
  const nextCursor = pageCursor(scope, page?.nextOffset ?? null);
  const complete = completeEndpoints && detail !== null && !cveOffset && !nextCveCursor;
  return sanitizeObject({
    organizationId,
    groupId,
    update: {
      packageId,
      versionId,
      ...detail,
      securityCves: cves?.slice(cveOffset, cveOffset + 100) ?? null,
      securityCveCount: cves?.length ?? null,
    },
    affectedEndpoints: matched,
    affectedEndpointCount: completeEndpoints ? matched.length : null,
    reportedEndpointTotal: targets ? null : (page?.total ?? null),
    observedEndpointCount: matched.length,
    groupComplete: targets?.complete,
    completeEndpoints,
    complete,
    nextCursor,
    nextCveCursor,
    issues: reads.issues,
    retrievedAt: new Date().toISOString(),
    sourceFreshness: "unknown",
  });
}
