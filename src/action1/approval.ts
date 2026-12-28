import { z } from "zod";
import { safeSegment } from "./readPage.js";

const text = z.string().max(512);
const approval = z.enum(["Approved", "Declined", "New"]);
export const approvalEvidence = z.object({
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
});

/** An ambiguous approval is unknown. An explicit decline takes precedence. */
export function effectiveApproval(
  organizationId: string,
  version: z.infer<typeof approvalEvidence>,
) {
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
  if (
    [local[0]?.status, global[0]?.status, version.approval_status].some(
      (status) => status?.trim().toLowerCase() === "declined",
    )
  )
    return "Declined";
  return approval.safeParse(raw ? raw.status : version.approval_status).data ?? null;
}
