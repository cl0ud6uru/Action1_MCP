import { z } from "zod";
import type { Action1Client } from "../action1/client.js";
import { scoped, verifyOrganization } from "../action1/readPage.js";
import type { ApprovedAction } from "./policy.js";
import { identifier, fingerprint } from "./policy.js";
import { matchingUpdateSchema, packageIdentifier } from "../patch/policy.js";

const param = z
  .object({
    name: z.string().min(1),
    type: z.enum(["String", "Int", "Float", "DateTimeString"]),
    default: z.string(),
  })
  .strict();
const reboot = z.union([
  z.object({ auto_reboot: z.literal("no") }).strict(),
  z
    .object({
      auto_reboot: z.literal("yes"),
      show_message: z.literal("yes"),
      message_text: z.string().min(1),
      timeout: z.number().min(1).max(1440),
    })
    .strict(),
]);
const scriptSchema = z.object({
  id: identifier,
  name: z.string(),
  script_text: z.string().min(1),
  language: z.enum(["PowerShell", "Command", "Bash"]),
  platform: z.enum(["Windows", "Mac", "Linux"]),
  params: z.array(param).default([]),
  reboot_exit_codes: z.string().default(""),
});
const scriptParams = z
  .object({
    display_summary: z.string().optional(),
    platform: z.enum(["Windows", "Mac", "Linux"]).optional(),
    run_script_id: identifier.optional(),
    run_script_text: z.string().min(1).optional(),
    run_script_language: z.enum(["PowerShell", "Command", "Bash"]).optional(),
    run_script_params: z.array(
      z.union([
        param,
        z
          .object({
            name: z.string().min(1),
            type: z.enum(["String", "Int", "Float", "DateTimeString"]),
            value: z.string(),
          })
          .strict()
          .transform(({ value, ...rest }) => ({ ...rest, default: value })),
      ]),
    ),
    reboot_exit_codes: z.string().default(""),
    condition_script_text: z.string().default(""),
    condition_script_language: z.enum(["PowerShell", "Command", "Bash"]).optional(),
    reboot_options: reboot.default({ auto_reboot: "no" }),
  })
  .strict();
const actionSchema = z
  .object({
    id: z.string().optional(),
    name: z.string(),
    template_id: z.enum(["run_script", "reboot", "deploy_update"]),
    params: z.record(z.string(), z.unknown()),
  })
  .strict();
const rebootActionParams = z
  .object({
    display_summary: z.string().optional(),
    show_message: z.literal("yes"),
    message_text: z.string().min(1),
    timeout: z.number().min(1).max(1440),
    reboot_options: z
      .object({
        auto_reboot: z.literal("yes"),
        show_message: z.literal("yes"),
        message_text: z.string().min(1),
        timeout: z.number().min(1).max(1440),
      })
      .strict(),
  })
  .strict()
  .refine(
    (value) =>
      value.show_message === value.reboot_options.show_message &&
      value.message_text === value.reboot_options.message_text &&
      value.timeout === value.reboot_options.timeout,
    "Reboot prompt fields must agree",
  );
export interface Snapshot {
  definitionHash: string;
  actions: Record<string, unknown>[];
  // Display name as it appears in the Action1 console. Returned for the admin UI
  // only; it is not a fingerprint input, so adding it leaves pinned hashes valid.
  sourceName: string;
}

export async function snapshot(
  client: Action1Client,
  input: Pick<ApprovedAction, "kind" | "sourceId" | "organizationId">,
): Promise<Snapshot> {
  const source = {
    kind: input.kind,
    sourceId: input.sourceId,
    organizationId: input.organizationId,
  };
  if (source.kind === "script") {
    const script = scriptSchema.parse(
      await client.get(`scripts/all/${encodeURIComponent(source.sourceId)}`),
    );
    if (script.id !== source.sourceId) throw new Error("Script identity mismatch");
    const actions = [
      {
        name: script.name,
        template_id: "run_script",
        params: {
          platform: script.platform,
          run_script_text: script.script_text,
          run_script_language: script.language,
          condition_script_text: "",
          condition_script_language: script.platform === "Windows" ? "PowerShell" : "Bash",
          run_script_params: script.params,
          reboot_exit_codes: script.reboot_exit_codes,
          reboot_options: { auto_reboot: "no" },
        },
      },
    ];
    return { definitionHash: fingerprint({ source, actions }), actions, sourceName: script.name };
  }
  const rawSchedule = await client.get(
    `automations/schedules/${encodeURIComponent(source.organizationId)}/${encodeURIComponent(source.sourceId)}`,
  );
  // Validate scope separately to preserve the hash of existing reviewed definitions.
  verifyOrganization(scoped.parse(rawSchedule), source.organizationId);
  const schedule = z
    .object({
      id: identifier,
      name: z.string(),
      actions: z.array(actionSchema).min(1).max(20),
      endpoints: z.array(z.unknown()),
      settings: z.string(),
      settings_timezone: z.string().optional(),
      retry_minutes: z.string(),
    })
    .parse(rawSchedule);
  if (schedule.id !== source.sourceId) throw new Error("Automation identity mismatch");
  const actions: Record<string, unknown>[] = [];
  const dependencies: unknown[] = [];
  for (const action of schedule.actions) {
    let params: Record<string, unknown>;
    if (action.template_id === "run_script") {
      const parsed = scriptParams.parse(action.params);
      if (parsed.run_script_id) {
        if (parsed.run_script_text || parsed.run_script_language)
          throw new Error("Ambiguous script definition");
        const script = scriptSchema.parse(
          await client.get(`scripts/all/${encodeURIComponent(parsed.run_script_id)}`),
        );
        if (script.id !== parsed.run_script_id) throw new Error("Script identity mismatch");
        const rest = { ...parsed };
        delete rest.run_script_id;
        params = {
          ...rest,
          platform: script.platform,
          run_script_text: script.script_text,
          run_script_language: script.language,
        };
        dependencies.push(script);
        if (
          parsed.run_script_params.length !== script.params.length ||
          script.params.some(
            (p) => !parsed.run_script_params.some((v) => v.name === p.name && v.type === p.type),
          )
        ) {
          throw new Error("Automation must explicitly supply every library script parameter");
        }
      } else {
        if (!parsed.run_script_text || !parsed.run_script_language)
          throw new Error("Incomplete script definition");
        params = parsed;
      }
      if (!params.condition_script_language) {
        if (params.condition_script_text) throw new Error("Condition script language is required");
        params.condition_script_language =
          params.platform === "Windows" ||
          params.run_script_language === "Command" ||
          params.run_script_language === "PowerShell"
            ? "PowerShell"
            : "Bash";
      }
    } else if (action.template_id === "deploy_update") {
      if (action.params.scope === "MatchingFilters") {
        params = matchingUpdateSchema.parse(action.params);
      } else
        params = z
          .object({
            scope: z.literal("Specified"),
            display_summary: z.string().optional(),
            packages: z
              .array(
                z.record(
                  packageIdentifier,
                  z
                    .string()
                    .min(1)
                    .refine((v) => !/[\s*?]/.test(v) && !/^(latest|all)$/i.test(v)),
                ),
              )
              .min(1)
              .max(100)
              .refine((v) => v.every((p) => Object.keys(p).length === 1)),
            reboot_options: reboot,
            require_update_approval: z.literal("yes").default("yes"),
            automatic_approve_updates: z.literal("no").default("no"),
          })
          .strict()
          .parse(action.params);
    } else {
      params = rebootActionParams.parse(action.params);
    }
    actions.push({ name: action.name, template_id: action.template_id, params });
  }
  return {
    definitionHash: fingerprint({ source, schedule, dependencies, actions }),
    actions,
    sourceName: schedule.name,
  };
}

export function withParameters(
  actions: Record<string, unknown>[],
  entry: ApprovedAction,
  values: Record<string, string>,
): Record<string, unknown>[] {
  const result = structuredClone(actions);
  if (entry.kind === "automation") {
    if (Object.keys(values).length) throw new Error("Automation parameters cannot be overridden");
    return result;
  }
  const params = result[0]!.params as Record<string, unknown>;
  const definitions = z.array(param).parse(params.run_script_params);
  const names = definitions.map((p) => p.name);
  if (
    new Set(names).size !== names.length ||
    names.length !== Object.keys(entry.parameters).length ||
    names.some((n) => !Object.hasOwn(entry.parameters, n))
  ) {
    throw new Error("Policy must constrain every script parameter");
  }
  if (
    Object.keys(values).length !== names.length ||
    Object.keys(values).some((n) => !names.includes(n))
  )
    throw new Error("Supply exactly the approved script parameters");
  params.run_script_params = definitions.map((p) => {
    const value = values[p.name]!;
    if (!entry.parameters[p.name]!.includes(value))
      throw new Error("Parameter value is not approved");
    return { ...p, default: value };
  });
  return result;
}
