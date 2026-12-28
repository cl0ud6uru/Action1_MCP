import "dotenv/config";
import { z } from "zod";
import { Action1Error } from "./errors.js";
import { v4BaseUrl } from "./action1/compatibility.js";

const envSchema = z.object({
  ACTION1_BASE_URL: z.string().url().default("https://app.action1.com/api/3.0"),
  ACTION1_READ_API_VERSION: z.enum(["3.0", "4.0", "auto"]).default("3.0"),
  ACTION1_CLIENT_ID: z.string().min(1),
  ACTION1_CLIENT_SECRET: z.string().min(1),
  ACTION1_DEFAULT_ORG_ID: z.string().optional(),
  ACTION1_MAX_RPM: z.coerce.number().int().min(1).max(29).default(25),
  ACTION1_LOG_LEVEL: z.enum(["debug", "info", "warn", "error"]).default("info"),
  ACTION1_LEGACY_FULL_TEXT: z
    .enum(["true", "false"])
    .default("false")
    .transform((v) => v === "true"),
  ACTION1_LONG_RATE_LIMIT_RETRY: z
    .enum(["true", "false"])
    .default("false")
    .transform((v) => v === "true"),
});

export type AppConfig = z.infer<typeof envSchema>;

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const parsed = envSchema.safeParse(env);
  if (!parsed.success) {
    const message = parsed.error.issues.map((issue) => issue.path.join(".")).join(", ");
    throw new Action1Error(
      "ACTION1_CONFIG_ERROR",
      `Invalid Action1 configuration: ${message}`,
      false,
    );
  }

  const baseUrl = parsed.data.ACTION1_BASE_URL.replace(/\/+$/, "");
  // OAuth and operational calls must stay on the existing base. A v4 read is an
  // explicit opt-in, independent of the credential's region and proxy prefix.
  if (
    parsed.data.ACTION1_READ_API_VERSION !== "3.0" ||
    /\/api\/4\.0\/?$/i.test(new URL(baseUrl).pathname)
  )
    v4BaseUrl(baseUrl);
  return { ...parsed.data, ACTION1_BASE_URL: baseUrl };
}
