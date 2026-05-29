import "dotenv/config";
import { z } from "zod";
import { Action1Error } from "./errors.js";

const envSchema = z.object({
  ACTION1_BASE_URL: z.string().url().default("https://app.action1.com/api/3.0"),
  ACTION1_CLIENT_ID: z.string().min(1),
  ACTION1_CLIENT_SECRET: z.string().min(1),
  ACTION1_DEFAULT_ORG_ID: z.string().optional(),
  ACTION1_MAX_RPM: z.coerce.number().int().min(1).max(29).default(25),
  ACTION1_LOG_LEVEL: z.enum(["debug", "info", "warn", "error"]).default("info"),
  ACTION1_LONG_RATE_LIMIT_RETRY: z.coerce.boolean().default(false),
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

  return {
    ...parsed.data,
    ACTION1_BASE_URL: parsed.data.ACTION1_BASE_URL.replace(/\/+$/, ""),
  };
}
