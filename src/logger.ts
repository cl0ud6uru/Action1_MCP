import { redactSecrets, sanitizeObject } from "./security/redact.js";

export type LogLevel = "debug" | "info" | "warn" | "error";

const levelRank: Record<LogLevel, number> = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
};

export class Logger {
  constructor(private readonly level: LogLevel = "info") {}

  debug(message: string, data?: unknown): void {
    this.write("debug", message, data);
  }

  info(message: string, data?: unknown): void {
    this.write("info", message, data);
  }

  warn(message: string, data?: unknown): void {
    this.write("warn", message, data);
  }

  error(message: string, data?: unknown): void {
    this.write("error", message, data);
  }

  private write(level: LogLevel, message: string, data?: unknown): void {
    if (levelRank[level] < levelRank[this.level]) {
      return;
    }

    const line = {
      level,
      time: new Date().toISOString(),
      message,
      ...(data === undefined ? {} : { data: sanitizeObject(data) }),
    };
    process.stderr.write(`${redactSecrets(line)}\n`);
  }
}
