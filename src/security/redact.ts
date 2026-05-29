const SECRET_PATTERNS = [
  /Bearer\s+[A-Za-z0-9._~+/=-]+/gi,
  /(authorization\s*[:=]\s*)[^\s,}]+/gi,
  /(client_secret\s*[:=]\s*)[^\s,}]+/gi,
  /(access_token\s*[:=]\s*)[^\s,}]+/gi,
  /(refresh_token\s*[:=]\s*)[^\s,}]+/gi,
];

export function redactSecrets(value: unknown): string {
  let text = typeof value === "string" ? value : JSON.stringify(value);
  for (const pattern of SECRET_PATTERNS) {
    text = text.replace(pattern, (match, prefix) =>
      typeof prefix === "string" ? `${prefix}[REDACTED]` : "[REDACTED]",
    );
  }
  return text;
}

export function sanitizeObject<T>(value: T): T {
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeObject(item)) as T;
  }

  if (value && typeof value === "object") {
    const output: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value)) {
      output[key] = /secret|token|authorization|password/i.test(key)
        ? "[REDACTED]"
        : sanitizeObject(item);
    }
    return output as T;
  }

  return value;
}
