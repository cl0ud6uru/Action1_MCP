const credentialKey = /secret|token|authorization|password|api[_-]?key|credential/i;
const secretPattern =
  /(["']?(?:secret|token|authorization|password|api[_-]?key|credential)["']?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|(?:Basic|Bearer)\s+[^\s,}]+|[^\s,}]+)/gi;

export function redactSecrets(value: unknown): string {
  // Sanitize before serialization. Replacing quoted values in serialized
  // objects would turn otherwise valid structured logs into invalid JSON.
  if (typeof value !== "string") return JSON.stringify(sanitizeObject(value)) ?? "";
  return value
    .replace(secretPattern, "$1[REDACTED]")
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, "Bearer [REDACTED]");
}

export function sanitizeObject<T>(value: T): T {
  const seen = new WeakSet<object>();
  function visit(item: unknown): unknown {
    if (typeof item === "string") return redactSecrets(item);
    if (typeof item === "bigint") return item.toString();
    if (!item || typeof item !== "object") return item;
    if (seen.has(item)) return "[Circular]";
    seen.add(item);
    const result = Array.isArray(item)
      ? item.map(visit)
      : Object.fromEntries(
          Object.entries(item).map(([key, child]) => [
            key,
            credentialKey.test(key) ? "[REDACTED]" : visit(child),
          ]),
        );
    seen.delete(item);
    return result;
  }
  return visit(value) as T;
}
