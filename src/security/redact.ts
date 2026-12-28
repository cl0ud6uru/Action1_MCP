const credentialKey = /secret|token|authorization|password|api[_-]?key|credential/i;
const secretPattern =
  /(["']?(?:client[_-]?secret|access[_-]?token|refresh[_-]?token|authorization|password|api[_-]?key|credential)["']?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,}]+)/gi;

export function redactSecrets(value: unknown): string {
  const text = typeof value === "string" ? value : JSON.stringify(sanitizeObject(value));
  return (text ?? "")
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, "Bearer [REDACTED]")
    .replace(secretPattern, "$1[REDACTED]");
}

export function sanitizeObject<T>(value: T): T {
  const seen = new WeakSet<object>();
  function visit(item: unknown): unknown {
    if (typeof item === "string") return redactSecrets(item);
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
