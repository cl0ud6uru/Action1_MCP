export function isoMinutesFrom(dateIso: string, minutes: number): string {
  return new Date(parseDateInput(dateIso).getTime() + minutes * 60_000).toISOString();
}

export function defaultLast24Hours(): { startedAfter: string; startedBefore: string } {
  const now = Date.now();
  return {
    startedAfter: new Date(now - 24 * 60 * 60_000).toISOString(),
    startedBefore: new Date(now).toISOString(),
  };
}

export function isStale(
  lastSeen: string | undefined,
  staleDays: number,
  now = new Date(),
): boolean | null {
  if (!lastSeen) return null;
  try {
    const last = parseDateInput(lastSeen).getTime();
    return Number.isFinite(last) ? now.getTime() - last >= staleDays * 24 * 60 * 60_000 : null;
  } catch {
    return null;
  }
}

export function parseDateInput(value: string, now = new Date()): Date {
  const trimmed = value.trim();
  const action1Match = trimmed.match(/^(\d{4})-(\d{2})-(\d{2})_(\d{2})-(\d{2})-(\d{2})$/);
  if (action1Match) {
    return new Date(
      `${action1Match[1]}-${action1Match[2]}-${action1Match[3]}T${action1Match[4]}:${action1Match[5]}:${action1Match[6]}Z`,
    );
  }

  if (/^\d{4}-\d{2}-\d{2}$/.test(trimmed)) {
    return new Date(`${trimmed}T00:00:00`);
  }

  const relative = parseRelativeDate(trimmed.toLowerCase(), now);
  if (relative) {
    return relative;
  }

  const parsed = new Date(trimmed);
  if (Number.isNaN(parsed.getTime())) {
    throw new Error(`Invalid date/time: ${value}`);
  }
  return parsed;
}

function parseRelativeDate(value: string, now: Date): Date | undefined {
  const startOfLocalDay = (date: Date) =>
    new Date(date.getFullYear(), date.getMonth(), date.getDate());
  if (value === "today") {
    return startOfLocalDay(now);
  }
  if (value === "yesterday") {
    const date = startOfLocalDay(now);
    date.setDate(date.getDate() - 1);
    return date;
  }

  const match = value.match(
    /^(last|this past)\s+(sunday|monday|tuesday|wednesday|thursday|friday|saturday)$/,
  );
  if (!match) {
    return undefined;
  }

  const dayNames = ["sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"];
  const targetDay = dayNames.indexOf(match[2] ?? "");
  const date = startOfLocalDay(now);
  const delta = (date.getDay() - targetDay + 7) % 7 || 7;
  date.setDate(date.getDate() - delta);
  return date;
}
