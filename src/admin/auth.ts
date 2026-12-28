import { randomBytes, timingSafeEqual } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";

interface Session {
  csrf: string;
  createdAt: number;
  lastSeen: number;
}

function equal(actual: string, expected: string): boolean {
  const a = Buffer.from(actual);
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

function cookies(req: IncomingMessage): Record<string, string> {
  const result: Record<string, string> = {};
  for (const item of (req.headers.cookie ?? "").split(";")) {
    const [key, value] = item.trim().split("=", 2);
    if (!key || value === undefined) continue;
    try {
      result[key] = decodeURIComponent(value);
    } catch {
      // A malformed cookie is unauthenticated input, not a server error.
    }
  }
  return result;
}

export class AdminAuth {
  private readonly sessions = new Map<string, Session>();
  private readonly failures = new Map<string, number[]>();

  constructor(
    readonly username: string,
    private readonly password: string,
    private readonly secureCookies: boolean,
    private readonly now: () => number = Date.now,
  ) {}

  authenticate(req: IncomingMessage): { username: string; csrf: string } | undefined {
    const id = cookies(req).action1_admin_session;
    if (!id) return undefined;
    const session = this.sessions.get(id);
    const now = this.now();
    if (
      !session ||
      now - session.lastSeen > 30 * 60_000 ||
      now - session.createdAt > 8 * 60 * 60_000
    ) {
      if (session) this.sessions.delete(id);
      return undefined;
    }
    session.lastSeen = now;
    return { username: this.username, csrf: session.csrf };
  }

  login(req: IncomingMessage, res: ServerResponse, username: string, password: string): boolean {
    const key = req.socket.remoteAddress ?? "unknown";
    const now = this.now();
    const recent = (this.failures.get(key) ?? []).filter((at) => now - at < 15 * 60_000);
    const usernameMatches = equal(username, this.username);
    const passwordMatches = equal(password, this.password);
    if (recent.length >= 5 || !usernameMatches || !passwordMatches) {
      recent.push(now);
      this.failures.set(key, recent.slice(-20));
      return false;
    }
    this.failures.delete(key);
    const id = randomBytes(32).toString("base64url");
    this.sessions.set(id, {
      csrf: randomBytes(32).toString("base64url"),
      createdAt: now,
      lastSeen: now,
    });
    res.setHeader(
      "Set-Cookie",
      `action1_admin_session=${id}; Path=/admin; HttpOnly; SameSite=Strict${this.secureCookies ? "; Secure" : ""}`,
    );
    return true;
  }

  logout(req: IncomingMessage, res: ServerResponse): void {
    const id = cookies(req).action1_admin_session;
    if (id) this.sessions.delete(id);
    res.setHeader(
      "Set-Cookie",
      `action1_admin_session=; Path=/admin; HttpOnly; SameSite=Strict; Max-Age=0${this.secureCookies ? "; Secure" : ""}`,
    );
  }

  verifyPassword(password: string): boolean {
    return equal(password, this.password);
  }
}
