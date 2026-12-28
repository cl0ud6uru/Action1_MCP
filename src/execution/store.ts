import { randomUUID } from "node:crypto";
import {
  mkdirSync,
  openSync,
  closeSync,
  writeFileSync,
  readFileSync,
  readdirSync,
  renameSync,
  fsyncSync,
  unlinkSync,
} from "node:fs";
import { join } from "node:path";
import type { Run } from "./service.js";

// One execution service owns this directory. Never auto-break a stale lock: an old
// process might still dispatch. After a crash, an operator must verify it is stopped.
export class RunStore<T extends { id: string } = Run> {
  private readonly lock: string;
  private closed = false;
  constructor(private readonly directory: string) {
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    this.lock = join(directory, "execution.lock");
    const fd = openSync(this.lock, "wx", 0o600);
    try {
      writeFileSync(fd, String(process.pid));
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
  }
  close(): void {
    // A second close must not unlink a subsequent owner's lock.
    if (this.closed) return;
    unlinkSync(this.lock);
    this.closed = true;
  }
  all(): T[] {
    return readdirSync(this.directory)
      .filter((n) => /^[a-f0-9-]{36}\.json$/.test(n))
      .map((n) => {
        const record = JSON.parse(readFileSync(join(this.directory, n), "utf8")) as T;
        if (record.id !== n.slice(0, -5)) throw new Error("Journal filename and ID disagree");
        return record;
      });
  }
  save(run: T): void {
    if (this.closed) throw new Error("Execution journal is closed");
    if (!/^[a-f0-9-]{36}$/.test(run.id)) throw new Error("Invalid journal ID");
    const temporary = join(this.directory, `${run.id}.${randomUUID()}.tmp`);
    const fd = openSync(temporary, "wx", 0o600);
    try {
      writeFileSync(fd, JSON.stringify(run));
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(temporary, join(this.directory, `${run.id}.json`));
    const dir = openSync(this.directory, "r");
    try {
      fsyncSync(dir);
    } finally {
      closeSync(dir);
    }
  }
}
