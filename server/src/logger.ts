// logger.ts - HelixServer logging. JSON, one record per line. Writes to standard output (systemd's journald) and, if HELIX_RELAY_LOG_DIR is set,
// also appends to daily files (helixserver-YYYY-MM-DD.log). Files older than the retention period are deleted when the day changes.
// Callers must not pass ciphertext contents or secrets (shared secret, signatures, etc.). As a second safeguard, fields with suspicious names are redacted here (nested ones too).
// Failing to write to the file does not stop the server (the line is already on standard output). Files have a maximum size per day.
import fs from 'fs';
import path from 'path';

export type LogFn = (event: string, fields?: Record<string, unknown>) => void;

/** Events still written after the daily cap is reached (low in volume and needed for operations), and their separate budget */
const KEEP_AFTER_CAP = new Set([
  'limit_reached',
  'limit_near',
  'stats',
  'listening',
  'stopping',
  'uncaught_exception',
  'reach_eperm',
  'registry_loaded',
  'registry_load_failed',
  'registry_save_failed',
  'registry_unwritable',
  'registry_writable',
]);
const CAP_RESERVE_BYTES = 8 * 1024 * 1024;

const SECRET_KEYS = /secret|token|password|cert|nonce|key|signature|(?:^|_)sig(?:$|_)/i;

/** Redacts suspiciously named fields inside nested arrays and objects too (up to depth 4; anything deeper is discarded) */
function redact(value: unknown, depth = 0): unknown {
  if (depth > 4) return '[deep]';
  if (Array.isArray(value)) return value.slice(0, 50).map((v) => redact(v, depth + 1));
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) out[k] = SECRET_KEYS.test(k) ? '[redacted]' : redact(v, depth + 1);
    return out;
  }
  return value;
}

/** File operations (replaceable, so that tests can cause failures) */
export interface LogFs {
  mkdirSync: typeof fs.mkdirSync;
  openSync: typeof fs.openSync;
  writeSync: typeof fs.writeSync;
  closeSync: typeof fs.closeSync;
  readdirSync: typeof fs.readdirSync;
  rmSync: typeof fs.rmSync;
  statSync: typeof fs.statSync;
}

export interface LoggerOptions {
  dir?: string;
  retainDays?: number;
  stdout?: boolean;
  now?: () => Date;
  /** Maximum size of one day's log file (bytes). Beyond this, nothing more is written to the file that day, apart from a few essential events (standard output continues). Default 256 MB */
  maxDailyBytes?: number;
  fsApi?: Partial<LogFs>;
}

export class Logger {
  private currentDay = '';
  private fd: number | null = null;
  private dayBytes = 0;
  private dayCapped = false;
  private lastErrorAt = 0;
  private consecutiveErrors = 0;
  /** Day on which old files were last deleted (done only once a day) */
  private prunedDay = '';
  /** Day on which deleting old files failed (reported to stderr only once per day) */
  private pruneErrorDay = '';
  private readonly retainDays: number;
  private readonly now: () => Date;
  private readonly maxDailyBytes: number;
  private readonly fsx: LogFs;
  private dir: string | undefined;

  constructor(private readonly opt: LoggerOptions = {}) {
    this.retainDays = opt.retainDays ?? 14;
    this.now = opt.now ?? (() => new Date());
    this.maxDailyBytes = opt.maxDailyBytes ?? 256 * 1024 * 1024;
    this.fsx = { ...fs, ...(opt.fsApi ?? {}) } as LogFs;
    this.dir = opt.dir;
    if (this.dir) {
      try {
        this.fsx.mkdirSync(this.dir, { recursive: true });
      } catch (e) {
        // Failing to create the directory must not prevent startup (continue with standard output only)
        this.dir = undefined;
        process.stderr.write(`log dir error: ${e instanceof Error ? e.message : String(e)}\n`);
      }
    }
  }

  readonly log: LogFn = (event, fields = {}) => {
    const d = this.now();
    let line: string;
    try {
      const safe = redact(fields) as Record<string, unknown>;
      line = `${JSON.stringify({ ts: d.toISOString(), event, ...safe })}\n`;
    } catch {
      line = `${JSON.stringify({ ts: d.toISOString(), event, error: 'log_serialize_failed' })}\n`;
    }
    if (this.opt.stdout !== false) process.stdout.write(line);
    if (this.dir) this.append(d, line, event);
  };

  private append(d: Date, line: string, event: string): void {
    if (this.consecutiveErrors >= 2 && this.lastErrorAt > 0 && Date.now() - this.lastErrorAt < 5000) return;
    try {
      const day = d.toISOString().slice(0, 10);
      if (day !== this.currentDay || this.fd === null) {
        this.closeFd();
        this.currentDay = day;
        const logPath = path.join(this.dir as string, `helixserver-${day}.log`);
        let existingBytes = 0;
        try {
          existingBytes = this.fsx.statSync(logPath).size;
        } catch {
          existingBytes = 0;
        }
        this.dayBytes = existingBytes;
        this.dayCapped = existingBytes >= this.maxDailyBytes;
        this.fd = this.fsx.openSync(logPath, 'a', 0o640);
        // Delete old files only when the day changes (do not scan every time the file is reopened after a write failure).
        // Even if some files cannot be deleted, keep writing that day's log
        if (this.prunedDay !== day) {
          this.prunedDay = day;
          this.safePrune(d, day);
        }
      }
      const size = Buffer.byteLength(line);
      if (!this.dayCapped && this.dayBytes + size > this.maxDailyBytes) {
        this.dayCapped = true;
        const capLine = `${JSON.stringify({ ts: d.toISOString(), event: 'log_file_capped', maxDailyBytes: this.maxDailyBytes })}\n`;
        this.fsx.writeSync(this.fd as number, capLine);
        this.dayBytes += Buffer.byteLength(capLine);
      }
      // After the cap, low-volume important events (limit notices, statistics, start and stop, exceptions, registry) are still written within a separate budget
      // (tools/notify-limits.js reads only the daily files, so limit notices must still get through on a day whose file was filled by a flood)
      if (this.dayCapped && (!KEEP_AFTER_CAP.has(event) || this.dayBytes + size > this.maxDailyBytes + CAP_RESERVE_BYTES)) return;
      this.fsx.writeSync(this.fd as number, line);
      this.dayBytes += size;
      this.lastErrorAt = 0;
      this.consecutiveErrors = 0;
    } catch (e) {
      // Failing to write to the file does not stop the server (the line is already on standard output). Always close the descriptor (no leaks). After consecutive errors, do not retry for a while
      this.closeFd();
      this.consecutiveErrors++;
      this.lastErrorAt = Date.now();
      if (this.opt.stdout !== false) process.stderr.write(`log file error: ${e instanceof Error ? e.message : String(e)}\n`);
    }
  }

  private closeFd(): void {
    if (this.fd === null) return;
    try {
      this.fsx.closeSync(this.fd);
    } catch {
      // Continue even if it cannot be closed
    }
    this.fd = null;
  }

  private safePrune(d: Date, day: string): void {
    try {
      this.prune(d);
    } catch (e) {
      if (this.pruneErrorDay === day) return;
      this.pruneErrorDay = day;
      if (this.opt.stdout !== false) process.stderr.write(`log prune error: ${e instanceof Error ? e.message : String(e)}\n`);
    }
  }

  private prune(d: Date): void {
    const limit = d.getTime() - this.retainDays * 86400000;
    // Try the files one by one. If one cannot be deleted, still delete the other expired files (remember only the first failure and report it to the caller after the scan)
    let firstError: unknown;
    let failed = false;
    for (const name of this.fsx.readdirSync(this.dir as string)) {
      const m = /^helixserver-(\d{4}-\d{2}-\d{2})\.log$/.exec(name as string);
      if (!m || !(Date.parse(`${m[1]}T00:00:00Z`) < limit)) continue;
      try {
        this.fsx.rmSync(path.join(this.dir as string, name as string), { force: true });
      } catch (e) {
        if (!failed) {
          failed = true;
          firstError = e;
        }
      }
    }
    if (failed) throw firstError;
  }

  close(): void {
    this.closeFd();
  }
}
