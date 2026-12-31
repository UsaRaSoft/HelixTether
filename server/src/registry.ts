// registry.ts - The registry (addresses of Probes in direct mode).
//
// - One entry = the Probe's ID, IP, port, sequence number (seq), list of fingerprints of paired Commanders, and expiry (default 60 minutes).
// - Written to registry.json in HELIX_RELAY_DATA_DIR so that addresses can still be answered after a server restart (mode 0600; contains no secret values.
//   Hashes of pairing lookup keys are short-lived (5 minutes by default), so they are not written). Loaded at startup, dropping expired entries.
// - A Probe whose entry has expired, or that has moved to relay mode, is kept for 24 hours as a "tombstone" (ID, last seq and fingerprint list).
//   This keeps refusing sequence number rollback (replay of an old registration), and lets the server answer "not registered" to Commanders on the list.
// - Writes are batched (1-second delay). If the directory is not writable, writable becomes false and the caller answers direct registrations with relay.
import fs from 'fs';
import path from 'path';
import type { RelayLimits } from './limits';
import { ipBucket } from './ip';
import { HEX64 } from './sign';

export interface RegistryEntry {
  probeId: string;
  seq: number;
  ip: string;
  port: number;
  /** Counting unit of the source (differs from extIp when registered from an IPv6 source) */
  src: string;
  commanders: string[];
  registeredAt: number;
  expiresAt: number;
}

interface Tombstone {
  probeId: string;
  seq: number;
  commanders: string[];
  keepUntil: number;
}

interface Pairing {
  keyHash: string;
  expiresAt: number;
}

const TOMBSTONE_MS = 24 * 3600 * 1000;
const FILE = 'registry.json';
const SAVE_DELAY_MS = 1000;

export interface RegistryOptions {
  /** Storage directory (not set = nothing is saved; for tests) */
  dir?: string;
  limits: RelayLimits;
  log: (event: string, fields: Record<string, unknown>) => void;
  now?: () => number;
}

export class Registry {
  private readonly entries = new Map<string, RegistryEntry>();
  private readonly tombstones = new Map<string, Tombstone>();
  private readonly pairings = new Map<string, Pairing>();
  private saveTimer: NodeJS.Timeout | null = null;
  private readonly now: () => number;
  /** Whether the directory is writable (if not, direct registrations are not accepted) */
  writable = true;
  /** Why it is not writable (errno code, for logging) */
  unavailableReason = '';
  private lastRetryAt = 0;

  constructor(private readonly opt: RegistryOptions) {
    this.now = opt.now ?? Date.now;
    if (opt.dir) {
      this.probeWritable();
      this.load();
    }
  }

  private get file(): string {
    return path.join(this.opt.dir as string, FILE);
  }

  /** Creates the directory and tests whether it is writable */
  private probeWritable(): boolean {
    const dir = this.opt.dir as string;
    try {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      const probe = path.join(dir, '.write-test');
      fs.writeFileSync(probe, 'x', { mode: 0o600 });
      fs.rmSync(probe, { force: true });
      if (!this.writable) this.opt.log('registry_writable', { dir });
      this.writable = true;
      this.unavailableReason = '';
      return true;
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code ?? 'error';
      if (this.writable || this.unavailableReason !== code) this.opt.log('registry_unwritable', { dir, error: code, note: 'direct registrations are answered with relay until the data directory is writable' });
      this.writable = false;
      this.unavailableReason = code;
      return false;
    }
  }

  /** While not writable, checks at most once every 60 seconds whether it has become writable (called on every registration request) */
  retryWritable(): boolean {
    if (this.writable || !this.opt.dir) return this.writable;
    const t = this.now();
    if (t - this.lastRetryAt < 60000) return false;
    this.lastRetryAt = t;
    return this.probeWritable();
  }

  private load(): void {
    let text: string;
    try {
      text = fs.readFileSync(this.file, 'utf8');
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'ENOENT') this.opt.log('registry_load_failed', { error: (e as NodeJS.ErrnoException).code ?? 'error' });
      return;
    }
    try {
      const data = JSON.parse(text) as { entries?: unknown; tombstones?: unknown };
      const t = this.now();
      let loaded = 0;
      let dropped = 0;
      for (const raw of Array.isArray(data.entries) ? data.entries : []) {
        const e = raw as Partial<RegistryEntry>;
        if (typeof e.probeId !== 'string' || !HEX64.test(e.probeId) || !Number.isSafeInteger(e.seq) || typeof e.ip !== 'string' || !Number.isInteger(e.port) || !Array.isArray(e.commanders) || typeof e.expiresAt !== 'number') {
          dropped++;
          continue;
        }
        const entry: RegistryEntry = { probeId: e.probeId, seq: e.seq as number, ip: e.ip, port: e.port as number, src: typeof e.src === 'string' ? e.src : ipBucket(e.ip), commanders: e.commanders.filter((c): c is string => typeof c === 'string' && HEX64.test(c)), registeredAt: typeof e.registeredAt === 'number' ? e.registeredAt : t, expiresAt: e.expiresAt };
        if (entry.expiresAt <= t) {
          this.toTombstone(entry);
          dropped++;
        } else {
          this.entries.set(entry.probeId, entry);
          loaded++;
        }
      }
      for (const raw of Array.isArray(data.tombstones) ? data.tombstones : []) {
        const s = raw as Partial<Tombstone>;
        if (typeof s.probeId !== 'string' || !HEX64.test(s.probeId) || !Number.isSafeInteger(s.seq) || typeof s.keepUntil !== 'number' || s.keepUntil <= t) continue;
        if (this.entries.has(s.probeId)) continue;
        this.tombstones.set(s.probeId, { probeId: s.probeId, seq: s.seq as number, commanders: Array.isArray(s.commanders) ? s.commanders.filter((c): c is string => typeof c === 'string' && HEX64.test(c)) : [], keepUntil: s.keepUntil });
      }
      this.opt.log('registry_loaded', { entries: loaded, dropped, tombstones: this.tombstones.size });
    } catch {
      this.opt.log('registry_load_failed', { error: 'parse' });
    }
  }

  private scheduleSave(): void {
    if (!this.opt.dir || this.saveTimer) return;
    this.saveTimer = setTimeout(() => {
      this.saveTimer = null;
      this.saveNow();
    }, SAVE_DELAY_MS);
    this.saveTimer.unref();
  }

  /** Writes out a pending save immediately (on shutdown and in tests) */
  flush(): void {
    if (this.saveTimer) {
      clearTimeout(this.saveTimer);
      this.saveTimer = null;
      this.saveNow();
    }
  }

  private saveNow(): void {
    if (!this.opt.dir) return;
    const data = {
      version: 1,
      entries: [...this.entries.values()],
      tombstones: [...this.tombstones.values()],
    };
    const tmp = `${this.file}.tmp`;
    try {
      fs.writeFileSync(tmp, JSON.stringify(data), { mode: 0o600 });
      fs.chmodSync(tmp, 0o600);
      fs.renameSync(tmp, this.file);
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code ?? 'error';
      this.opt.log('registry_save_failed', { dir: this.opt.dir, error: code, note: 'direct registrations are answered with relay until the data directory is writable' });
      this.writable = false;
      this.unavailableReason = code;
      this.lastRetryAt = this.now();
      try {
        fs.rmSync(tmp, { force: true });
      } catch {
        // Continue even if it cannot be deleted
      }
    }
  }

  private toTombstone(e: { probeId: string; seq: number; commanders: string[] }): void {
    const prev = this.tombstones.get(e.probeId);
    this.tombstones.delete(e.probeId);
    this.tombstones.set(e.probeId, { probeId: e.probeId, seq: Math.max(e.seq, prev?.seq ?? 0), commanders: e.commanders, keepUntil: this.now() + TOMBSTONE_MS });
    // Tombstones are bounded too (the oldest are dropped)
    const cap = Math.max(1000, this.opt.limits.maxRegistry * 2);
    while (this.tombstones.size > cap) {
      const oldest = this.tombstones.keys().next().value;
      if (oldest === undefined) break;
      this.tombstones.delete(oldest);
    }
  }

  /** The unexpired entry (if it has expired, moves it to a tombstone and returns undefined) */
  get(probeId: string): RegistryEntry | undefined {
    const e = this.entries.get(probeId);
    if (!e) return undefined;
    if (e.expiresAt <= this.now()) {
      this.entries.delete(probeId);
      this.pairings.delete(probeId);
      this.toTombstone(e);
      this.scheduleSave();
      return undefined;
    }
    return e;
  }

  /** Last stored sequence number (from the entry or the tombstone; undefined if there is neither) */
  storedSeq(probeId: string): number | undefined {
    const e = this.entries.get(probeId);
    const s = this.tombstones.get(probeId);
    if (!e && !s) return undefined;
    return Math.max(e?.seq ?? 0, s?.seq ?? 0);
  }

  /** Remembers the sequence number of a correctly signed registration even when it could not be registered (to refuse replays of the same request) */
  noteSeq(probeId: string, seq: number, commanders: string[]): void {
    const e = this.entries.get(probeId);
    if (e) {
      if (seq > e.seq) {
        e.seq = seq;
        this.scheduleSave();
      }
      return;
    }
    // Do not create a tombstone for an ID that has neither an entry nor a tombstone (one that has never been in direct mode). Otherwise anyone could flood
    // the tombstones with self-made certificates and push out the sequence numbers of other Probes. Tombstones only originate from registrations that passed the reachability check (put)
    const s = this.tombstones.get(probeId);
    if (s && seq >= s.seq) {
      // Use the newly signed list (so that removed and newly added Commanders are reflected in lookup answers right away)
      this.toTombstone({ probeId, seq, commanders });
      this.scheduleSave();
    }
  }

  /** Whether a new registration would hit a registry limit (an update of the same Probe is not counted) */
  checkLimits(probeId: string, ip: string, src: string): 'registry_full' | 'registry_full_ip' | null {
    this.prune();
    const existing = this.entries.get(probeId);
    if (!existing && this.entries.size >= this.opt.limits.maxRegistry) return 'registry_full';
    const b = ipBucket(ip);
    let sameIp = 0;
    let sameSrc = 0;
    for (const e of this.entries.values()) {
      if (e.probeId === probeId) continue;
      if (ipBucket(e.ip) === b) sameIp++;
      if (e.src === src) sameSrc++;
    }
    if (sameIp >= this.opt.limits.maxRegistryPerIp || sameSrc >= this.opt.limits.maxRegistryPerIp) return 'registry_full_ip';
    return null;
  }

  /** Registers an entry. If entries for the same IP:port exceed the limit, removes the oldest ones (returns the IDs of the removed Probes) */
  put(entry: RegistryEntry): string[] {
    this.tombstones.delete(entry.probeId);
    this.entries.delete(entry.probeId);
    const evicted: string[] = [];
    const same = [...this.entries.values()].filter((e) => e.ip === entry.ip && e.port === entry.port).sort((a, b) => a.registeredAt - b.registeredAt);
    while (same.length >= this.opt.limits.maxRegistryPerIpPort) {
      const old = same.shift() as RegistryEntry;
      this.entries.delete(old.probeId);
      this.pairings.delete(old.probeId);
      this.toTombstone(old);
      evicted.push(old.probeId);
    }
    this.entries.set(entry.probeId, entry);
    this.scheduleSave();
    return evicted;
  }

  /** Removes an entry (the Probe has moved to relay mode). The sequence number and the list are kept in a tombstone */
  remove(probeId: string): boolean {
    const e = this.entries.get(probeId);
    if (!e) return false;
    this.entries.delete(probeId);
    this.pairings.delete(probeId);
    this.toTombstone(e);
    this.scheduleSave();
    return true;
  }

  /** Whether this Commander (fingerprint) is in the list of the entry (or tombstone) */
  listed(probeId: string, fingerprint: string): boolean {
    const e = this.get(probeId);
    if (e) return e.commanders.includes(fingerprint);
    const s = this.tombstones.get(probeId);
    return s !== undefined && s.keepUntil > this.now() && s.commanders.includes(fingerprint);
  }

  setPairing(probeId: string, keyHash: string | undefined, expiresAt: number): void {
    if (keyHash === undefined) this.pairings.delete(probeId);
    else this.pairings.set(probeId, { keyHash, expiresAt });
  }

  /** The unexpired pairing hash */
  pairing(probeId: string): Pairing | undefined {
    const p = this.pairings.get(probeId);
    if (!p) return undefined;
    if (p.expiresAt <= this.now()) {
      this.pairings.delete(probeId);
      return undefined;
    }
    return p;
  }

  /** Uses up the pairing (the address is answered only once) */
  consumePairing(probeId: string): void {
    this.pairings.delete(probeId);
  }

  /** Moves expired entries to tombstones and drops expired tombstones */
  prune(): void {
    const t = this.now();
    let changed = false;
    for (const e of [...this.entries.values()]) {
      if (e.expiresAt <= t) {
        this.entries.delete(e.probeId);
        this.pairings.delete(e.probeId);
        this.toTombstone(e);
        changed = true;
      }
    }
    for (const s of [...this.tombstones.values()]) {
      if (s.keepUntil <= t) {
        this.tombstones.delete(s.probeId);
        changed = true;
      }
    }
    for (const [id, p] of this.pairings) if (p.expiresAt <= t) this.pairings.delete(id);
    if (changed) this.scheduleSave();
  }

  size(): number {
    return this.entries.size;
  }

  /** For tests */
  tombstoneCount(): number {
    return this.tombstones.size;
  }
}
