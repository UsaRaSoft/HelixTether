// relay.ts - the core of HelixServer (relaying, direct registration, address lookup)
//
// A Probe (/v1/probe) keeps an outbound WSS connection open at all times (relay state), and a Commander (/v1/connect) connects to that Probe through it. The server joins the two connections and passes the ciphertext bytes through unchanged
// (the Probe and the Commander run mutual TLS end-to-end between themselves; the server cannot see the contents, does not store them and does not log them).
// A Probe that is reachable from outside through its router's UPnP (direct state) registers its address with POST /v1/register; a Commander asks for the address with POST /v1/lookup and connects directly.
//
// Protocol (JSON text frames and binary frames). The strings that get signed are defined in sign.ts:
//   Probe:     server → {type:"challenge", nonce} → Probe → {type:"register", cert, sig, commanders?, name?, version?, secret?, direct?} (direct: true = keep the direct registration; this connection is only a fallback)
//              → {type:"registered", probeId} (or {type:"error", code, retryAfter?}).
//              After that, server → {type:"open", session, kind, window} / {type:"close", session} / {type:"credit", session, bytes} / {type:"time_limit", graceMs, retryAfter},
//              Probe → {type:"accepted", session} / {type:"rejected", session} / {type:"close", session} / {type:"commanders", list} / {type:"pairing", keyHash, expiresIn}.
//              Binary = session number in the first 4 bytes (big-endian) + payload. Probe → Commander may only send as much as its credit allows (the window in open, plus credit messages).
//   Commander: {type:"connect", probeId, kind?} → {type:"challenge", nonce} → {type:"auth", cert, sig} or {type:"auth", pairKey}
//              → {type:"ready"} (or {type:"error", code, retryAfter?}) → from then on, binary frames pass through unchanged (no session number) in both directions
//   HTTP:      POST /v1/register (registration of a direct Probe) and POST /v1/lookup (address lookup). Short JSON requests
import crypto from 'crypto';
import http from 'http';
import net from 'net';
import { WebSocket, WebSocketServer } from 'ws';
import type { RawData, ServerOptions } from 'ws';
import { DEFAULT_LIMITS, SESSION_KINDS, kindGrace, kindRate } from './limits';
import type { RelayLimits, SessionKind } from './limits';
import { ByteQueue, CreditLedger, FRAME_OVERHEAD, TokenBucket } from './flow';
import { ipBucket, ipv6Bucket48, isCanonicalIpv4, normalizeIp } from './ip';
import { Registry } from './registry';
import { ReachLimiter, checkReach, isPrivateSource, isPublicIpv4 } from './reach';
import type { ReachFn } from './reach';
import { HEX64, connectText, lookupReplayKey, lookupText, pairKeyHash, parseCert, parseFingerprints, registerBodyHash, registerText, relayText, safeEqual, verifySig } from './sign';

export { DEFAULT_LIMITS } from './limits';
export type { RelayLimits, SessionKind } from './limits';

export interface RelayOptions {
  host?: string;
  port: number;
  /** Trust X-Forwarded-For from 127.0.0.1 (its last element = the client IP added by the reverse proxy) */
  trustProxy?: boolean;
  /** When set, this shared secret is required for Probe registration (/v1/probe, /v1/register) and address lookup (/v1/lookup) */
  secret?: string;
  /** Name of this server (normalized; part of the signed text. e.g. helix.example.org / host:8443). Required */
  serverName: string;
  limits?: Partial<RelayLimits>;
  /** Log sink. Never pass it payloads (ciphertext) or secrets */
  log?: (event: string, fields: Record<string, unknown>) => void;
  version?: string;
  /** Where the registration table is saved (unset = not saved) */
  dataDir?: string;
  /** For tests (HELIX_RELAY_TEST_PRIVATE_SOURCE=1): accept registrations from private source addresses and use their extIp. Private extIp values are checked for reachability too. Do not use in production */
  testPrivateSource?: boolean;
  /** Reachability check (replaced in tests) */
  reach?: ReachFn;
  /** Throttle limit_reached / limit_near lines to one per this interval for each limit (milliseconds, default 300000) */
  limitLogIntervalMs?: number;
}

// Close codes
export const CLOSE = {
  handshakeTimeout: 4000,
  badRequest: 4001,
  authFailed: 4002,
  limits: 4003,
  probeOffline: 4004,
  rejected: 4005,
  /** connect authentication failed (not on the list, bad signature, or unregistered ID; deliberately not distinguished) */
  denied: 4006,
  replaced: 4009,
  sessionEnded: 4010,
  slowPeer: 4011,
  /** After ready, readyIdleMs passed without data having flowed in both directions */
  idle: 4012,
  /** The always-on connection reached its time limit and the grace period ran out */
  timeLimit: 4013,
} as const;

/** Counts since the previous takeCounters (for the summary log; contains no IPs, IDs or payloads) */
export interface RelayCounters {
  /** WebSocket upgrade requests (including refused ones) */
  upgrades: number;
  /** Well-formed connect requests from Commanders (including refused ones) */
  connects: number;
  /** Successful registrations of always-on Probe connections */
  registered: number;
  /** Sessions started (open was sent to the Probe) */
  opened: number;
  /** Sessions that became ready */
  ready: number;
  /** POST /v1/register requests (well-formed ones), and how many were registered as direct */
  registers: number;
  direct: number;
  /** POST /v1/lookup requests (well-formed ones), and how many were answered with an address */
  lookups: number;
  addrs: number;
  /** Refusals. event is the log event name. Log lines are throttled, but every refusal is counted here */
  refused: Array<{ event: string; reason: string; n: number }>;
  /** Ended sessions (by reason) */
  ended: Array<{ reason: string; n: number }>;
  /** Highest concurrent counts within the interval */
  peaks: Peaks;
  /** The corresponding limits */
  caps: Peaks;
}

export interface Peaks {
  probes: number;
  sessions: number;
  control: number;
  media: number;
  bulk: number;
  connections: number;
  registry: number;
}

interface ProbeConn {
  ws: WebSocket;
  id: string;
  ip: string;
  name: string;
  sessions: Set<number>;
  /** Fingerprints of the paired Commanders (allowed to connect and to look up) */
  commanders: Set<string>;
  /** Hash of the lookup key used for pairing, and its expiry */
  pairing: { keyHash: string; expiresAt: number } | null;
  /** Number of consecutive pings without a pong (reset to 0 by a pong) */
  missedPings: number;
  /** Reading is paused (the queue of a Probe that ignores its credit overflowed). While paused, and in the ping cycle in which it was paused, unanswered pings are not counted */
  paused: boolean;
  pausedSincePing: boolean;
  /** When sending to the Probe was first seen to be stuck (0 = not stuck), and the number of frames written by then */
  stallSince: number;
  stallWritten: number;
  connectedAt: number;
  /** When the always-on connection reached its time limit (0 = not yet) */
  limitReachedAt: number;
  /** The registration has been detached (replaced or disconnected). Marker that prevents cleaning up twice */
  detached: boolean;
}

type RegisterResult = { ok: true; probe: ProbeConn } | { ok: false; code: string; close: number; reason: string; retryAfter?: number };

interface Session {
  id: number;
  kind: SessionKind;
  probe: ProbeConn;
  commander: WebSocket;
  ip: string;
  /** Fingerprint of the Commander (null when it connected with a pairing key) */
  fp: string | null;
  commanderMissedPings: number;
  ready: boolean;
  fromCommander: boolean;
  fromProbe: boolean;
  idleTimer: NodeJS.Timeout | null;
  bytes: number;
  startedAt: number;
  acceptTimer: NodeJS.Timeout | null;
  limitTimer: NodeJS.Timeout | null;
  ended: boolean;
  // ---- Flow control (Probe → Commander: queue + credit. Commander → Probe: pausing reads)
  queue: ByteQueue;
  /** probe_paused has been logged for this session (once is enough; a Probe that ignores its credit is paused again and again) */
  pauseLogged: boolean;
  ledger: CreditLedger;
  p2c: TokenBucket;
  c2p: TokenBucket;
  pumpTimer: NodeJS.Timeout | null;
  resumeTimer: NodeJS.Timeout | null;
  /** Reading from the Commander is paused. While paused, and in the ping cycle in which it was paused, unanswered pings are not counted */
  commanderPaused: boolean;
  pausedSincePing: boolean;
  /** When Probe → Commander sending started to stall on the peer's send buffer (0 = not stalled), and the number of frames written by then */
  p2cStallSince: number;
  p2cStallWritten: number;
  /** When Commander → Probe started to stall on the Probe's send buffer */
  c2pStallSince: number;
  c2pStallWritten: number;
}

const MAX_BODY = 16 * 1024;
/**
 * Limits on the parts of one WebSocket message, also for peers that are not authenticated yet. maxPayload alone is not enough: every part needs memory
 * of its own until the message is complete, so many tiny parts would hold far more memory than they carry.
 * Real clients send each message as one frame. A frame may arrive in many small network packets, so the second limit is generous
 */
const MAX_FRAGMENTS = 16;
const MAX_BUFFERED_CHUNKS = 2048;
const POLL_MS = 20;
/** No new session is opened while more than this many times peerBufferedBytes wait to be sent to the Probe. A slow Probe with several busy sessions stays below it */
const PROBE_BACKLOG_FACTOR = 4;
/** How long the start time of a dropped always-on connection is remembered (after reconnecting within this time, the time limit counts from the previous connection) */
const RECENT_START_MS = 10 * 60 * 1000;

type Json = Record<string, unknown>;

export class RelayServer {
  private readonly limits: RelayLimits;
  private readonly http: http.Server;
  private readonly wss: WebSocketServer;
  private readonly probes = new Map<string, ProbeConn>();
  private readonly sessions = new Map<number, Session>();
  private readonly connPerIp = new Map<string, number>();
  private readonly probesPerIp = new Map<string, number>();
  private readonly connectTimes = new Map<string, number[]>();
  private readonly upgradeTimes = new Map<string, number[]>();
  private readonly requestTimes = new Map<string, number[]>();
  private readonly rejectLogAt = new Map<string, number>();
  /** IDs and IPs of Probes disconnected by the time limit, and when they may connect again */
  private readonly blockedProbes = new Map<string, number>();
  private readonly blockedIps = new Map<string, number>();
  /** Used lookup signatures, to detect replays (signature key → expiry and Probe ID) */
  private readonly usedLookupSigs = new Map<string, { exp: number; probe: string }>();
  /** Number of live replay records per Probe ID (so that lookups for a single Probe cannot fill the record space shared by everyone) */
  private readonly lookupSigsPerProbe = new Map<string, number>();
  /** Start times of dropped always-on connections (remembered for 10 minutes only, so that reconnecting does not extend the time limit) */
  private readonly recentStarts = new Map<string, { connectedAt: number; until: number }>();
  private readonly registry: Registry;
  private readonly reachLimiter: ReachLimiter;
  private readonly reach: ReachFn;
  private reachInflight = 0;
  private httpInflight = 0;
  /** Number of POST requests in progress (per IP) */
  private readonly httpInflightPerIp = new Map<string, number>();
  // Counts for the summary log (reset to 0 by takeCounters). All reasons are fixed strings from this file (values sent by a peer are never used as keys)
  private upgrades = 0;
  private connects = 0;
  private registered = 0;
  private opened = 0;
  private readyCount = 0;
  private registers = 0;
  private directCount = 0;
  private lookups = 0;
  private addrs = 0;
  private readonly refusedCounts = new Map<string, number>();
  private readonly endedCounts = new Map<string, number>();
  private peaks: Peaks = { probes: 0, sessions: 0, control: 0, media: 0, bulk: 0, connections: 0, registry: 0 };
  /** Throttling of limit_reached / limit_near (event:limit name → time of the last line written, and the number suppressed) */
  private readonly limitLog = new Map<string, { at: number; suppressed: number }>();
  private nextSession = 1;
  private pingTimer: NodeJS.Timeout | null = null;
  private readonly log: (event: string, fields: Record<string, unknown>) => void;

  constructor(private readonly opt: RelayOptions) {
    if (!/^[a-z0-9][a-z0-9.-]*(:\d{1,5})?$/.test(opt.serverName)) throw new Error('serverName is required (normalized, lowercase host[:port])');
    this.limits = { ...DEFAULT_LIMITS, ...(opt.limits ?? {}) };
    this.log = opt.log ?? (() => undefined);
    this.registry = new Registry({ dir: opt.dataDir, limits: this.limits, log: this.log });
    this.reachLimiter = new ReachLimiter({ perKey: this.limits.reachPerWindow, perTarget: this.limits.reachPerTarget, global: this.limits.reachGlobalPerWindow }, this.limits.reachWindowMs, this.limits.maxTrackedIps);
    this.reach = opt.reach ?? checkReach;
    // closeTimeout, maxFragments and maxBufferedChunks are WebSocketServer options of ws 8.23 (missing from @types/ws)
    const wsOptions: ServerOptions & { closeTimeout: number; maxFragments: number; maxBufferedChunks: number } = {
      noServer: true, maxPayload: this.limits.maxFrameBytes, perMessageDeflate: false, closeTimeout: this.limits.closeMs,
      maxFragments: MAX_FRAGMENTS, maxBufferedChunks: MAX_BUFFERED_CHUNKS,
    };
    this.wss = new WebSocketServer(wsOptions);
    this.http = http.createServer((req, res) => this.onHttp(req, res));
    this.http.headersTimeout = 10000;
    this.http.requestTimeout = 15000;
    this.http.on('upgrade', (req, socket, head) => this.onUpgrade(req, socket, head));
  }

  // ---- Start and stop
  start(): Promise<number> {
    return new Promise((resolve, reject) => {
      const onError = (e: Error): void => reject(e);
      this.http.once('error', onError);
      this.http.listen(this.opt.port, this.opt.host ?? '127.0.0.1', () => {
        this.http.off('error', onError);
        this.http.on('error', (e) => this.log('http_error', { message: e.message.slice(0, 200) }));  // so that a server error after startup does not crash the process
        this.pingTimer = setInterval(() => this.tick(), this.limits.pingMs);
        this.pingTimer.unref();
        const addr = this.http.address();
        resolve(typeof addr === 'object' && addr ? addr.port : this.opt.port);
      });
    });
  }

  /** Write out the pending registration table now (before exiting on an unexpected exception; the registry logs any failure) */
  flushRegistry(): void {
    this.registry.flush();
  }

  async stop(): Promise<void> {
    if (this.pingTimer) clearInterval(this.pingTimer);
    for (const s of [...this.sessions.values()]) this.endSession(s, CLOSE.sessionEnded, 'shutdown');
    for (const c of this.wss.clients) c.terminate();
    this.registry.flush();
    // Close idle HTTP connections (keep-alive etc.) so that they do not hold up the shutdown (after a grace period, the remaining ones are cut too)
    const closed = new Promise<void>((res) => this.http.close(() => res()));
    this.http.closeIdleConnections();
    const force = setTimeout(() => this.http.closeAllConnections(), 1000);
    await closed;
    clearTimeout(force);
  }

  /** Current concurrent counts (for the stats log and tests) */
  stats(): { probes: number; sessions: number; connections: number; control: number; media: number; bulk: number; registry: number } {
    const k = this.kindCounts();
    return { probes: this.probes.size, sessions: this.sessions.size, connections: this.wss.clients.size, ...k, registry: this.registry.size() };
  }

  /** The limits in effect (for the startup log) */
  effectiveLimits(): RelayLimits {
    return { ...this.limits };
  }

  /** Return the counts since the previous call and reset them to 0 (included in the stats summary log; contains no IPs, Probe IDs or payloads) */
  takeCounters(): RelayCounters {
    const refused = [...this.refusedCounts].map(([k, n]) => {
      const [event, reason] = k.split(' ');
      return { event, reason, n };
    });
    const ended = [...this.endedCounts].map(([reason, n]) => ({ reason, n }));
    const l = this.limits;
    const out: RelayCounters = {
      upgrades: this.upgrades,
      connects: this.connects,
      registered: this.registered,
      opened: this.opened,
      ready: this.readyCount,
      registers: this.registers,
      direct: this.directCount,
      lookups: this.lookups,
      addrs: this.addrs,
      refused,
      ended,
      peaks: { ...this.peaks },
      caps: { probes: l.maxProbes, sessions: l.maxSessions, control: l.maxControlSessions, media: l.maxMediaSessions, bulk: l.maxBulkSessions, connections: l.maxConnections, registry: l.maxRegistry },
    };
    this.upgrades = this.connects = this.registered = this.opened = this.readyCount = 0;
    this.registers = this.directCount = this.lookups = this.addrs = 0;
    this.refusedCounts.clear();
    this.endedCounts.clear();
    // The peaks of the next interval start from the current counts
    const s = this.stats();
    this.peaks = { probes: s.probes, sessions: s.sessions, control: s.control, media: s.media, bulk: s.bulk, connections: s.connections, registry: s.registry };
    return out;
  }

  private kindCounts(): { control: number; media: number; bulk: number } {
    const k = { control: 0, media: 0, bulk: 0 };
    for (const s of this.sessions.values()) k[s.kind]++;
    return k;
  }

  /** Update the peaks and log limits that have reached 80% (called when a count increases) */
  private notePeaks(): void {
    const s = this.stats();
    const p = this.peaks;
    p.probes = Math.max(p.probes, s.probes);
    p.sessions = Math.max(p.sessions, s.sessions);
    p.control = Math.max(p.control, s.control);
    p.media = Math.max(p.media, s.media);
    p.bulk = Math.max(p.bulk, s.bulk);
    p.connections = Math.max(p.connections, s.connections);
    p.registry = Math.max(p.registry, s.registry);
    const l = this.limits;
    this.checkNear('maxProbes', s.probes, l.maxProbes);
    this.checkNear('maxSessions', s.sessions, l.maxSessions);
    this.checkNear('maxControlSessions', s.control, l.maxControlSessions);
    this.checkNear('maxMediaSessions', s.media, l.maxMediaSessions);
    this.checkNear('maxBulkSessions', s.bulk, l.maxBulkSessions);
    this.checkNear('maxConnections', s.connections, l.maxConnections);
    this.checkNear('maxRegistry', s.registry, l.maxRegistry);
  }

  private checkNear(name: string, current: number, limit: number): void {
    if (limit > 0 && current >= Math.ceil(limit * 0.8)) this.limitEvent('limit_near', name, limit, current);
  }

  /** Log limit_reached / limit_near (one line per interval for each limit, with the number of suppressed lines). Only counts and limit values; no IPs or IDs */
  private limitEvent(event: 'limit_reached' | 'limit_near', name: string, limit: number, current: number): void {
    const key = `${event}:${name}`;
    const now = Date.now();
    const interval = this.opt.limitLogIntervalMs ?? 300000;
    const st = this.limitLog.get(key);
    if (st && now - st.at < interval) {
      st.suppressed++;
      return;
    }
    this.limitLog.set(key, { at: now, suppressed: 0 });
    this.log(event, { limit: name, value: limit, current, suppressed: st?.suppressed ?? 0 });
  }

  private countRefused(event: string, reason: string): void {
    const key = `${event} ${reason}`;
    this.refusedCounts.set(key, (this.refusedCounts.get(key) ?? 0) + 1);
  }

  /** Number of IPs with rate records (for tests: checks the pruning and the cap) */
  trackedIps(): number {
    return this.connectTimes.size + this.upgradeTimes.size + this.requestTimes.size;
  }

  /** For tests: flow-control state of the sessions */
  sessionFlow(): Array<{ id: number; kind: SessionKind; queueBytes: number; queueFrames: number; toCommander: number; toProbe: number; toProbeFrames: number; inflight: number; commanderPaused: boolean }> {
    return [...this.sessions.values()].map((s) => ({ id: s.id, kind: s.kind, queueBytes: s.queue.bytes, queueFrames: s.queue.length, toCommander: this.waiting(s.commander), toProbe: this.waiting(s.probe.ws), toProbeFrames: this.unsent.get(s.probe.ws) ?? 0, inflight: s.ledger.inflight, commanderPaused: s.commanderPaused }));
  }

  /** For tests: the registration table */
  registryForTest(): Registry {
    return this.registry;
  }

  // ---- HTTP
  private onHttp(req: http.IncomingMessage, res: http.ServerResponse): void {
    const path = (req.url ?? '').split('?')[0];
    if (req.method === 'GET' && (path === '/health' || path === '/v1/health')) {
      res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    if (req.method === 'POST' && (path === '/v1/register' || path === '/v1/lookup')) {
      this.onPost(req, res, path === '/v1/register' ? 'register' : 'lookup');
      return;
    }
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('not found');
  }

  private sendHttp(res: http.ServerResponse, status: number, body: Json): void {
    if (res.headersSent) return;
    const text = JSON.stringify(body);
    res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'Content-Length': Buffer.byteLength(text), Connection: 'close' });
    res.end(text);
  }

  /** Guards shared by POST /v1/register and /v1/lookup (Origin, request rate, concurrency, body size, shared secret) */
  private onPost(req: http.IncomingMessage, res: http.ServerResponse, what: 'register' | 'lookup'): void {
    const ip = this.clientIp(req);
    const bucket = ipBucket(ip);
    const event = what === 'register' ? 'direct_refused' : 'lookup_refused';
    if (req.headers.origin !== undefined) {
      this.logRejectThrottled(event, ip, 'origin_present');
      req.resume();
      return this.sendHttp(res, 403, { error: 'forbidden' });
    }
    if (!this.rateAllowed(this.requestTimes, bucket, this.limits.requestsPerMinutePerIp)) {
      this.logRejectThrottled(event, ip, 'requests_per_minute');
      req.resume();
      return this.sendHttp(res, 429, { error: 'rate_limited' });
    }
    if (this.httpInflight >= this.limits.maxHttpInflight) {
      this.logRejectThrottled(event, ip, 'http_inflight');
      this.limitEvent('limit_reached', 'maxHttpInflight', this.limits.maxHttpInflight, this.httpInflight);
      req.resume();
      return this.sendHttp(res, 503, { error: 'overloaded' });
    }
    // In-progress requests per IP (so that a peer holding slots by sending its body slowly cannot exhaust the global limit from just a few IPs)
    if ((this.httpInflightPerIp.get(bucket) ?? 0) >= this.limits.maxHttpInflightPerIp) {
      this.logRejectThrottled(event, ip, 'http_inflight_ip');
      req.resume();
      return this.sendHttp(res, 429, { error: 'rate_limited' });
    }
    const len = Number(req.headers['content-length'] ?? '0');
    if (!Number.isFinite(len) || len > MAX_BODY) {
      this.logRejectThrottled(event, ip, 'body_too_large');
      req.resume();
      return this.sendHttp(res, 413, { error: 'bad_request' });
    }
    this.httpInflight++;
    this.httpInflightPerIp.set(bucket, (this.httpInflightPerIp.get(bucket) ?? 0) + 1);
    let released = false;
    const release = (): void => {
      if (!released) {
        released = true;
        this.httpInflight--;
        const n = (this.httpInflightPerIp.get(bucket) ?? 1) - 1;
        if (n <= 0) this.httpInflightPerIp.delete(bucket);
        else this.httpInflightPerIp.set(bucket, n);
      }
    };
    res.once('close', release);
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (c: Buffer) => {
      size += c.length;
      if (size > MAX_BODY) {
        this.logRejectThrottled(event, ip, 'body_too_large');
        this.sendHttp(res, 413, { error: 'bad_request' });
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('error', () => release());
    req.on('end', () => {
      if (res.headersSent) return;
      let body: Json | null = null;
      try {
        const v = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        body = v && typeof v === 'object' && !Array.isArray(v) ? (v as Json) : null;
      } catch {
        body = null;
      }
      if (!body) {
        this.logRejectThrottled(event, ip, 'bad_request');
        return this.sendHttp(res, 400, { error: 'bad_request' });
      }
      if (this.opt.secret !== undefined && !(typeof body.secret === 'string' && body.secret.length <= 512 && safeEqual(body.secret, this.opt.secret))) {
        this.logRejectThrottled(event, ip, 'secret');
        return this.sendHttp(res, 403, { error: 'auth_failed' });
      }
      const handler = what === 'register' ? this.handleRegister(ip, body) : Promise.resolve(this.handleLookup(ip, body));
      handler
        .then(({ status, body: out }) => this.sendHttp(res, status, out))
        .catch((e: unknown) => {
          this.log('handler_error', { where: what, message: e instanceof Error ? e.message.slice(0, 200) : 'unknown' });
          this.sendHttp(res, 500, { error: 'internal' });
        });
    });
  }

  /**
   * POST /v1/register (registration of a Probe in the direct state). Responses:
   *   200 {state:"direct", ttl} (seconds) / 200 {state:"relay", reason} / 200 {error:"stale_seq", storedSeq} / 400 {error:"bad_request"|"bad_cert"} / 403 {error:"auth_failed"}
   */
  private async handleRegister(ip: string, b: Json): Promise<{ status: number; body: Json }> {
    const refuse = (status: number, error: string, reason = error): { status: number; body: Json } => {
      this.logRejectThrottled('direct_refused', ip, reason);
      return { status, body: { error } };
    };
    const cert = parseCert(b.cert);
    if (!cert.ok) return refuse(400, cert.code, cert.reason);
    const seq = b.seq;
    const port = b.port;
    const extIp = b.extIp;
    if (typeof seq !== 'number' || !Number.isSafeInteger(seq) || seq <= 0) return refuse(400, 'bad_request', 'bad_seq');
    if (typeof port !== 'number' || !Number.isInteger(port) || port < 1 || port > 65535) return refuse(400, 'bad_request', 'bad_port');
    if (typeof extIp !== 'string' || !isCanonicalIpv4(extIp)) return refuse(400, 'bad_request', 'bad_ext_ip');
    const commanders = parseFingerprints(b.commanders, this.limits.maxFingerprints);
    if (!commanders) return refuse(400, 'bad_request', 'bad_commanders');
    let pairing: { keyHash: string; expiresIn: number } | undefined;
    if (b.pairing !== undefined && b.pairing !== null) {
      const p = b.pairing as Json;
      if (typeof p !== 'object' || typeof p.keyHash !== 'string' || !HEX64.test(p.keyHash) || typeof p.expiresIn !== 'number' || !Number.isInteger(p.expiresIn) || p.expiresIn < 1 || p.expiresIn * 1000 > this.limits.pairingMaxMs) {
        return refuse(400, 'bad_request', 'bad_pairing');
      }
      pairing = { keyHash: p.keyHash, expiresIn: p.expiresIn };
    }
    const probeId = cert.id;
    const bodyHash = registerBodyHash({ probeId, port, extIp, commanders, pairingKeyHash: pairing?.keyHash, pairingExpiresIn: pairing?.expiresIn });
    const v = verifySig(cert.publicKey, registerText(this.opt.serverName, seq, bodyHash), b.sig);
    if (v === 'bad_size') return refuse(400, 'bad_request', 'bad_size');
    if (v !== 'ok') return refuse(403, 'auth_failed', v);
    this.registers++;
    const stored = this.registry.storedSeq(probeId);
    if (stored !== undefined && seq <= stored) {
      this.logRejectThrottled('direct_refused', ip, 'stale_seq', { probe: probeId.slice(0, 12) });
      return { status: 200, body: { error: 'stale_seq', storedSeq: stored } };
    }
    const relay = (reason: string, extra: Record<string, unknown> = {}): { status: number; body: Json } => {
      // If a newer registration arrived while we waited for the check, this one is stale (a failed old request must not remove the newer registration)
      const cur = this.registry.storedSeq(probeId);
      if (cur !== undefined && cur > seq) {
        this.logRejectThrottled('direct_refused', ip, 'stale_seq', { probe: probeId.slice(0, 12) });
        return { status: 200, body: { error: 'stale_seq', storedSeq: cur } };
      }
      // Unreachable or not accepted: remove the old direct registration (the Probe moves to the relay state)
      this.registry.remove(probeId);
      this.registry.noteSeq(probeId, seq, commanders);  // replace the list in the tombstone with the one just signed
      this.logRejectThrottled('direct_refused', ip, reason, { probe: probeId.slice(0, 12), ...extra });
      return { status: 200, body: { state: 'relay', reason } };
    };
    // Address: the source IPv4 and extIp must match. The reachability check therefore always targets the IPv4 address the request came from
    // (never a merely claimed address, so that the server cannot be used as a tool for scanning third parties). Registrations from an IPv6 source are answered with relay without a check
    // (Probes register over IPv4). Only with the test setting HELIX_RELAY_TEST_PRIVATE_SOURCE=1 may a private source use extIp
    const src = normalizeIp(ip);
    const testPrivate = this.opt.testPrivateSource === true;
    const privateTestSource = testPrivate && isPrivateSource(src);
    if (!net.isIPv4(src) && !privateTestSource) return relay('ipv6_source');
    if (src !== extIp && !privateTestSource) return relay('source_mismatch');
    if (!isPublicIpv4(extIp) && !testPrivate) return relay('private_address');
    // Remember the sequence number (only for requests that passed the address rules; no tombstone is created here for a new, unregistered ID. See noteSeq in registry.ts)
    this.registry.noteSeq(probeId, seq, commanders);
    if (!this.registry.retryWritable()) return relay('registry_unavailable');
    const lim = this.registry.checkLimits(probeId, extIp, ipBucket(src));
    if (lim) {
      this.limitEvent('limit_reached', lim === 'registry_full' ? 'maxRegistry' : 'maxRegistryPerIp', lim === 'registry_full' ? this.limits.maxRegistry : this.limits.maxRegistryPerIp, this.registry.size());
      return relay(lim);
    }
    // Reachability check. A refresh of an unexpired registration with the same address (e.g. a changed fingerprint list) reuses the previous check even when the rate limit has been reached
    const existing = this.registry.get(probeId);
    const sameAddr = existing !== undefined && existing.ip === extIp && existing.port === port;
    // Test for congestion (the limit on concurrent checks) before the rate (allow), so that a refused request does not use up the rate. Even under congestion, a refresh of an
    // unexpired registration with the same address reuses the previous check (merely hitting congestion must not remove a valid direct registration)
    if (this.reachInflight >= this.limits.maxConcurrentReach) {
      this.limitEvent('limit_reached', 'maxConcurrentReach', this.limits.maxConcurrentReach, this.reachInflight);
      if (!sameAddr) return relay('reach_busy');
    } else if (!this.reachLimiter.allow(probeId, ipBucket(src), extIp, port, ipv6Bucket48(src))) {
      if (!sameAddr) return relay('reach_rate_limited');
    } else {
      this.reachInflight++;
      let r;
      try {
        r = await this.reach(extIp, port, probeId, this.limits.reachTimeoutMs);
      } finally {
        this.reachInflight--;
      }
      if (!r.ok) {
        if (r.reason === 'eperm') {
          // The host blocks the outbound connection, e.g. through systemd's IPAddressDeny (the operator has to fix this)
          this.log('reach_eperm', { note: 'outbound connection for the reachability check was refused by the host (EPERM); check IPAddressDeny/IPAddressAllow in the systemd unit. Direct registrations are answered with relay' });
          return relay('reach_unavailable');
        }
        // Always answer the peer with unreachable, without the actual reason (telling a certificate mismatch from no listener would make this usable for TLS scanning). Details go to the log only
        return relay('unreachable', { detail: r.reason });
      }
    }
    // If a newer registration arrived while we waited for the check, this one is stale
    const after = this.registry.storedSeq(probeId);
    if (after !== undefined && after > seq) {
      this.logRejectThrottled('direct_refused', ip, 'stale_seq', { probe: probeId.slice(0, 12) });
      return { status: 200, body: { error: 'stale_seq', storedSeq: after } };
    }
    const lim2 = this.registry.checkLimits(probeId, extIp, ipBucket(src));
    if (lim2) return relay(lim2);
    const now = Date.now();
    const evicted = this.registry.put({ probeId, seq, ip: extIp, port, src: ipBucket(src), commanders, registeredAt: now, expiresAt: now + this.limits.registryTtlMs });
    this.registry.setPairing(probeId, pairing?.keyHash, now + (pairing?.expiresIn ?? 0) * 1000);
    for (const id of evicted) this.log('direct_replaced', { probe: id.slice(0, 12), by: probeId.slice(0, 12) });
    this.directCount++;
    this.notePeaks();
    this.log('direct_registered', { probe: probeId.slice(0, 12), ip, extIp, port, commanders: commanders.length, pairing: pairing !== undefined, version: typeof b.version === 'string' ? b.version.slice(0, 32) : '' });
    return { status: 200, body: { state: 'direct', ttl: Math.floor(this.limits.registryTtlMs / 1000) } };
  }

  /**
   * POST /v1/lookup (address lookup). The answer is 200 in all of these cases:
   *   {result:"addr", ip, port} / {result:"relay"} (relay state) / {result:"not_registered"} (the Commander is on the list, but there is no registration) / {result:"denied"}
   * A peer that is not on the list or whose signature is wrong only ever gets denied, whether or not the Probe exists (so that it cannot tell if the Probe is registered).
   * not_registered is returned only to Commanders on the list in the tombstone (kept for 24 hours) of a Probe that was registered as direct before and whose registration expired or was removed (e.g. it moved to the relay state) and that is not connected to the relay now. A Probe that was never registered as direct leaves no tombstone, so the answer is denied.
   */
  private handleLookup(ip: string, b: Json): { status: number; body: Json } {
    const probeId = b.probeId;
    if (typeof probeId !== 'string' || !HEX64.test(probeId)) {
      this.logRejectThrottled('lookup_refused', ip, 'bad_request');
      return { status: 400, body: { error: 'bad_request' } };
    }
    this.lookups++;
    const denied = (reason: string): { status: number; body: Json } => {
      this.logRejectThrottled('lookup_refused', ip, reason, { probe: probeId.slice(0, 12) });
      return { status: 200, body: { result: 'denied' } };
    };
    const answer = (result: Json, how: string): { status: number; body: Json } => {
      if (result.result === 'addr') this.addrs++;
      this.log('lookup', { probe: probeId.slice(0, 12), ip, result: result.result, by: how });
      return { status: 200, body: result };
    };
    if (b.pairKey !== undefined) {
      const h = typeof b.pairKey === 'string' ? pairKeyHash(b.pairKey) : undefined;
      if (h === undefined) {
        this.logRejectThrottled('lookup_refused', ip, 'bad_request');
        return { status: 400, body: { error: 'bad_request' } };
      }
      const e = this.registry.get(probeId);
      const p = this.registry.pairing(probeId);
      if (e && p && safeEqual(h, p.keyHash)) {
        this.registry.consumePairing(probeId);  // the address is given out only once
        return answer({ result: 'addr', ip: e.ip, port: e.port }, 'pairing');
      }
      const pc = this.probes.get(probeId);
      if (pc && this.pairingValid(pc, h)) return answer({ result: 'relay' }, 'pairing');
      return denied('pair_mismatch');
    }
    if (typeof b.cert !== 'string' || typeof b.sig !== 'string' || typeof b.ts !== 'number') {
      this.logRejectThrottled('lookup_refused', ip, 'bad_request');
      return { status: 400, body: { error: 'bad_request' } };
    }
    const cert = parseCert(b.cert);
    if (!cert.ok) return denied(cert.reason);
    const ts = b.ts;
    if (!Number.isSafeInteger(ts) || Math.abs(Date.now() - ts * 1000) > this.limits.lookupSkewMs) return denied('skew');
    const v = verifySig(cert.publicKey, lookupText(this.opt.serverName, probeId, ts), b.sig);
    if (v !== 'ok') return denied(v);
    // The replay record is keyed by the signature's (r, s) normalized to low s (ECDSA also accepts (r, n−s), so the raw signature bytes are not a reliable key)
    const sigKey = lookupReplayKey(b.sig);
    if (sigKey === undefined) return denied('bad_size');
    if (this.usedLookupSigs.has(sigKey)) return denied('replay');
    const fp = cert.id;
    const e = this.registry.get(probeId);
    const pc = e ? undefined : this.probes.get(probeId);
    let result: Json | null = null;
    if (e) result = e.commanders.includes(fp) ? { result: 'addr', ip: e.ip, port: e.port } : null;
    else if (pc) result = pc.commanders.has(fp) ? { result: 'relay' } : null;
    else if (this.registry.listed(probeId, fp)) result = { result: 'not_registered' };
    if (!result) return denied(e || pc ? 'not_listed' : 'unknown_probe');  // requests from peers not on the list are not recorded (so that self-made certificates cannot flood the records)
    // Record only answers given to peers on the list. When the records are full, refuse instead of evicting old ones (an evicted signature could be replayed).
    // The space is also divided per Probe, so that someone who registers their own Probe and lists their own fingerprint cannot fill the space shared by everyone:
    //   - Only a Probe that has reached the per-Probe limit (lookupRecordsPerProbe) is refused, with 429
    //   - When the overall space is full, only Probes with many records (at least the guaranteed minimum, lookupRecordsFloor) are refused. Probes with few records (normal use) still get through
    const perProbe = this.lookupSigsPerProbe.get(probeId) ?? 0;
    if (perProbe >= this.limits.lookupRecordsPerProbe) {
      this.logRejectThrottled('lookup_refused', ip, 'probe_lookup_rate', { probe: probeId.slice(0, 12) });
      return { status: 429, body: { error: 'rate_limited' } };
    }
    if (this.usedLookupSigs.size >= this.limits.maxTrackedIps * 5 && perProbe >= this.limits.lookupRecordsFloor) {
      this.limitEvent('limit_reached', 'lookupReplayRecords', this.limits.maxTrackedIps * 5, this.usedLookupSigs.size);
      this.logRejectThrottled('lookup_refused', ip, 'replay_records_full', { probe: probeId.slice(0, 12) });
      return { status: 503, body: { error: 'overloaded' } };
    }
    // Expiry: a signature is accepted only while |now − ts| ≤ lookupSkewMs. Records older than that are not needed (keeps the number of records down)
    this.usedLookupSigs.set(sigKey, { exp: Math.min(Date.now() + this.limits.lookupSkewMs * 2, ts * 1000 + this.limits.lookupSkewMs + 1000), probe: probeId });
    this.lookupSigsPerProbe.set(probeId, perProbe + 1);
    return answer(result, 'cert');
  }

  private pairingValid(pc: ProbeConn, keyHash: string): boolean {
    if (!pc.pairing) return false;
    if (pc.pairing.expiresAt <= Date.now()) {
      pc.pairing = null;
      return false;
    }
    return safeEqual(keyHash, pc.pairing.keyHash);
  }

  // The client's IP. Only for requests from the reverse proxy (127.0.0.1), use the last element of X-Forwarded-For (the one the proxy added)
  private clientIp(req: http.IncomingMessage): string {
    const remote = normalizeIp(req.socket.remoteAddress ?? '');
    const loopback = remote === '127.0.0.1' || remote === '::1';
    if (this.opt.trustProxy && loopback) {
      const xff = req.headers['x-forwarded-for'];
      const last = (Array.isArray(xff) ? xff.join(',') : xff ?? '').split(',').map((s) => s.trim()).filter(Boolean).pop();
      if (last && net.isIP(last) !== 0) return normalizeIp(last);  // do not trust anything that is not a valid IP (it would pollute the logs and the rate counting)
    }
    return remote;
  }

  // Count a refusal (every one, for the summary log) and log it (throttled to one line per 5 seconds for the same source and reason)
  private logRejectThrottled(event: string, ip: string, reason: string, extra: Record<string, unknown> = {}): void {
    this.countRefused(event, reason);
    const key = `${event}:${ipBucket(ip)}:${reason}`;
    const now = Date.now();
    const prev = this.rejectLogAt.get(key) ?? 0;
    if (now - prev < 5000) return;
    if (this.rejectLogAt.size > 2000) this.rejectLogAt.clear();
    this.rejectLogAt.set(key, now);
    this.log(event, { ip, reason, ...extra });
  }

  private onUpgrade(req: http.IncomingMessage, socket: import('stream').Duplex, head: Buffer): void {
    socket.on('error', () => socket.destroy());
    const ip = this.clientIp(req);
    const bucket = ipBucket(ip);
    const path = (req.url ?? '').split('?')[0];
    this.upgrades++;
    // When reason is given, the reason code is added in the X-Helix-Reason header
    const reject = (status: number, text: string, reason?: string): void => {
      const extra = reason !== undefined ? `X-Helix-Reason: ${reason}\r\n` : '';
      if (socket.writable) socket.write(`HTTP/1.1 ${status} ${text}\r\nConnection: close\r\n${extra}Content-Length: 0\r\n\r\n`);
      socket.destroy();
    };
    if (req.headers.origin !== undefined) {
      this.logRejectThrottled('reject', ip, 'origin_present');
      return reject(403, 'Forbidden');
    }
    if (path !== '/v1/probe' && path !== '/v1/connect') {
      this.countRefused('reject', 'not_found');  // count only (no log line)
      return reject(404, 'Not Found');
    }
    if (!this.rateAllowed(this.upgradeTimes, bucket, this.limits.upgradesPerMinutePerIp)) {
      this.logRejectThrottled('reject', ip, 'upgrades_per_minute');
      return reject(429, 'Too Many Requests', 'rate_limited');
    }
    // Total concurrent connections (including those still authenticating). Keeps a peer that connects from ever-changing IPv6 /64s from exhausting file descriptors and memory
    if (this.wss.clients.size >= this.limits.maxConnections) {
      this.logRejectThrottled('reject', ip, 'max_connections');
      this.limitEvent('limit_reached', 'maxConnections', this.limits.maxConnections, this.wss.clients.size);
      return reject(503, 'Service Unavailable', 'relay_connections_full');
    }
    if ((this.connPerIp.get(bucket) ?? 0) >= this.limits.maxConnPerIp) {
      this.logRejectThrottled('reject', ip, 'conn_per_ip');
      return reject(429, 'Too Many Requests', 'relay_connections_full_ip');
    }
    this.wss.handleUpgrade(req, socket, head, (ws) => {
      this.connPerIp.set(bucket, (this.connPerIp.get(bucket) ?? 0) + 1);
      ws.once('close', () => {
        const n = (this.connPerIp.get(bucket) ?? 1) - 1;
        if (n <= 0) this.connPerIp.delete(bucket);
        else this.connPerIp.set(bucket, n);
      });
      this.notePeaks();
      if (path === '/v1/probe') this.onProbe(ws, ip);
      else this.onCommander(ws, ip);
    });
  }

  /** Number of frames handed to each socket that have not been written yet */
  private readonly unsent = new WeakMap<WebSocket, number>();
  private readonly written = new WeakMap<WebSocket, number>();

  private send(ws: WebSocket, data: Buffer | string, binary: boolean, written?: () => void): void {
    this.unsent.set(ws, (this.unsent.get(ws) ?? 0) + 1);
    // The callback runs once per frame, also when the socket is closed before the frame is written
    ws.send(data, { binary }, () => {
      this.unsent.set(ws, (this.unsent.get(ws) ?? 1) - 1);
      this.written.set(ws, this.framesWritten(ws) + 1);
      written?.();
    });
  }

  /** Number of frames written to a peer so far. While data is waiting, a change means that the peer is still reading (the amount waiting may grow meanwhile, because others keep adding to it) */
  private framesWritten(ws: WebSocket): number {
    return this.written.get(ws) ?? 0;
  }

  /** Memory taken by the data waiting to be sent to a peer (the payload plus a fixed amount for every frame) */
  private waiting(ws: WebSocket): number {
    return ws.bufferedAmount + (this.unsent.get(ws) ?? 0) * FRAME_OVERHEAD;
  }

  private sendJson(ws: WebSocket, obj: unknown): void {
    if (ws.readyState === WebSocket.OPEN) this.send(ws, JSON.stringify(obj), false);
  }

  private parseText(data: RawData, isBinary: boolean, maxBytes = 16 * 1024): Json | null {
    if (isBinary) return null;
    const len = Array.isArray(data) ? data.reduce((n, b) => n + b.length, 0) : Buffer.isBuffer(data) ? data.length : (data as ArrayBuffer).byteLength;
    if (len > maxBytes) return null;
    try {
      const v = JSON.parse(data.toString('utf8'));
      return v && typeof v === 'object' && !Array.isArray(v) ? (v as Json) : null;
    } catch {
      return null;
    }
  }

  // ---- Probe (the always-on connection of the relay state)
  private onProbe(ws: WebSocket, ip: string): void {
    const nonce = crypto.randomBytes(32).toString('base64');
    this.sendJson(ws, { type: 'challenge', nonce });
    let probe: ProbeConn | null = null;
    let handshakeDone = false;
    // While one answer is still waiting to be written, do not queue another: a peer that sends malformed messages and does not read would fill the memory
    let answering = false;
    const badRequest = (): void => {
      if (answering || ws.readyState !== WebSocket.OPEN) return;
      answering = true;
      this.send(ws, JSON.stringify({ type: 'error', code: 'bad_request' }), false, () => (answering = false));
    };
    const timer = setTimeout(() => {
      if (!handshakeDone) {
        handshakeDone = true;  // do not treat a first message arriving after the timeout as authentication
        this.logRejectThrottled('register_refused', ip, 'handshake_timeout');
        ws.close(CLOSE.handshakeTimeout, 'handshake timeout');
      }
    }, this.limits.handshakeMs);

    ws.on('message', (data, isBinary) => {
      try {
        if (ws.readyState !== WebSocket.OPEN) return;  // drop messages on a connection that is closing
        if (!handshakeDone) {
          // Accept only the first message as authentication (messages that follow a failure are dropped)
          handshakeDone = true;
          clearTimeout(timer);
          const msg = this.parseText(data, isBinary);
          if (!msg || msg.type !== 'register') {
            this.logRejectThrottled('register_refused', ip, 'bad_request');
            this.sendJson(ws, { type: 'error', code: 'bad_request' });
            ws.close(CLOSE.badRequest, 'bad request');
            return;
          }
          const r = this.register(ws, ip, nonce, msg);
          if (!r.ok) {
            this.logRejectThrottled('register_refused', ip, r.reason);
            this.sendJson(ws, { type: 'error', code: r.code, ...(r.retryAfter !== undefined ? { retryAfter: r.retryAfter } : {}) });
            if (ws.readyState === WebSocket.OPEN) ws.close(r.close, r.code);
            return;
          }
          probe = r.probe;
          return;
        }
        if (!probe) return;
        if (isBinary) {
          const buf = data as Buffer;
          if (buf.length < 4) return;
          const s = this.sessions.get(buf.readUInt32BE(0));
          if (!s || s.probe !== probe || !s.ready) return;
          this.fromProbe(s, buf.subarray(4));
          return;
        }
        const msg = this.parseText(data, false);
        // Do not silently drop oversized or malformed text (if a commanders update were dropped, the Probe would have no way of knowing)
        if (!msg) return badRequest();
        if (msg.type === 'commanders') {
          const list = parseFingerprints(msg.list, this.limits.maxFingerprints);
          if (!list) return badRequest();
          probe.commanders = new Set(list);
          return;
        }
        if (msg.type === 'pairing') {
          if (msg.keyHash === null || msg.expiresIn === 0) {
            probe.pairing = null;
            return;
          }
          if (typeof msg.keyHash !== 'string' || !HEX64.test(msg.keyHash) || typeof msg.expiresIn !== 'number' || !Number.isInteger(msg.expiresIn) || msg.expiresIn < 1 || msg.expiresIn * 1000 > this.limits.pairingMaxMs) {
            return badRequest();
          }
          probe.pairing = { keyHash: msg.keyHash, expiresAt: Date.now() + msg.expiresIn * 1000 };
          return;
        }
        if (typeof msg.session !== 'number') return;
        const s = this.sessions.get(msg.session);
        if (!s || s.probe !== probe) return;
        if (msg.type === 'accepted' && !s.ready) {
          s.ready = true;
          this.readyCount++;
          if (s.acceptTimer) clearTimeout(s.acceptTimer);
          if (this.limits.readyIdleMs > 0) {
            // Do not let a session without data flowing in both directions keep occupying one of the Probe's slots
            s.idleTimer = setTimeout(() => {
              if (!(s.fromCommander && s.fromProbe)) this.endSession(s, CLOSE.idle, 'ready_idle');
            }, this.limits.readyIdleMs);
          }
          this.sendJson(s.commander, { type: 'ready' });
          this.log('session_ready', { session: s.id, probe: probe.id.slice(0, 12), ip: s.ip, kind: s.kind });
        } else if (msg.type === 'rejected' && !s.ready) {
          this.sendJson(s.commander, { type: 'error', code: 'rejected' });
          this.endSession(s, CLOSE.rejected, 'rejected');
        } else if (msg.type === 'close') {
          this.endSession(s, CLOSE.sessionEnded, 'probe_closed', false);  // the Probe itself closed it, so do not send close back to the Probe
        }
      } catch (e) {
        // An unexpected exception must not bring down the whole process (cut only this connection)
        this.log('handler_error', { where: 'probe', message: e instanceof Error ? e.message.slice(0, 200) : 'unknown' });
        ws.terminate();
      }
    });
    ws.on('pong', () => {
      if (probe) probe.missedPings = 0;
    });
    ws.on('close', () => {
      clearTimeout(timer);
      if (probe) this.detachProbe(probe, 'probe_offline');
    });
    ws.on('error', () => undefined);
  }

  /** Detach a Probe's registration (disconnected, replaced or time limit). The cleanup runs only once, however often this is called */
  private detachProbe(probe: ProbeConn, event: string): void {
    if (probe.detached) return;
    probe.detached = true;
    if (this.probes.get(probe.id) === probe) this.probes.delete(probe.id);
    const bucket = ipBucket(probe.ip);
    const n = (this.probesPerIp.get(bucket) ?? 1) - 1;
    if (n <= 0) this.probesPerIp.delete(bucket);
    else this.probesPerIp.set(bucket, n);
    for (const sid of [...probe.sessions]) {
      const s = this.sessions.get(sid);
      if (s) this.endSession(s, CLOSE.probeOffline, 'probe_offline', false);
    }
    if (probe.limitReachedAt > 0 && event !== 'probe_replaced') {
      // Disconnected after reaching the time limit (including when the Probe itself disconnected during the grace period): start the interval. Reconnecting must not start a fresh time limit
      this.blockProbe(probe);
    } else if (this.limits.probeTimeLimitMs > 0 && event !== 'probe_replaced') {
      this.recentStarts.set(probe.id, { connectedAt: probe.connectedAt, until: Date.now() + RECENT_START_MS });
      while (this.recentStarts.size > this.limits.maxTrackedIps) {
        const oldest = this.recentStarts.keys().next().value;
        if (oldest === undefined) break;
        this.recentStarts.delete(oldest);
      }
    }
    this.log(event, { probe: probe.id.slice(0, 12), ip: probe.ip });
  }

  private register(ws: WebSocket, ip: string, nonce: string, msg: Json): RegisterResult {
    const refuse = (code: string, close: number, reason: string, retryAfter?: number): RegisterResult => ({ ok: false, code, close, reason, retryAfter });
    // Check types and sizes first (a Probe certificate is about 1 KB in DER; a signature is 64 bytes = 88 Base64 characters)
    if (typeof msg.cert !== 'string' || msg.cert.length > 6000 || typeof msg.sig !== 'string' || msg.sig.length > 128) return refuse('bad_request', CLOSE.badRequest, 'bad_request');
    if (this.opt.secret !== undefined && !(typeof msg.secret === 'string' && msg.secret.length <= 512 && safeEqual(msg.secret, this.opt.secret))) return refuse('auth_failed', CLOSE.authFailed, 'secret');
    const cert = parseCert(msg.cert);
    if (!cert.ok) return refuse(cert.code, CLOSE.badRequest, cert.reason);
    const v = verifySig(cert.publicKey, relayText(this.opt.serverName, nonce), msg.sig);
    if (v === 'bad_size') return refuse('bad_request', CLOSE.badRequest, 'bad_size');
    if (v === 'verify_error') return refuse('bad_cert', CLOSE.badRequest, 'verify_error');
    if (v !== 'ok') return refuse('auth_failed', CLOSE.authFailed, 'signature');
    const commanders = parseFingerprints(msg.commanders, this.limits.maxFingerprints);
    if (!commanders) return refuse('bad_request', CLOSE.badRequest, 'bad_commanders');
    const id = cert.id;
    const bucket = ipBucket(ip);
    // Interval after the time limit (tracked by both the Probe ID and the source IP, so that creating a new ID does not get around it)
    const now = Date.now();
    const until = Math.max(this.blockedProbes.get(id) ?? 0, this.blockedIps.get(bucket) ?? 0);
    if (until > now) return refuse('relay_time_limit', CLOSE.timeLimit, 'relay_time_limit', Math.ceil((until - now) / 1000));
    const existing = this.probes.get(id);
    if (!existing && this.probes.size >= this.limits.maxProbes) {
      this.limitEvent('limit_reached', 'maxProbes', this.limits.maxProbes, this.probes.size);
      return refuse('relay_full', CLOSE.limits, 'max_probes');
    }
    if ((this.probesPerIp.get(bucket) ?? 0) >= this.limits.maxProbesPerIp && !(existing && ipBucket(existing.ip) === bucket)) {
      this.limitEvent('limit_reached', 'maxProbesPerIp', this.limits.maxProbesPerIp, this.probesPerIp.get(bucket) ?? 0);
      return refuse('relay_full_ip', CLOSE.limits, 'max_probes_per_ip');
    }
    if (existing) {
      // The same Probe reconnected: detach and close the old connection right away. If it does not finish closing, terminate it
      this.detachProbe(existing, 'probe_replaced');
      existing.ws.close(CLOSE.replaced, 'replaced');
      const old = existing.ws;
      setTimeout(() => {
        if (old.readyState !== WebSocket.CLOSED) old.terminate();
      }, 2000).unref();
    }
    const probe: ProbeConn = {
      ws,
      id,
      ip,
      name: typeof msg.name === 'string' ? msg.name.slice(0, 64) : '',
      sessions: new Set(),
      commanders: new Set(commanders),
      pairing: null,
      missedPings: 0,
      paused: false,
      pausedSincePing: false,
      stallSince: 0,
      stallWritten: 0,
      connectedAt: now,
      // carry over the time limit (reconnecting must not extend it)
      limitReachedAt: existing?.limitReachedAt ?? 0,
      detached: false,
    };
    const recent = this.recentStarts.get(id);
    if (existing) probe.connectedAt = existing.connectedAt;
    else if (recent && recent.until > now) probe.connectedAt = recent.connectedAt;
    this.recentStarts.delete(id);
    this.probes.set(id, probe);
    this.probesPerIp.set(bucket, (this.probesPerIp.get(bucket) ?? 0) + 1);
    // Moved to the relay state: remove the direct registration (address lookups are then answered with relay).
    // However, a Probe that sends direct: true (Probe 0.18.0 and later) stays in the direct state and keeps the always-on connection as a fallback for Commanders that cannot reach it directly.
    // In that case, keep the direct registration (lookups are answered with addr; if the direct connection fails, the Commander uses connect to go through the relay)
    if (msg.direct !== true) this.registry.remove(id);
    this.registered++;
    this.notePeaks();
    this.sendJson(ws, { type: 'registered', probeId: id });
    this.log('probe_registered', { probe: id.slice(0, 12), ip, commanders: commanders.length, version: typeof msg.version === 'string' ? msg.version.slice(0, 32) : '' });
    return { ok: true, probe };
  }

  // ---- Commander
  private onCommander(ws: WebSocket, ip: string): void {
    let session: Session | null = null;
    let state: 'connect' | 'auth' | 'done' = 'connect';
    let probeId = '';
    let kind: SessionKind = 'control';
    let nonce = '';
    let timer = setTimeout(() => onTimeout(), this.limits.handshakeMs);
    const onTimeout = (): void => {
      if (state === 'done') return;
      state = 'done';  // do not treat a first message arriving after the timeout as authentication
      this.logRejectThrottled('connect_refused', ip, 'handshake_timeout');
      ws.close(CLOSE.handshakeTimeout, 'handshake timeout');
    };
    const refuse = (code: string, closeCode: number, reason = code, extra: Json = {}): void => {
      state = 'done';
      clearTimeout(timer);
      this.sendJson(ws, { type: 'error', code, ...extra });
      ws.close(closeCode, code);
      this.logRejectThrottled('connect_refused', ip, reason, probeId ? { probe: probeId.slice(0, 12), kind } : {});
    };

    ws.on('message', (data, isBinary) => {
      try {
        if (ws.readyState !== WebSocket.OPEN) return;  // drop messages on a connection that is closing
        if (state === 'connect') {
          const msg = this.parseText(data, isBinary);
          if (!msg || msg.type !== 'connect' || typeof msg.probeId !== 'string' || !HEX64.test(msg.probeId) || (msg.kind !== undefined && !SESSION_KINDS.includes(msg.kind as SessionKind))) {
            return refuse('bad_request', CLOSE.badRequest);
          }
          probeId = msg.probeId;
          kind = (msg.kind as SessionKind | undefined) ?? 'control';
          this.connects++;
          if (!this.rateAllowed(this.connectTimes, ipBucket(ip), this.limits.connectsPerMinutePerIp)) return refuse('rate_limited', CLOSE.limits);
          // Signed connect: send a nonce and wait for a signature made with the key of the Commander's certificate (or for a pairing key). Do not reveal yet whether the Probe exists
          nonce = crypto.randomBytes(32).toString('base64');
          state = 'auth';
          clearTimeout(timer);
          timer = setTimeout(() => onTimeout(), this.limits.handshakeMs);
          this.sendJson(ws, { type: 'challenge', nonce });
          return;
        }
        if (state === 'auth') {
          state = 'done';
          clearTimeout(timer);
          const msg = this.parseText(data, isBinary);
          if (!msg || msg.type !== 'auth') return refuse('bad_request', CLOSE.badRequest);
          const auth = this.authorizeConnect(msg, probeId, kind, nonce);
          if (!auth.ok) return refuse(auth.code, auth.code === 'bad_request' ? CLOSE.badRequest : auth.code === 'not_registered' ? CLOSE.probeOffline : CLOSE.denied, auth.reason);
          const r = this.openSession(ws, ip, auth.probe, kind, auth.fp);
          if (!r.ok) return refuse(r.code, r.code === 'relay_time_limit' ? CLOSE.timeLimit : CLOSE.limits, r.reason, r.retryAfter !== undefined ? { retryAfter: r.retryAfter } : {});
          session = r.session;
          return;
        }
        if (!session) return;  // drop messages that follow a refusal
        if (!isBinary || !session.ready) {
          this.endSession(session, CLOSE.badRequest, 'protocol');
          return;
        }
        const payload = data as Buffer;
        // 4 bytes are prepended when forwarding to the Probe. Make sure the result still fits the limit for one frame (maxFrameBytes)
        if (payload.length + 4 > this.limits.maxFrameBytes) {
          this.endSession(session, CLOSE.limits, 'frame_too_large');
          return;
        }
        this.fromCommander(session, payload);
      } catch (e) {
        this.log('handler_error', { where: 'commander', message: e instanceof Error ? e.message.slice(0, 200) : 'unknown' });
        ws.terminate();
      }
    });
    ws.on('pong', () => {
      if (session) session.commanderMissedPings = 0;
    });
    ws.on('close', () => {
      clearTimeout(timer);
      if (session) this.endSession(session, CLOSE.sessionEnded, 'commander_closed');
    });
    ws.on('error', () => undefined);
  }

  /**
   * Authentication of connect: either a signature with the Commander's certificate (its fingerprint is on that Probe's list) or a pairing key (matches the unexpired hash the Probe sent).
   * Not on the list, bad signature and unregistered ID all give denied (not distinguished). A Probe that lists the Commander but is not in the relay state (direct state or tombstone) gives not_registered.
   */
  private authorizeConnect(msg: Json, probeId: string, kind: SessionKind, nonce: string): { ok: true; probe: ProbeConn; fp: string | null } | { ok: false; code: string; reason: string } {
    const pc = this.probes.get(probeId);
    if (msg.pairKey !== undefined) {
      const h = typeof msg.pairKey === 'string' ? pairKeyHash(msg.pairKey) : undefined;
      if (h === undefined) return { ok: false, code: 'bad_request', reason: 'bad_request' };
      if (pc && this.pairingValid(pc, h)) return { ok: true, probe: pc, fp: null };
      return { ok: false, code: 'denied', reason: pc ? 'pair_mismatch' : 'unknown_probe' };
    }
    if (typeof msg.cert !== 'string' || typeof msg.sig !== 'string') return { ok: false, code: 'bad_request', reason: 'bad_request' };
    const cert = parseCert(msg.cert);
    if (!cert.ok) return { ok: false, code: 'denied', reason: cert.reason };
    const v = verifySig(cert.publicKey, connectText(this.opt.serverName, nonce, probeId, kind), msg.sig);
    if (v !== 'ok') return { ok: false, code: 'denied', reason: v };
    if (pc) return pc.commanders.has(cert.id) ? { ok: true, probe: pc, fp: cert.id } : { ok: false, code: 'denied', reason: 'not_listed' };
    if (this.registry.listed(probeId, cert.id)) return { ok: false, code: 'not_registered', reason: 'not_on_relay' };
    return { ok: false, code: 'denied', reason: 'unknown_probe' };
  }

  /** Count the events within the window (60 seconds by default); returns false at the limit. Old entries are dropped so that the number of tracked IPs does not grow too large */
  private rateAllowed(map: Map<string, number[]>, ip: string, max: number): boolean {
    const now = Date.now();
    const list = (map.get(ip) ?? []).filter((t) => now - t < this.limits.rateWindowMs);
    if (list.length >= max) {
      map.delete(ip);
      map.set(ip, list);
      return false;
    }
    list.push(now);
    map.delete(ip);  // move to the end of the Map (the newest side)
    map.set(ip, list);
    while (map.size > this.limits.maxTrackedIps) {
      const oldest = map.keys().next().value;
      if (oldest === undefined) break;
      map.delete(oldest);
    }
    return true;
  }

  private pruneRates(map: Map<string, number[]>): void {
    const now = Date.now();
    for (const [ip, list] of map) {
      if (list.length === 0 || now - list[list.length - 1] >= this.limits.rateWindowMs) map.delete(ip);
    }
  }

  /** Check the limits for each kind and start a session. code is the reason code returned to the Commander; reason is the reason for the log (which limit was hit) */
  private openSession(ws: WebSocket, ip: string, probe: ProbeConn, kind: SessionKind, fp: string | null): { ok: true; session: Session } | { ok: false; code: string; reason: string; retryAfter?: number } {
    const l = this.limits;
    const fail = (code: string, reason: string, limitName?: string, limit?: number, current?: number): { ok: false; code: string; reason: string } => {
      if (limitName !== undefined) this.limitEvent('limit_reached', limitName, limit as number, current as number);
      return { ok: false, code, reason };
    };
    if (probe.limitReachedAt > 0) return { ok: false, code: 'relay_time_limit', reason: 'relay_time_limit', retryAfter: this.timeLimitRetryAfter(probe) };
    const bucket = ipBucket(ip);
    let kindTotal = 0;
    let ipTotal = 0;
    let ipKind = 0;
    for (const s of this.sessions.values()) {
      if (s.kind === kind) kindTotal++;
      if (ipBucket(s.ip) === bucket) {
        ipTotal++;
        if (s.kind === kind) ipKind++;
      }
    }
    const kindCode = kind === 'media' ? 'relay_media_full' : kind === 'bulk' ? 'relay_bulk_full' : 'relay_sessions_full';
    const kindIpCode = kind === 'media' ? 'relay_media_full' : kind === 'bulk' ? 'relay_bulk_full' : 'relay_sessions_full_ip';
    const kindName = kind === 'media' ? 'maxMediaSessions' : kind === 'bulk' ? 'maxBulkSessions' : 'maxControlSessions';
    const kindMax = kind === 'media' ? l.maxMediaSessions : kind === 'bulk' ? l.maxBulkSessions : l.maxControlSessions;
    const kindIpMax = kind === 'media' ? l.maxMediaSessionsPerIp : kind === 'bulk' ? l.maxBulkSessionsPerIp : l.maxControlSessionsPerIp;
    if (this.sessions.size >= l.maxSessions) return fail('relay_sessions_full', 'max_sessions', 'maxSessions', l.maxSessions, this.sessions.size);
    if (kindTotal >= kindMax) return fail(kindCode, `max_${kind}_sessions`, kindName, kindMax, kindTotal);
    if (ipTotal >= l.maxSessionsPerIp) return fail('relay_sessions_full_ip', 'max_sessions_per_ip', 'maxSessionsPerIp', l.maxSessionsPerIp, ipTotal);
    if (ipKind >= kindIpMax) return fail(kindIpCode, `max_${kind}_sessions_per_ip`);
    // Per Probe (counted on the spot; the per-Probe limits are small). The per-kind limits are checked before the Probe's overall limit (so that the reason in the log shows which limit it was)
    let probeKindSame = 0;
    for (const sid of probe.sessions) {
      const o = this.sessions.get(sid);
      if (!o || o.kind !== kind) continue;
      if (kind === 'control' && ipBucket(o.ip) === bucket) probeKindSame++;
      else if (kind === 'media') probeKindSame++;
      else if (kind === 'bulk' && (fp !== null ? o.fp === fp : o.fp === null && ipBucket(o.ip) === bucket)) probeKindSame++;
    }
    if (kind === 'control' && probeKindSame >= l.maxSessionsPerIpPerProbe) return fail('relay_sessions_full_probe', 'max_sessions_per_ip_probe');
    // When the media or bulk slots are taken by an old, apparently dead session of the same Commander (same fingerprint) that does not answer pings or whose sending has stalled,
    // replace the old one (otherwise reconnecting would keep being refused for as long as an old connection that dropped silently remains).
    // A live old session is not cut (a second one from the same Commander is still refused). Connections made with a pairing key (fp === null) are not replaced
    const probeKindMax = kind === 'media' ? l.maxMediaPerProbe : kind === 'bulk' ? l.maxBulkPerCommanderPerProbe : Infinity;
    if (fp !== null && probeKindSame >= probeKindMax) {
      for (const sid of [...probe.sessions]) {
        const o = this.sessions.get(sid);
        // The count is incremented just before a ping is sent and reset to 0 by a pong. 1 can simply mean a reply is still pending, so only 2 or more (a whole cycle without an answer) is taken as dead.
        // Likewise, a sending stall counts only once it has lasted 10 seconds, so that a momentary hiccup does not cut a live session
        const stalled = o?.p2cStallSince ? Date.now() - o.p2cStallSince > 10_000 : false;
        if (!o || o.kind !== kind || o.fp !== fp || !(o.commanderMissedPings >= 2 || stalled)) continue;
        this.endSession(o, CLOSE.replaced, 'replaced');
        probeKindSame--;
        break;
      }
    }
    if (kind === 'media' && probeKindSame >= l.maxMediaPerProbe) return fail('relay_media_full', 'max_media_per_probe');
    if (kind === 'bulk' && probeKindSame >= l.maxBulkPerCommanderPerProbe) return fail('relay_bulk_full', 'max_bulk_per_commander_probe');
    if (probe.sessions.size >= l.maxSessionsPerProbe) return fail('relay_sessions_full_probe', 'max_sessions_per_probe');
    // What earlier sessions sent stays queued for the Probe after they end. While a Probe is far behind, take no new session for it, so that one session after another cannot add to that without limit
    if (this.waiting(probe.ws) > l.peerBufferedBytes * PROBE_BACKLOG_FACTOR) return fail('relay_sessions_full_probe', 'probe_backlog');
    while (this.sessions.has(this.nextSession)) this.nextSession = this.nextSession >= 0xfffffff0 ? 1 : this.nextSession + 1;  // avoid numbers that are still in use
    const rate = kindRate(l, kind);
    const s: Session = {
      id: this.nextSession,
      kind,
      probe,
      commander: ws,
      ip,
      fp,
      commanderMissedPings: 0,
      ready: false,
      fromCommander: false,
      fromProbe: false,
      idleTimer: null,
      bytes: 0,
      startedAt: Date.now(),
      acceptTimer: null,
      limitTimer: null,
      ended: false,
      queue: new ByteQueue(),
      pauseLogged: false,
      ledger: new CreditLedger(l.windowBytes),
      p2c: new TokenBucket(rate.rate, rate.burst),
      c2p: new TokenBucket(rate.rate, rate.burst),
      pumpTimer: null,
      resumeTimer: null,
      commanderPaused: false,
      pausedSincePing: false,
      p2cStallSince: 0,
      p2cStallWritten: 0,
      c2pStallSince: 0,
      c2pStallWritten: 0,
    };
    this.nextSession = this.nextSession >= 0xfffffff0 ? 1 : this.nextSession + 1;
    this.sessions.set(s.id, s);
    probe.sessions.add(s.id);
    s.acceptTimer = setTimeout(() => {
      if (!s.ready) {
        this.sendJson(ws, { type: 'error', code: 'probe_timeout' });
        this.endSession(s, CLOSE.probeOffline, 'probe_timeout');
      }
    }, l.acceptMs);
    // setTimeout treats anything above 2^31-1 ms (about 24.8 days) as 1 ms. The allowed range (limits.ts) already prevents this; clamp here to be safe
    s.limitTimer = setTimeout(() => this.endSession(s, CLOSE.limits, 'session_max_time'), Math.min(l.sessionMaxMs, 0x7fffffff));
    this.opened++;
    this.notePeaks();
    this.sendJson(probe.ws, { type: 'open', session: s.id, kind, window: l.windowBytes });
    this.log('session_open', { session: s.id, probe: probe.id.slice(0, 12), ip, kind, auth: fp === null ? 'pairing' : 'cert' });
    return { ok: true, session: s };
  }

  // ---- Flow control (the ciphertext is passed through unchanged. Contents are neither inspected nor recorded; only sizes and the amounts waiting to be sent are counted)

  /** Watches for data in both directions (cancels the ready idle timer) and enforces the byte limit of the session */
  private account(s: Session, n: number, fromCommander: boolean): boolean {
    if (n > 0 && s.idleTimer) {
      if (fromCommander) s.fromCommander = true;
      else s.fromProbe = true;
      if (s.fromCommander && s.fromProbe) {
        clearTimeout(s.idleTimer);
        s.idleTimer = null;
      }
    }
    s.bytes += Math.max(1, n);
    if (s.bytes > this.limits.sessionMaxBytes) {
      this.endSession(s, CLOSE.limits, 'session_max_bytes');
      return false;
    }
    return true;
  }

  /** Totals of the data waiting to be sent (overall and per source). The send loop calls this very often, so the result is reused for 10 milliseconds */
  private bufferedCache: { at: number; total: number; perIp: Map<string, number> } | null = null;

  private bufferedSnapshot(): { total: number; perIp: Map<string, number> } {
    const now = Date.now();
    if (this.bufferedCache && now - this.bufferedCache.at < 10) return this.bufferedCache;
    let total = 0;
    for (const c of this.wss.clients) total += this.waiting(c);
    const perIp = new Map<string, number>();
    const counted = new Set<ProbeConn>();
    for (const s of this.sessions.values()) {
      const queued = s.queue.bytes + s.queue.length * FRAME_OVERHEAD;
      total += queued;
      const b = ipBucket(s.ip);
      let n = (perIp.get(b) ?? 0) + this.waiting(s.commander) + queued;
      if (!counted.has(s.probe)) {
        counted.add(s.probe);
        n += this.waiting(s.probe.ws);
      }
      perIp.set(b, n);
    }
    this.bufferedCache = { at: now, total, perIp };
    return this.bufferedCache;
  }

  /** Whether the data waiting to be sent exceeds the overall or per-source limit (while it does, no credit is granted and reading is paused; connections are not cut) */
  private bufferedOver(ip: string): boolean {
    const snap = this.bufferedSnapshot();
    if (snap.total > this.limits.maxTotalBuffered) return true;
    return (snap.perIp.get(ipBucket(ip)) ?? 0) > this.limits.maxBufferedPerIp;
  }

  /** Probe → Commander: queue the data and send it on (the Probe sends only as much as its credit allows) */
  private fromProbe(s: Session, payload: Buffer): void {
    if (s.commander.readyState !== WebSocket.OPEN) return;
    if (!this.account(s, payload.length, false)) return;
    if (payload.length === 0) return;
    s.queue.push(payload);
    s.ledger.received(payload.length);
    if (s.ledger.overflowing(s.queue.bytes) && !s.probe.paused) {
      // A Probe that ignores its credit (e.g. an old version): do not cut it; pause reading from the Probe to make it wait (TCP backpressure)
      s.probe.paused = true;
      s.probe.pausedSincePing = true;
      s.probe.ws.pause();
      if (!s.pauseLogged) this.log('probe_paused', { probe: s.probe.id.slice(0, 12), session: s.id, reason: 'window_exceeded' });
      s.pauseLogged = true;
    }
    this.pump(s);
  }

  private schedulePump(s: Session, ms: number): void {
    if (s.ended || s.pumpTimer) return;
    s.pumpTimer = setTimeout(() => {
      s.pumpTimer = null;
      this.pump(s);
    }, Math.max(POLL_MS, Math.min(ms, 1000)));
  }

  private pump(s: Session): void {
    if (s.ended) return;
    if (s.pumpTimer) {
      clearTimeout(s.pumpTimer);
      s.pumpTimer = null;
    }
    const c = s.commander;
    if (c.readyState !== WebSocket.OPEN) return;
    const now = Date.now();
    let wait = 0;
    let peerBlocked = false;
    const over = this.bufferedOver(s.ip);
    while (s.queue.length > 0) {
      if (this.waiting(c) > this.limits.peerBufferedBytes) {
        peerBlocked = true;
        wait = POLL_MS;
        break;
      }
      if (over) {
        wait = 50;
        break;
      }
      const w = s.p2c.waitMs();
      if (w > 0) {
        wait = w;
        break;
      }
      const buf = s.queue.shift();
      s.p2c.take(buf.length);
      this.send(c, buf, true);
      s.p2cStallSince = 0;  // there was room again, so the Commander is making progress
    }
    // Progress watch: if sending is stalled on the peer's (the Commander's) send buffer and nothing has been written for slowPeerMs, close with slow_peer
    if (peerBlocked) {
      const written = this.framesWritten(c);
      if (s.p2cStallSince === 0 || written !== s.p2cStallWritten) {
        s.p2cStallSince = now;
        s.p2cStallWritten = written;
      } else if (now - s.p2cStallSince >= this.limits.slowPeerMs) {
        this.endSession(s, CLOSE.slowPeer, 'slow_peer');
        return;
      }
    } else {
      s.p2cStallSince = 0;
    }
    // Credit: return to the Probe the amount that has left the server (withheld while too much is waiting to be sent overall or for the source, which makes the Probe wait)
    // Also withheld while the Probe does not read what is sent to it, so that the credit messages themselves do not pile up
    let withheld = false;
    if (!over && this.waiting(s.probe.ws) <= this.limits.peerBufferedBytes * 2) {
      const g = s.ledger.grant(s.queue.bytes, c.bufferedAmount);
      if (g > 0) this.sendJson(s.probe.ws, { type: 'credit', session: s.id, bytes: g });
    } else if (s.ledger.inflight > 0) {
      withheld = true;
    }
    // Check again only if the queue is not empty, credit is being withheld, or there is credit to return once the Commander's send buffer drains (if small returns are merely being batched, wait for the next data)
    if (s.queue.length > 0 || withheld || (c.bufferedAmount > 0 && s.ledger.inflight > s.queue.bytes)) this.schedulePump(s, wait || POLL_MS);
    if (s.probe.paused) this.maybeResumeProbe(s.probe);
  }

  private maybeResumeProbe(p: ProbeConn): void {
    for (const sid of p.sessions) {
      const o = this.sessions.get(sid);
      if (o && o.ledger.overflowing(o.queue.bytes)) return;
    }
    p.paused = false;
    p.ws.resume();
  }

  /** Commander → Probe: forward as is, and pause reading from the Commander when the rate for its kind is exceeded or too much is waiting to be sent to the Probe */
  private fromCommander(s: Session, payload: Buffer): void {
    const pws = s.probe.ws;
    if (pws.readyState !== WebSocket.OPEN) return;
    if (!this.account(s, payload.length, true)) return;
    const prefix = Buffer.alloc(4);
    prefix.writeUInt32BE(s.id, 0);
    this.send(pws, Buffer.concat([prefix, payload]), true);
    s.c2p.take(payload.length);
    this.throttleCommander(s);
  }

  private throttleCommander(s: Session): void {
    if (s.ended) return;
    if (s.resumeTimer) {
      clearTimeout(s.resumeTimer);
      s.resumeTimer = null;
    }
    const now = Date.now();
    const wait = s.c2p.waitMs();
    const probeBusy = this.waiting(s.probe.ws) > this.limits.peerBufferedBytes;
    const over = this.bufferedOver(s.ip);
    if (probeBusy) {
      const written = this.framesWritten(s.probe.ws);
      if (s.c2pStallSince === 0 || written !== s.c2pStallWritten) {
        s.c2pStallSince = now;
        s.c2pStallWritten = written;
      } else if (now - s.c2pStallSince >= this.limits.slowPeerMs) {
        this.endSession(s, CLOSE.slowPeer, 'slow_peer');
        return;
      }
    } else {
      s.c2pStallSince = 0;
    }
    if (wait > 0 || probeBusy || over) {
      if (!s.commanderPaused) {
        s.commanderPaused = true;
        s.pausedSincePing = true;
        s.commander.pause();
      }
      s.resumeTimer = setTimeout(() => {
        s.resumeTimer = null;
        this.throttleCommander(s);
      }, Math.max(POLL_MS, Math.min(wait || POLL_MS, 1000)));
      return;
    }
    if (s.commanderPaused) {
      s.commanderPaused = false;
      s.commander.resume();
    }
  }

  /** notifyProbe = false: the Probe side closed it (or the Probe is already gone), so do not send close to the Probe */
  private endSession(s: Session, closeCode: number, reason: string, notifyProbe = true): void {
    if (s.ended) return;
    s.ended = true;
    for (const t of [s.acceptTimer, s.limitTimer, s.idleTimer, s.pumpTimer, s.resumeTimer]) if (t) clearTimeout(t);
    s.queue.clear();
    this.endedCounts.set(reason, (this.endedCounts.get(reason) ?? 0) + 1);
    this.sessions.delete(s.id);
    s.probe.sessions.delete(s.id);
    if (notifyProbe) this.sendJson(s.probe.ws, { type: 'close', session: s.id });
    if (s.commander.readyState === WebSocket.OPEN || s.commander.readyState === WebSocket.CONNECTING) {
      if (s.commanderPaused) s.commander.resume();  // so that the close can be read
      s.commander.close(closeCode, reason.slice(0, 100));
    }
    this.log('session_end', { session: s.id, probe: s.probe.id.slice(0, 12), kind: s.kind, reason, bytes: s.bytes, ms: Date.now() - s.startedAt });
    if (s.probe.paused) this.maybeResumeProbe(s.probe);
    // Once all sessions of a Probe that reached its time limit are closed, cut the always-on connection
    if (s.probe.limitReachedAt > 0 && s.probe.sessions.size === 0 && !s.probe.detached) this.closeForTimeLimit(s.probe);
  }

  // ---- Time limit of the always-on connection (decided by comparing timestamps; no long-period timers)

  private timeLimitRetryAfter(p: ProbeConn): number {
    let grace = 0;
    const now = Date.now();
    for (const sid of p.sessions) {
      const s = this.sessions.get(sid);
      if (s) grace = Math.max(grace, p.limitReachedAt + kindGrace(this.limits, s.kind) - now);
    }
    return Math.ceil((Math.max(0, grace) + this.limits.probeIntervalMs) / 1000);
  }

  private checkTimeLimits(): void {
    const l = this.limits;
    const now = Date.now();
    for (const p of [...this.probes.values()]) {
      if (p.detached) continue;
      if (p.limitReachedAt === 0) {
        if (l.probeTimeLimitMs <= 0 || now - p.connectedAt < l.probeTimeLimitMs) continue;
        p.limitReachedAt = now;
        const retryAfter = this.timeLimitRetryAfter(p);
        let graceMs = 0;
        for (const sid of p.sessions) {
          const s = this.sessions.get(sid);
          if (s) graceMs = Math.max(graceMs, kindGrace(l, s.kind));
        }
        this.sendJson(p.ws, { type: 'time_limit', graceMs, retryAfter });
        this.log('probe_time_limit', { probe: p.id.slice(0, 12), ip: p.ip, sessions: p.sessions.size, graceMs });
      }
      // Cut the sessions whose grace period has run out (depends on the kind)
      for (const sid of [...p.sessions]) {
        const s = this.sessions.get(sid);
        if (s && now >= p.limitReachedAt + kindGrace(l, s.kind)) {
          this.sendJson(s.commander, { type: 'error', code: 'relay_time_limit' });
          this.endSession(s, CLOSE.timeLimit, 'relay_time_limit');
        }
      }
      if (p.sessions.size === 0 && !p.detached) this.closeForTimeLimit(p);
    }
  }

  /** Start the interval after the time limit (for both the Probe ID and the source IP), counted from the moment of disconnection. The start time of a connection cut by the time limit is not remembered (the next connection, after the interval, starts a fresh count) */
  private blockProbe(p: ProbeConn): void {
    const until = Date.now() + this.limits.probeIntervalMs;
    this.recentStarts.delete(p.id);
    if (this.limits.probeIntervalMs <= 0) return;
    this.blockedProbes.set(p.id, until);
    this.blockedIps.set(ipBucket(p.ip), until);
    for (const m of [this.blockedProbes, this.blockedIps]) {
      while (m.size > this.limits.maxTrackedIps) {
        const oldest = m.keys().next().value;
        if (oldest === undefined) break;
        m.delete(oldest);
      }
    }
  }

  private closeForTimeLimit(p: ProbeConn): void {
    const retryAfter = Math.ceil(this.limits.probeIntervalMs / 1000);
    this.sendJson(p.ws, { type: 'error', code: 'relay_time_limit', retryAfter });
    this.detachProbe(p, 'probe_time_limit_closed');
    if (p.ws.readyState === WebSocket.OPEN) p.ws.close(CLOSE.timeLimit, 'relay_time_limit');
  }

  // ---- Periodic work (ping, time limits, pruning). Pings are sent regularly so that a reverse proxy such as Apache does not cut idle connections. Peers that do not answer are cut
  // A ping queues behind the data waiting to be sent, so one late answer does not cut the connection; only maxMissedPings consecutive unanswered pings do.
  // Connections whose reading is paused cannot process a pong, so they are not counted
  private tick(): void {
    this.pingAll();
    this.checkTimeLimits();
    const now = Date.now();
    for (const m of [this.blockedProbes, this.blockedIps]) for (const [k, t] of m) if (t <= now) m.delete(k);
    for (const [k, r] of this.usedLookupSigs) {
      if (r.exp > now) continue;
      this.usedLookupSigs.delete(k);
      const n = (this.lookupSigsPerProbe.get(r.probe) ?? 1) - 1;
      if (n <= 0) this.lookupSigsPerProbe.delete(r.probe);
      else this.lookupSigsPerProbe.set(r.probe, n);
    }
    for (const [k, r] of this.recentStarts) if (r.until <= now) this.recentStarts.delete(k);
    this.pruneRates(this.connectTimes);
    this.pruneRates(this.upgradeTimes);
    this.pruneRates(this.requestTimes);
    this.reachLimiter.prune();
    this.registry.prune();
    // Watch for sends that remain stalled (so that slow_peer is detected even when no new data arrives)
    for (const s of [...this.sessions.values()]) {
      if (s.queue.length > 0) this.pump(s);
    }
  }

  /** Whether data has been waiting for the Probe for slowPeerMs without a single frame being written. Pongs do not prove that it reads: they can be sent without a ping */
  private probeStuck(p: ProbeConn): boolean {
    if (this.waiting(p.ws) <= this.limits.peerBufferedBytes) {
      p.stallSince = 0;
      return false;
    }
    const written = this.framesWritten(p.ws);
    if (p.stallSince === 0 || written !== p.stallWritten) {
      p.stallSince = Date.now();
      p.stallWritten = written;
      return false;
    }
    return Date.now() - p.stallSince >= this.limits.slowPeerMs;
  }

  private pingAll(): void {
    for (const p of [...this.probes.values()]) {
      if (this.probeStuck(p)) {
        this.log('probe_stuck', { probe: p.id.slice(0, 12), sessions: p.sessions.size });
        p.ws.terminate();
        continue;
      }
      if (p.paused || p.pausedSincePing) {
        p.pausedSincePing = p.paused;
        p.missedPings = 0;
      } else if (p.missedPings >= this.limits.maxMissedPings) {
        p.ws.terminate();
        continue;
      } else {
        p.missedPings++;
      }
      if (p.ws.readyState === WebSocket.OPEN) p.ws.ping();
    }
    for (const s of [...this.sessions.values()]) {
      if (s.commanderPaused || s.pausedSincePing) {
        s.pausedSincePing = s.commanderPaused;
        s.commanderMissedPings = 0;
      } else if (s.commanderMissedPings >= this.limits.maxMissedPings) {
        // The Commander does not answer pings (the line dropped silently). Do not keep the session until its time limit
        this.endSession(s, CLOSE.sessionEnded, 'ping_timeout');
        s.commander.terminate();
        continue;
      } else {
        s.commanderMissedPings++;
      }
      if (s.commander.readyState === WebSocket.OPEN) s.commander.ping();
    }
  }
}
