// limits.ts - All limits of the relay server (types, defaults, and reading them from environment variables).
//
// The defaults are conservative values that people hosting their own server can use as they are. The time limit on persistent connections is off (0).
// Every limit can be changed with an environment variable (see the LIMIT_SPECS table). Empty, malformed or out-of-range values leave the default in place.
// Units: internal values are in milliseconds and bytes. Environment variables use the unit in their name's suffix (_SEC, _KB, _MB, _KBPS).

/** Session kind (declared by the Commander in connect). The server does not read the contents, so this is self-declared; the rate limits make a false declaration useless */
export type SessionKind = 'control' | 'media' | 'bulk';
export const SESSION_KINDS: readonly SessionKind[] = ['control', 'media', 'bulk'];

export interface RelayLimits {
  // ---- Connections (upgrade and HTTP stage)
  /** Time before an unauthenticated connection is closed (milliseconds) */
  handshakeMs: number;
  /** Ping interval (milliseconds). Keep it shorter than the 60-second default of an Apache reverse proxy. Time limits and grace periods are also checked at this interval */
  pingMs: number;
  /** Close the connection when this many consecutive pings have gone without a pong. Connections whose reading is paused are not counted */
  maxMissedPings: number;
  /** Concurrent WebSocket connections overall (including those still authenticating) */
  maxConnections: number;
  /** Concurrent WebSocket connections per IP */
  maxConnPerIp: number;
  /** WebSocket connection attempts per IP per window (rateWindowMs) */
  upgradesPerMinutePerIp: number;
  /** Commander connect requests per IP per window */
  connectsPerMinutePerIp: number;
  /** HTTP POST requests (/v1/register, /v1/lookup) per IP per window */
  requestsPerMinutePerIp: number;
  /** HTTP POST requests being processed at once overall (including those waiting for the reachability check) */
  maxHttpInflight: number;
  /** POST /v1/register and /v1/lookup requests in progress per IP (so that a client holding slots without sending a body cannot use up the overall slots) */
  maxHttpInflightPerIp: number;
  /** Rate limiting window (milliseconds; default 60 seconds) */
  rateWindowMs: number;
  /** Maximum number of IPs with rate records (beyond this, the oldest are dropped) */
  maxTrackedIps: number;
  /** How long to wait for the peer's close after sending ours (milliseconds) */
  closeMs: number;
  /** Maximum size of one frame (bytes). Also applies to unauthenticated connections. Legitimate senders send 64 KB at a time (+4 bytes towards the Probe) */
  maxFrameBytes: number;

  // ---- Persistent connections (Probes in relay mode, /v1/probe)
  /** Number of persistent connections (relay_full beyond this) */
  maxProbes: number;
  /** Persistent connections per IP (relay_full_ip beyond this) */
  maxProbesPerIp: number;
  /** Longest time a persistent connection may be kept (milliseconds). 0 = no time limit (default) */
  probeTimeLimitMs: number;
  /** Time before a Probe disconnected by the time limit (by ID and IP) may open a persistent connection again (milliseconds) */
  probeIntervalMs: number;
  /** Grace period during which sessions in use may continue after the time limit is reached (per kind, milliseconds; 0 = close immediately) */
  graceControlMs: number;
  graceMediaMs: number;
  graceBulkMs: number;

  // ---- Relay sessions (/v1/connect)
  /** Sessions overall (all kinds combined; relay_sessions_full beyond this) */
  maxSessions: number;
  /** Sessions per IP (all kinds combined; relay_sessions_full_ip beyond this) */
  maxSessionsPerIp: number;
  /** Sessions per Probe (all kinds combined; relay_sessions_full_probe beyond this) */
  maxSessionsPerProbe: number;
  /** Sessions overall per kind (control -> relay_sessions_full, media -> relay_media_full, bulk -> relay_bulk_full) */
  maxControlSessions: number;
  maxMediaSessions: number;
  maxBulkSessions: number;
  /** Sessions per IP per kind (control -> relay_sessions_full_ip, media -> relay_media_full, bulk -> relay_bulk_full) */
  maxControlSessionsPerIp: number;
  maxMediaSessionsPerIp: number;
  maxBulkSessionsPerIp: number;
  /** Control: from the same source (IP; /64 for IPv6) to the same Probe (allows for overlap while reconnecting, and for pairing; relay_sessions_full_probe beyond this) */
  maxSessionsPerIpPerProbe: number;
  /** Media: to the same Probe (one media session for the whole Probe; relay_media_full beyond this) */
  maxMediaPerProbe: number;
  /** Bulk: from the same Commander (by fingerprint, or by IP when connected with a pairing key) to the same Probe (relay_bulk_full beyond this) */
  maxBulkPerCommanderPerProbe: number;
  /** Longest duration of one session (milliseconds) */
  sessionMaxMs: number;
  /** Maximum bytes carried by one session (both directions combined) */
  sessionMaxBytes: number;
  /** How long to wait for the Probe to accept (milliseconds) */
  acceptMs: number;
  /** How long after ready data must have flowed in both directions; otherwise the session is closed (milliseconds; 0 = never close) */
  readyIdleMs: number;

  // ---- Flow (applies only to relaying; delays rather than refuses)
  /** Per-session window for Probe -> Commander (credit, sent in open). The server's queue never exceeds this size */
  windowBytes: number;
  /** Token bucket per kind (bytes per second, and bytes that can be sent in a burst). One for each direction of a session */
  controlRateBytes: number;
  controlBurstBytes: number;
  mediaRateBytes: number;
  mediaBurstBytes: number;
  bulkRateBytes: number;
  bulkBurstBytes: number;
  /** While the data waiting to be sent to a peer exceeds this, the session's sending (to the Commander) or reading (from the Commander) is paused */
  peerBufferedBytes: number;
  /** Limits on data waiting to be sent, overall and per IP. While exceeded, no credit is granted and reading is paused (nothing is closed) */
  maxTotalBuffered: number;
  maxBufferedPerIp: number;
  /** Close with slow_peer only when a session's sending makes no progress at all for this long (milliseconds) */
  slowPeerMs: number;

  // ---- Registry (Probes in direct mode, /v1/register)
  /** Number of entries (registry_full beyond this) */
  maxRegistry: number;
  /** Entries per IP (registry_full_ip beyond this) */
  maxRegistryPerIp: number;
  /** Entries per IP:port. Beyond this, older entries are removed (the reachability check has confirmed that the newly registered Probe is the one at that address) */
  maxRegistryPerIpPort: number;
  /** Number of fingerprints in the list of one registration */
  maxFingerprints: number;
  /** Lifetime of a registration (milliseconds) */
  registryTtlMs: number;
  /** Maximum lifetime of a pairing lookup key (milliseconds) */
  pairingMaxMs: number;

  // ---- Reachability check
  /** TLS timeout of the check (milliseconds) */
  reachTimeoutMs: number;
  /** Checks per window (reachWindowMs), per Probe ID and per source IP */
  reachPerWindow: number;
  reachWindowMs: number;
  /** Checks per window, per target IP and per /48 of an IPv6 source */
  reachPerTarget: number;
  /** Checks per window for the whole server */
  reachGlobalPerWindow: number;
  /** Checks running at once (beyond this, the answer is relay) */
  maxConcurrentReach: number;

  // ---- Lookups
  /** Allowed clock skew of the signed timestamp (milliseconds). Reuse of a signature is refused for as long as that signature would be valid (ts +/- this window) */
  lookupSkewMs: number;
  /** Maximum replay records kept for lookups of one Probe ID. Lookups of a Probe beyond this get 429 (so that one Probe cannot fill the record space shared by everyone) */
  lookupRecordsPerProbe: number;
  /** Even when the record space is full overall, lookups of a Probe with fewer records than this are allowed (so that normal use is not blocked) */
  lookupRecordsFloor: number;
}

export const DEFAULT_LIMITS: RelayLimits = {
  handshakeMs: 5000,
  pingMs: 30000,
  maxMissedPings: 2,
  maxConnections: 1000,
  maxConnPerIp: 30,
  upgradesPerMinutePerIp: 120,
  connectsPerMinutePerIp: 30,
  requestsPerMinutePerIp: 60,
  maxHttpInflight: 100,
  maxHttpInflightPerIp: 4,
  rateWindowMs: 60000,
  maxTrackedIps: 10000,
  closeMs: 3000,
  maxFrameBytes: 128 * 1024,

  maxProbes: 200,
  maxProbesPerIp: 10,
  probeTimeLimitMs: 0,
  probeIntervalMs: 3600 * 1000,
  graceControlMs: 30 * 60 * 1000,
  graceMediaMs: 2 * 60 * 1000,
  graceBulkMs: 30 * 60 * 1000,

  maxSessions: 64,
  maxSessionsPerIp: 16,
  maxSessionsPerProbe: 6,
  maxControlSessions: 64,
  maxMediaSessions: 8,
  maxBulkSessions: 8,
  maxControlSessionsPerIp: 16,
  maxMediaSessionsPerIp: 2,
  maxBulkSessionsPerIp: 2,
  maxSessionsPerIpPerProbe: 2,
  maxMediaPerProbe: 1,
  maxBulkPerCommanderPerProbe: 1,
  sessionMaxMs: 12 * 3600 * 1000,
  sessionMaxBytes: 4 * 1024 * 1024 * 1024,
  acceptMs: 10000,
  readyIdleMs: 15000,

  windowBytes: 512 * 1024,
  controlRateBytes: 256 * 1024,
  controlBurstBytes: 4 * 1024 * 1024,
  mediaRateBytes: 1024 * 1024,
  mediaBurstBytes: 2 * 1024 * 1024,
  bulkRateBytes: 1024 * 1024,
  bulkBurstBytes: 4 * 1024 * 1024,
  peerBufferedBytes: 256 * 1024,
  maxTotalBuffered: 64 * 1024 * 1024,
  maxBufferedPerIp: 16 * 1024 * 1024,
  slowPeerMs: 60000,

  maxRegistry: 2000,
  maxRegistryPerIp: 10,
  maxRegistryPerIpPort: 1,
  maxFingerprints: 32,
  registryTtlMs: 60 * 60 * 1000,
  pairingMaxMs: 300 * 1000,

  reachTimeoutMs: 5000,
  reachPerWindow: 3,
  reachWindowMs: 600 * 1000,
  reachPerTarget: 10,
  reachGlobalPerWindow: 600,
  maxConcurrentReach: 16,

  lookupSkewMs: 300 * 1000,
  lookupRecordsPerProbe: 256,
  lookupRecordsFloor: 16,
};

interface LimitSpec {
  key: keyof RelayLimits;
  env: string;
  /** environment variable value * scale = internal value */
  scale: number;
  min: number;
  max: number;
}

const SEC = 1000;
const KB = 1024;
const MB = 1024 * 1024;

/** Limits and their environment variables */
export const LIMIT_SPECS: readonly LimitSpec[] = [
  { key: 'handshakeMs', env: 'HELIX_RELAY_HANDSHAKE_SEC', scale: SEC, min: 1, max: 60 },
  { key: 'pingMs', env: 'HELIX_RELAY_PING_SEC', scale: SEC, min: 5, max: 300 },
  { key: 'maxMissedPings', env: 'HELIX_RELAY_MAX_MISSED_PINGS', scale: 1, min: 1, max: 10 },
  { key: 'maxConnections', env: 'HELIX_RELAY_MAX_CONNECTIONS', scale: 1, min: 1, max: 100000 },
  { key: 'maxConnPerIp', env: 'HELIX_RELAY_MAX_CONN_PER_IP', scale: 1, min: 1, max: 10000 },
  { key: 'upgradesPerMinutePerIp', env: 'HELIX_RELAY_UPGRADES_PER_MIN_PER_IP', scale: 1, min: 1, max: 100000 },
  { key: 'connectsPerMinutePerIp', env: 'HELIX_RELAY_CONNECTS_PER_MIN_PER_IP', scale: 1, min: 1, max: 100000 },
  { key: 'requestsPerMinutePerIp', env: 'HELIX_RELAY_REQUESTS_PER_MIN_PER_IP', scale: 1, min: 1, max: 100000 },
  { key: 'maxHttpInflight', env: 'HELIX_RELAY_MAX_HTTP_INFLIGHT', scale: 1, min: 1, max: 10000 },
  { key: 'maxHttpInflightPerIp', env: 'HELIX_RELAY_MAX_HTTP_INFLIGHT_PER_IP', scale: 1, min: 1, max: 10000 },
  { key: 'rateWindowMs', env: 'HELIX_RELAY_RATE_WINDOW_SEC', scale: SEC, min: 1, max: 3600 },
  { key: 'maxTrackedIps', env: 'HELIX_RELAY_MAX_TRACKED_IPS', scale: 1, min: 100, max: 1000000 },
  { key: 'closeMs', env: 'HELIX_RELAY_CLOSE_SEC', scale: SEC, min: 1, max: 60 },
  { key: 'maxFrameBytes', env: 'HELIX_RELAY_MAX_FRAME_KB', scale: KB, min: 65, max: 1024 },

  { key: 'maxProbes', env: 'HELIX_RELAY_MAX_PROBES', scale: 1, min: 1, max: 100000 },
  { key: 'maxProbesPerIp', env: 'HELIX_RELAY_MAX_PROBES_PER_IP', scale: 1, min: 1, max: 100000 },
  { key: 'probeTimeLimitMs', env: 'HELIX_RELAY_PROBE_TIME_LIMIT_SEC', scale: SEC, min: 0, max: 30 * 86400 },
  { key: 'probeIntervalMs', env: 'HELIX_RELAY_PROBE_INTERVAL_SEC', scale: SEC, min: 0, max: 30 * 86400 },
  { key: 'graceControlMs', env: 'HELIX_RELAY_GRACE_CONTROL_SEC', scale: SEC, min: 0, max: 86400 },
  { key: 'graceMediaMs', env: 'HELIX_RELAY_GRACE_MEDIA_SEC', scale: SEC, min: 0, max: 86400 },
  { key: 'graceBulkMs', env: 'HELIX_RELAY_GRACE_BULK_SEC', scale: SEC, min: 0, max: 86400 },

  { key: 'maxSessions', env: 'HELIX_RELAY_MAX_SESSIONS', scale: 1, min: 1, max: 100000 },
  { key: 'maxSessionsPerIp', env: 'HELIX_RELAY_MAX_SESSIONS_PER_IP', scale: 1, min: 1, max: 100000 },
  { key: 'maxSessionsPerProbe', env: 'HELIX_RELAY_MAX_SESSIONS_PER_PROBE', scale: 1, min: 1, max: 1000 },
  { key: 'maxControlSessions', env: 'HELIX_RELAY_MAX_CONTROL_SESSIONS', scale: 1, min: 0, max: 100000 },
  { key: 'maxMediaSessions', env: 'HELIX_RELAY_MAX_MEDIA_SESSIONS', scale: 1, min: 0, max: 100000 },
  { key: 'maxBulkSessions', env: 'HELIX_RELAY_MAX_BULK_SESSIONS', scale: 1, min: 0, max: 100000 },
  { key: 'maxControlSessionsPerIp', env: 'HELIX_RELAY_MAX_CONTROL_SESSIONS_PER_IP', scale: 1, min: 0, max: 100000 },
  { key: 'maxMediaSessionsPerIp', env: 'HELIX_RELAY_MAX_MEDIA_SESSIONS_PER_IP', scale: 1, min: 0, max: 100000 },
  { key: 'maxBulkSessionsPerIp', env: 'HELIX_RELAY_MAX_BULK_SESSIONS_PER_IP', scale: 1, min: 0, max: 100000 },
  { key: 'maxSessionsPerIpPerProbe', env: 'HELIX_RELAY_MAX_SESSIONS_PER_IP_PROBE', scale: 1, min: 1, max: 64 },
  { key: 'maxMediaPerProbe', env: 'HELIX_RELAY_MAX_MEDIA_PER_PROBE', scale: 1, min: 0, max: 64 },
  { key: 'maxBulkPerCommanderPerProbe', env: 'HELIX_RELAY_MAX_BULK_PER_COMMANDER_PROBE', scale: 1, min: 0, max: 64 },
  { key: 'sessionMaxMs', env: 'HELIX_RELAY_SESSION_MAX_SEC', scale: SEC, min: 60, max: 24 * 86400 },  // Within the maximum of setTimeout (about 24.8 days)
  { key: 'sessionMaxBytes', env: 'HELIX_RELAY_SESSION_MAX_MB', scale: MB, min: 1, max: 1024 * 1024 },
  { key: 'acceptMs', env: 'HELIX_RELAY_ACCEPT_SEC', scale: SEC, min: 1, max: 120 },
  { key: 'readyIdleMs', env: 'HELIX_RELAY_READY_IDLE_SEC', scale: SEC, min: 0, max: 3600 },

  { key: 'windowBytes', env: 'HELIX_RELAY_WINDOW_KB', scale: KB, min: 128, max: 64 * 1024 },
  { key: 'controlRateBytes', env: 'HELIX_RELAY_CONTROL_RATE_KBPS', scale: KB, min: 1, max: 10 * 1024 * 1024 },
  { key: 'controlBurstBytes', env: 'HELIX_RELAY_CONTROL_BURST_KB', scale: KB, min: 128, max: 1024 * 1024 },
  { key: 'mediaRateBytes', env: 'HELIX_RELAY_MEDIA_RATE_KBPS', scale: KB, min: 1, max: 10 * 1024 * 1024 },
  { key: 'mediaBurstBytes', env: 'HELIX_RELAY_MEDIA_BURST_KB', scale: KB, min: 128, max: 1024 * 1024 },
  { key: 'bulkRateBytes', env: 'HELIX_RELAY_BULK_RATE_KBPS', scale: KB, min: 1, max: 10 * 1024 * 1024 },
  { key: 'bulkBurstBytes', env: 'HELIX_RELAY_BULK_BURST_KB', scale: KB, min: 128, max: 1024 * 1024 },
  { key: 'peerBufferedBytes', env: 'HELIX_RELAY_PEER_BUFFER_KB', scale: KB, min: 64, max: 64 * 1024 },
  { key: 'maxTotalBuffered', env: 'HELIX_RELAY_MAX_TOTAL_BUFFERED_MB', scale: MB, min: 1, max: 64 * 1024 },
  { key: 'maxBufferedPerIp', env: 'HELIX_RELAY_MAX_BUFFERED_PER_IP_MB', scale: MB, min: 1, max: 64 * 1024 },
  { key: 'slowPeerMs', env: 'HELIX_RELAY_SLOW_PEER_SEC', scale: SEC, min: 5, max: 3600 },

  { key: 'maxRegistry', env: 'HELIX_RELAY_MAX_REGISTRY', scale: 1, min: 0, max: 1000000 },
  { key: 'maxRegistryPerIp', env: 'HELIX_RELAY_MAX_REGISTRY_PER_IP', scale: 1, min: 1, max: 1000000 },
  { key: 'maxRegistryPerIpPort', env: 'HELIX_RELAY_MAX_REGISTRY_PER_IP_PORT', scale: 1, min: 1, max: 64 },
  { key: 'maxFingerprints', env: 'HELIX_RELAY_MAX_FINGERPRINTS', scale: 1, min: 1, max: 128 },  // A count that fits in the 16 KB limit on bodies and messages (about 67 bytes each)
  { key: 'registryTtlMs', env: 'HELIX_RELAY_REGISTRY_TTL_SEC', scale: SEC, min: 60, max: 86400 },
  { key: 'pairingMaxMs', env: 'HELIX_RELAY_PAIRING_MAX_SEC', scale: SEC, min: 10, max: 3600 },

  { key: 'reachTimeoutMs', env: 'HELIX_RELAY_REACH_TIMEOUT_SEC', scale: SEC, min: 1, max: 30 },
  { key: 'reachPerWindow', env: 'HELIX_RELAY_REACH_PER_WINDOW', scale: 1, min: 1, max: 1000 },
  { key: 'reachWindowMs', env: 'HELIX_RELAY_REACH_WINDOW_SEC', scale: SEC, min: 1, max: 86400 },
  { key: 'reachPerTarget', env: 'HELIX_RELAY_REACH_PER_TARGET', scale: 1, min: 1, max: 100000 },
  { key: 'reachGlobalPerWindow', env: 'HELIX_RELAY_REACH_GLOBAL_PER_WINDOW', scale: 1, min: 1, max: 1000000 },
  { key: 'maxConcurrentReach', env: 'HELIX_RELAY_MAX_CONCURRENT_REACH', scale: 1, min: 1, max: 1000 },

  { key: 'lookupSkewMs', env: 'HELIX_RELAY_LOOKUP_SKEW_SEC', scale: SEC, min: 30, max: 3600 },
  { key: 'lookupRecordsPerProbe', env: 'HELIX_RELAY_LOOKUP_RECORDS_PER_PROBE', scale: 1, min: 1, max: 100000 },
  { key: 'lookupRecordsFloor', env: 'HELIX_RELAY_LOOKUP_RECORDS_FLOOR', scale: 1, min: 0, max: 100000 },
];

type Env = Record<string, string | undefined>;

/** Reads the limits from environment variables. Empty, malformed (not an integer) or out-of-range values fall back to the default */
export function readLimits(env: Env): RelayLimits {
  const out: RelayLimits = { ...DEFAULT_LIMITS };
  for (const spec of LIMIT_SPECS) {
    const t = env[spec.env]?.trim();
    if (!t) continue;
    const v = Number(t);
    if (!Number.isInteger(v) || v < spec.min || v > spec.max) continue;
    out[spec.key] = v * spec.scale;
  }
  return out;
}

/** Looks up the values for a session kind */
export function kindRate(l: RelayLimits, kind: SessionKind): { rate: number; burst: number } {
  if (kind === 'media') return { rate: l.mediaRateBytes, burst: l.mediaBurstBytes };
  if (kind === 'bulk') return { rate: l.bulkRateBytes, burst: l.bulkBurstBytes };
  return { rate: l.controlRateBytes, burst: l.controlBurstBytes };
}

export function kindGrace(l: RelayLimits, kind: SessionKind): number {
  if (kind === 'media') return l.graceMediaMs;
  if (kind === 'bulk') return l.graceBulkMs;
  return l.graceControlMs;
}
