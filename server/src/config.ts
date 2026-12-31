// config.ts - Reads the startup configuration from environment variables (separate from index.ts so that it can be tested).
// Empty or whitespace-only values count as "not set" (so that HELIX_RELAY_HOST= does not expose the server on every interface).
import fs from 'fs';
import path from 'path';
import { readLimits } from './limits';
import type { RelayLimits } from './limits';

export interface ServerConfig {
  host: string;
  port: number;
  trustProxy: boolean;
  /** Name of this server (part of the text a Probe signs when registering). Normalized. Required. HELIX_RELAY_NAME */
  name: string | undefined;
  secret: string | undefined;
  logDir: string | undefined;
  logDays: number;
  statsSec: number;
  /**
   * Where the registry is stored (HELIX_RELAY_DATA_DIR). If not set, systemd's StateDirectory (the first element of
   * $STATE_DIRECTORY) is used, and failing that /var/lib/helixserver
   */
  dataDir: string;
  /** For tests (HELIX_RELAY_TEST_PRIVATE_SOURCE=1). Accepts direct registrations from private source addresses and uses their extIp. Never set this in a production env file */
  testPrivateSource: boolean;
  /** All limits (the environment variables in LIMIT_SPECS, limits.ts) */
  limits: RelayLimits;
}

type Env = Record<string, string | undefined>;

function text(env: Env, name: string): string | undefined {
  const v = env[name]?.trim();
  return v ? v : undefined;
}

/** Integer environment variable. Falls back to the default when not set, empty, malformed or out of range */
function int(env: Env, name: string, fallback: number, min: number, max: number): number {
  const t = text(env, name);
  if (t === undefined) return fallback;
  const v = Number(t);
  return Number.isInteger(v) && v >= min && v <= max ? v : fallback;
}

/**
 * Converts a server name to the canonical form used in signatures (lowercase host, with :port only when the port is not the default).
 * "wss://Helix.Example.org/" -> "helix.example.org", "wss://x.org:8443" -> "x.org:8443", "ws://127.0.0.1:9000" -> "127.0.0.1:9000".
 * The Probe must normalize the name by the same rules, or its signatures will not verify. Returns undefined if the name is invalid.
 */
export function normalizeServerName(raw: string | undefined): string | undefined {
  if (raw === undefined) return undefined;
  let s = raw.trim().toLowerCase();
  let defPort = 443;
  if (s.startsWith('wss://')) s = s.slice(6);
  else if (s.startsWith('ws://')) {
    s = s.slice(5);
    defPort = 80;
  } else if (s.includes('://')) return undefined;
  s = s.replace(/\/+$/, '');
  const m = /^([a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?)(?::(\d{1,5}))?$/.exec(s);
  if (!m) return undefined;
  const port = m[3] === undefined ? defPort : Number(m[3]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return undefined;
  return port === defPort ? m[1] : `${m[1]}:${port}`;
}

export function readConfig(env: Env): ServerConfig {
  const tp = text(env, 'HELIX_RELAY_TRUST_PROXY')?.toLowerCase();
  const trustProxy = tp === undefined ? true : tp !== '0' && tp !== 'false' && tp !== 'no';
  return {
    host: text(env, 'HELIX_RELAY_HOST') ?? '127.0.0.1',
    port: int(env, 'HELIX_RELAY_PORT', 8080, 1, 65535),
    trustProxy,
    name: normalizeServerName(text(env, 'HELIX_RELAY_NAME')),
    secret: text(env, 'HELIX_RELAY_SECRET'),
    logDir: text(env, 'HELIX_RELAY_LOG_DIR'),
    logDays: int(env, 'HELIX_RELAY_LOG_DAYS', 14, 1, 3650),
    statsSec: int(env, 'HELIX_RELAY_STATS_SEC', 300, 0, 86400),
    dataDir: text(env, 'HELIX_RELAY_DATA_DIR') ?? text(env, 'STATE_DIRECTORY')?.split(':')[0] ?? '/var/lib/helixserver',
    testPrivateSource: text(env, 'HELIX_RELAY_TEST_PRIVATE_SOURCE') === '1',
    limits: readLimits(env),
  };
}

/** Version from package.json (one level above dist/). '0.0.0' if it cannot be read */
export function readVersion(dir: string): string {
  try {
    const v = (JSON.parse(fs.readFileSync(path.join(dir, '..', 'package.json'), 'utf8')) as { version?: unknown }).version;
    return typeof v === 'string' ? v : '0.0.0';
  } catch {
    return '0.0.0';
  }
}
