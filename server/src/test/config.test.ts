// config.test.ts - reading the startup configuration (an empty value is treated as unset)
import assert from 'assert';
import { readConfig, normalizeServerName } from '../config';
import { DEFAULT_LIMITS, LIMIT_SPECS, readLimits } from '../limits';

const d = readConfig({});
assert.deepStrictEqual([d.host, d.port, d.trustProxy, d.secret, d.logDir, d.logDays, d.statsSec], ['127.0.0.1', 8080, true, undefined, undefined, 14, 300]);

// HELIX_RELAY_HOST= (empty) must not end up listening on all interfaces
assert.strictEqual(readConfig({ HELIX_RELAY_HOST: '' }).host, '127.0.0.1');
assert.strictEqual(readConfig({ HELIX_RELAY_HOST: '   ' }).host, '127.0.0.1');
assert.strictEqual(readConfig({ HELIX_RELAY_HOST: ' 0.0.0.0 ' }).host, '0.0.0.0');  // an explicit value is used

// Numbers: empty, invalid or out-of-range values fall back to the default. 0 is meaningful only for STATS_SEC
assert.strictEqual(readConfig({ HELIX_RELAY_PORT: '' }).port, 8080);
assert.strictEqual(readConfig({ HELIX_RELAY_PORT: '0' }).port, 8080);
assert.strictEqual(readConfig({ HELIX_RELAY_PORT: '70000' }).port, 8080);
assert.strictEqual(readConfig({ HELIX_RELAY_PORT: '8081' }).port, 8081);
assert.strictEqual(readConfig({ HELIX_RELAY_STATS_SEC: '' }).statsSec, 300);
assert.strictEqual(readConfig({ HELIX_RELAY_STATS_SEC: '0' }).statsSec, 0);
assert.strictEqual(readConfig({ HELIX_RELAY_LOG_DAYS: '0' }).logDays, 14);

assert.strictEqual(readConfig({ HELIX_RELAY_TRUST_PROXY: '0' }).trustProxy, false);
assert.strictEqual(readConfig({ HELIX_RELAY_TRUST_PROXY: '' }).trustProxy, true);
assert.strictEqual(readConfig({ HELIX_RELAY_SECRET: '' }).secret, undefined);
assert.strictEqual(readConfig({ HELIX_RELAY_SECRET: 'abc' }).secret, 'abc');
// Limit on the total number of concurrent connections (default 1000; 0 or an invalid value gives the default)
assert.strictEqual(readConfig({}).limits.maxConnections, 1000);
assert.strictEqual(readConfig({ HELIX_RELAY_MAX_CONNECTIONS: '' }).limits.maxConnections, 1000);
assert.strictEqual(readConfig({ HELIX_RELAY_MAX_CONNECTIONS: '0' }).limits.maxConnections, 1000);
assert.strictEqual(readConfig({ HELIX_RELAY_MAX_CONNECTIONS: 'x' }).limits.maxConnections, 1000);
assert.strictEqual(readConfig({ HELIX_RELAY_MAX_CONNECTIONS: '300' }).limits.maxConnections, 300);
// How long a session may carry no data after ready (default 15 s; 0 = disabled), and the number of sessions from one source to the same Probe (default 2; 0 or an invalid value gives the default)
assert.strictEqual(readConfig({}).limits.readyIdleMs, 15000);
assert.strictEqual(readConfig({ HELIX_RELAY_READY_IDLE_SEC: '' }).limits.readyIdleMs, 15000);
assert.strictEqual(readConfig({ HELIX_RELAY_READY_IDLE_SEC: '0' }).limits.readyIdleMs, 0);
assert.strictEqual(readConfig({ HELIX_RELAY_READY_IDLE_SEC: '60' }).limits.readyIdleMs, 60000);
assert.strictEqual(readConfig({ HELIX_RELAY_READY_IDLE_SEC: '-1' }).limits.readyIdleMs, 15000);
assert.strictEqual(readConfig({ HELIX_RELAY_READY_IDLE_SEC: '1.5' }).limits.readyIdleMs, 15000);
assert.strictEqual(readConfig({ HELIX_RELAY_READY_IDLE_SEC: '99999' }).limits.readyIdleMs, 15000);
assert.strictEqual(readConfig({}).limits.maxSessionsPerIpPerProbe, 2);
assert.strictEqual(readConfig({ HELIX_RELAY_MAX_SESSIONS_PER_IP_PROBE: '' }).limits.maxSessionsPerIpPerProbe, 2);
assert.strictEqual(readConfig({ HELIX_RELAY_MAX_SESSIONS_PER_IP_PROBE: '0' }).limits.maxSessionsPerIpPerProbe, 2);
assert.strictEqual(readConfig({ HELIX_RELAY_MAX_SESSIONS_PER_IP_PROBE: 'x' }).limits.maxSessionsPerIpPerProbe, 2);
assert.strictEqual(readConfig({ HELIX_RELAY_MAX_SESSIONS_PER_IP_PROBE: '4' }).limits.maxSessionsPerIpPerProbe, 4);
console.log('ok   config: empty values are treated as unset (host, port, stats, secret)');

// Server name (part of the signed text; normalized by the same rules as on the Probe side)
assert.strictEqual(readConfig({}).name, undefined);
assert.strictEqual(readConfig({ HELIX_RELAY_NAME: '' }).name, undefined);
assert.strictEqual(readConfig({ HELIX_RELAY_NAME: ' Relay.Example.org ' }).name, 'relay.example.org');
for (const [raw, want] of [
  ['relay.example.org', 'relay.example.org'],
  ['RELAY.example.org', 'relay.example.org'],
  ['wss://relay.example.org/', 'relay.example.org'],
  ['wss://relay.example.org:443', 'relay.example.org'],
  ['relay.example.org:443', 'relay.example.org'],
  ['relay-stg.example.org:8443', 'relay-stg.example.org:8443'],
  ['ws://127.0.0.1:9000', '127.0.0.1:9000'],
  ['ws://relay.test:80', 'relay.test'],
] as Array<[string, string]>) {
  assert.strictEqual(normalizeServerName(raw), want, raw);
}
for (const bad of ['', 'a b', 'https://x.org', 'x.org:0', 'x.org:70000', 'x.org:abc', '-x.org', 'x.org\nfoo', 'x/y']) {
  assert.strictEqual(normalizeServerName(bad), undefined, JSON.stringify(bad));
}
console.log('ok   config: server name is normalized (default port dropped, lowercase)');

// Every limit can be changed with an environment variable (LIMIT_SPECS). The defaults are DEFAULT_LIMITS (the time limit is disabled)
{
  assert.deepStrictEqual(readLimits({}), DEFAULT_LIMITS);
  assert.strictEqual(DEFAULT_LIMITS.probeTimeLimitMs, 0, 'the persistent-connection time limit is disabled by default');
  const keys = new Set(LIMIT_SPECS.map((x) => x.key));
  for (const k of Object.keys(DEFAULT_LIMITS)) assert.ok(keys.has(k as keyof typeof DEFAULT_LIMITS), `limit ${k} has an environment variable`);
  const envs = LIMIT_SPECS.map((x) => x.env);
  assert.strictEqual(new Set(envs).size, envs.length, 'environment variable names are unique');
  for (const sp of LIMIT_SPECS) {
    assert.ok(/^HELIX_RELAY_[A-Z0-9_]+$/.test(sp.env), sp.env);
    assert.ok(sp.min <= DEFAULT_LIMITS[sp.key] / sp.scale && DEFAULT_LIMITS[sp.key] / sp.scale <= sp.max, `default of ${sp.key} is in its range`);
    assert.ok(Number.isInteger(DEFAULT_LIMITS[sp.key] / sp.scale), `default of ${sp.key} is a whole number in the env unit`);
  }
  const l = readLimits({ HELIX_RELAY_MAX_PROBES: '10', HELIX_RELAY_PROBE_TIME_LIMIT_SEC: '3600', HELIX_RELAY_CONTROL_RATE_KBPS: '128', HELIX_RELAY_MAX_REGISTRY: '2000', HELIX_RELAY_WINDOW_KB: 'x', HELIX_RELAY_GRACE_MEDIA_SEC: '0', HELIX_RELAY_MAX_FRAME_KB: '64' });
  assert.strictEqual(l.maxProbes, 10);
  assert.strictEqual(l.probeTimeLimitMs, 3600 * 1000);
  assert.strictEqual(l.controlRateBytes, 128 * 1024);
  assert.strictEqual(l.maxRegistry, 2000);
  assert.strictEqual(l.windowBytes, DEFAULT_LIMITS.windowBytes, 'invalid value keeps the default');
  assert.strictEqual(l.graceMediaMs, 0, '0 grace = cut at once');
  assert.strictEqual(l.maxFrameBytes, DEFAULT_LIMITS.maxFrameBytes, 'out of range keeps the default (a frame must hold 64 KB + 4)');
  const c = readConfig({ HELIX_RELAY_MAX_SESSIONS: '20' });
  assert.strictEqual(c.limits.maxSessions, 20);
  // Data directory: HELIX_RELAY_DATA_DIR → systemd's STATE_DIRECTORY (first element) → /var/lib/helixserver
  assert.strictEqual(readConfig({}).dataDir, '/var/lib/helixserver');
  assert.strictEqual(readConfig({ STATE_DIRECTORY: '/var/lib/helixserver/stg:/var/lib/other' }).dataDir, '/var/lib/helixserver/stg');
  assert.strictEqual(readConfig({ STATE_DIRECTORY: '/x', HELIX_RELAY_DATA_DIR: ' /data ' }).dataDir, '/data');
  assert.strictEqual(readConfig({}).testPrivateSource, false);
  assert.strictEqual(readConfig({ HELIX_RELAY_TEST_PRIVATE_SOURCE: '1' }).testPrivateSource, true);
  assert.strictEqual(readConfig({ HELIX_RELAY_TEST_PRIVATE_SOURCE: 'yes' }).testPrivateSource, false);
  console.log('ok   config: every limit has an environment variable; defaults are conservative; data dir and the test switch');
}
