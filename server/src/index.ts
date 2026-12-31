// index.ts - HelixServer entry point (runs as a systemd service). Environment variables (an empty value counts as not set):
//   HELIX_RELAY_NAME (required; the public name of this server, which is part of the signed text) / HELIX_RELAY_HOST (default 127.0.0.1) / HELIX_RELAY_PORT (default 8080) /
//   HELIX_RELAY_SECRET (optional; when set, it is required for Probe registration (/v1/probe, /v1/register) and address lookups (/v1/lookup)) /
//   HELIX_RELAY_TRUST_PROXY (default 1; takes the last element of X-Forwarded-For on connections from 127.0.0.1 as the client IP; 0 disables this)
//   HELIX_RELAY_LOG_DIR (optional; directory for the daily log files; without it, logs go only to standard output = journald) / HELIX_RELAY_LOG_DAYS (default 14)
//   HELIX_RELAY_STATS_SEC (default 300; logs a summary (connection counts, peaks within the interval, etc.) every this many seconds; 0 disables it. limit_reached and limit_near are throttled to the same interval)
//   HELIX_RELAY_DATA_DIR (where the registry is stored; defaults to systemd's StateDirectory ($STATE_DIRECTORY), or /var/lib/helixserver without it)
//   HELIX_RELAY_TEST_PRIVATE_SOURCE (for tests; 1 accepts direct registrations from private source addresses; never set it in a production env file)
//   The environment variables for the limits are listed in LIMIT_SPECS in limits.ts. The "listening" log line at startup shows every value in effect.
// Logs are JSON, one record per line. Ciphertext contents and secrets (signatures, fingerprints, key hashes, nonces) are never logged.
import { RelayServer } from './relay';
import { Logger } from './logger';
import { readConfig, readVersion } from './config';

const VERSION = readVersion(__dirname);
const cfg = readConfig(process.env);
if (cfg.name === undefined) {
  // Signatures include the server name (to prevent an impostor relay from reusing them), so do not start if the name is missing or invalid
  console.error('HELIX_RELAY_NAME is required (e.g. helix.example.org, or host:port when the public port is not 443)');
  process.exit(2);
}

const logger = new Logger({ dir: cfg.logDir, retainDays: cfg.logDays });
const log = logger.log;

const server = new RelayServer({
  host: cfg.host,
  port: cfg.port,
  trustProxy: cfg.trustProxy,
  serverName: cfg.name,
  secret: cfg.secret,
  limits: cfg.limits,
  version: VERSION,
  log,
  dataDir: cfg.dataDir,
  testPrivateSource: cfg.testPrivateSource,
  limitLogIntervalMs: (cfg.statsSec > 0 ? cfg.statsSec : 300) * 1000,
});

let statsTimer: NodeJS.Timeout | null = null;

server
  .start()
  .then((port) => {
    log('listening', { port, host: cfg.host, version: VERSION, node: process.version, pid: process.pid, logDir: cfg.logDir ?? '', dataDir: cfg.dataDir, registrationRestricted: cfg.secret !== undefined, testPrivateSource: cfg.testPrivateSource, limits: server.effectiveLimits() });
    if (cfg.testPrivateSource) log('test_private_source_enabled', { note: 'HELIX_RELAY_TEST_PRIVATE_SOURCE=1 is for local tests only; do not use it on a public server' });
    if (cfg.statsSec > 0) {
      statsTimer = setInterval(() => log('stats', { ...server.stats(), ...server.takeCounters(), rssMb: Math.round(process.memoryUsage().rss / 1048576), uptimeSec: Math.round(process.uptime()) }), cfg.statsSec * 1000);
      statsTimer.unref();
    }
  })
  .catch((e: unknown) => {
    log('start_failed', { message: e instanceof Error ? e.message : String(e) });
    logger.close();
    process.exit(1);
  });

process.on('uncaughtException', (e) => {
  log('uncaught_exception', { message: e.message, stack: (e.stack ?? '').split('\n').slice(0, 6).join(' | ') });
  // Write the registry out without waiting for the 1-second batching (so the latest registrations and sequence numbers are not lost). Call this before closing the logger
  // (so that a registry_save_failed line can still be written). State after an exception cannot be trusted, so do not add any other cleanup here
  try {
    server.flushRegistry();
  } catch {
    // Exit regardless
  }
  logger.close();
  process.exit(1);  // systemd restarts the service (Restart=on-failure)
});
process.on('unhandledRejection', (e) => log('unhandled_rejection', { message: e instanceof Error ? e.message : String(e) }));

let stopping = false;
for (const sig of ['SIGTERM', 'SIGINT'] as const) {
  process.on(sig, () => {
    if (stopping) return;  // Do not stop twice when further signals arrive
    stopping = true;
    log('stopping', { signal: sig, ...server.stats(), ...server.takeCounters() });  // Also record the counts of the final interval
    if (statsTimer) clearInterval(statsTimer);
    // If stopping hangs, force an exit after a fixed time (rather than relying only on systemd's TimeoutStopSec)
    setTimeout(() => process.exit(1), 10000).unref();
    void server.stop().finally(() => {
      log('stopped', {});
      logger.close();
      process.exit(0);
    });
  });
}
