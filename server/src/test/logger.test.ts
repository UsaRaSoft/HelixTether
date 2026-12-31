// logger.test.ts - unit tests of the logger (file output, daily rollover, retention, redaction of secrets)
import assert from 'assert';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { Logger } from '../logger';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'helixlog-'));
let now = new Date('2026-12-01T10:00:00Z');
fs.writeFileSync(path.join(dir, 'helixserver-2026-11-01.log'), 'old\n');
fs.writeFileSync(path.join(dir, 'helixserver-2026-11-25.log'), 'recent\n');
fs.writeFileSync(path.join(dir, 'other.txt'), 'keep\n');

const lg = new Logger({ dir, retainDays: 14, stdout: false, now: () => now });
lg.log('probe_registered', { probe: 'abc', secret: 'S3CRET', sigValue: 'x', ip: '203.0.113.5' });
now = new Date('2026-12-02T00:00:01Z');
lg.log('next_day', {});
lg.close();

const names = fs.readdirSync(dir).sort();
assert.deepStrictEqual(names, ['helixserver-2026-11-25.log', 'helixserver-2026-12-01.log', 'helixserver-2026-12-02.log', 'other.txt'], 'old log pruned, others kept');
const day1 = fs.readFileSync(path.join(dir, 'helixserver-2026-12-01.log'), 'utf8');
assert.ok(!day1.includes('S3CRET') && day1.includes('[redacted]'), 'secrets are redacted');
const rec = JSON.parse(day1.trim()) as Record<string, unknown>;
assert.strictEqual(rec.event, 'probe_registered');
assert.strictEqual(rec.ip, '203.0.113.5');
assert.ok(fs.readFileSync(path.join(dir, 'helixserver-2026-12-02.log'), 'utf8').includes('next_day'), 'rolls over by day');
fs.rmSync(dir, { recursive: true, force: true });
console.log('ok   logger: file output, rollover, retention, redaction');

// ---- Robustness: write failures, directory failures, the daily cap, nested secrets
{
  // A failed write must not leak a file descriptor (number opened = number closed)
  let opened = 0;
  let closedN = 0;
  let failNext = true;
  const dir2 = fs.mkdtempSync(path.join(os.tmpdir(), 'helixlog-'));
  const lg2 = new Logger({
    dir: dir2,
    stdout: false,
    fsApi: {
      openSync: ((...a: Parameters<typeof fs.openSync>) => {
        opened++;
        return fs.openSync(...a);
      }) as typeof fs.openSync,
      closeSync: ((fd: number) => {
        closedN++;
        fs.closeSync(fd);
      }) as typeof fs.closeSync,
      writeSync: ((fd: number, data: string) => {
        if (failNext) {
          failNext = false;
          throw Object.assign(new Error('ENOSPC'), { code: 'ENOSPC' });
        }
        return fs.writeSync(fd, data);
      }) as typeof fs.writeSync,
    },
  });
  lg2.log('a', {});  // the write fails
  lg2.log('b', {});  // the file is reopened and the write succeeds
  lg2.close();
  assert.strictEqual(opened, closedN, `fd leak: opened ${opened}, closed ${closedN}`);
  assert.ok(fs.readdirSync(dir2).some((n) => fs.readFileSync(path.join(dir2, n), 'utf8').includes('"event":"b"')), 'logging continues after a failure');
  fs.rmSync(dir2, { recursive: true, force: true });

  // The constructor does not throw even if the log directory cannot be created
  const blocker = path.join(os.tmpdir(), `helixlog-file-${process.pid}`);
  fs.writeFileSync(blocker, 'x');
  const lg3 = new Logger({ dir: path.join(blocker, 'sub'), stdout: false });
  lg3.log('still_works', {});
  fs.rmSync(blocker, { force: true });

  // Daily size cap (once exceeded, nothing more is written that day; a one-line marker is left)
  const dir4 = fs.mkdtempSync(path.join(os.tmpdir(), 'helixlog-'));
  const lg4 = new Logger({ dir: dir4, stdout: false, maxDailyBytes: 300 });
  for (let i = 0; i < 50; i++) lg4.log('spam', { i, pad: 'x'.repeat(20) });
  lg4.log('limit_reached', { limit: 'maxProbes' });  // important events are written even after the cap
  lg4.log('spam', { i: 99 });
  lg4.close();
  const file4 = fs.readdirSync(dir4).map((n) => fs.readFileSync(path.join(dir4, n), 'utf8')).join('');
  assert.ok(file4.includes('log_file_capped') && file4.length < 800, `daily cap: ${file4.length} bytes`);
  assert.strictEqual(file4.split('log_file_capped').length, 2, 'the cap marker is written once');
  assert.ok(file4.includes('"limit_reached"'), 'limit_reached is still written after the cap');
  assert.ok(!file4.includes('"i":99'), 'other events are not written after the cap');
  fs.rmSync(dir4, { recursive: true, force: true });

  // Nested secrets are redacted too
  const dir5 = fs.mkdtempSync(path.join(os.tmpdir(), 'helixlog-'));
  const lg5 = new Logger({ dir: dir5, stdout: false });
  lg5.log('nested', { info: { secretValue: 'S3CR3T', list: [{ token: 'T0K3N', ok: 1 }] } });
  lg5.close();
  const file5 = fs.readdirSync(dir5).map((n) => fs.readFileSync(path.join(dir5, n), 'utf8')).join('');
  assert.ok(!file5.includes('S3CR3T') && !file5.includes('T0K3N') && file5.includes('"ok":1'), 'nested secrets are redacted');
  fs.rmSync(dir5, { recursive: true, force: true });
  console.log('ok   logger: fd is not leaked on write failure; mkdir failure does not throw; daily cap; nested redaction');
}

// ---- Even if deleting old files fails, the day's log keeps being written. The scan for deletion runs only once a day
{
  const dir6 = fs.mkdtempSync(path.join(os.tmpdir(), 'helixlog-'));
  fs.writeFileSync(path.join(dir6, 'helixserver-2026-10-01.log'), 'old\n');
  let readdirCalls = 0;
  let failWrite = false;
  let clock = new Date('2026-12-01T10:00:00Z');
  const lg6 = new Logger({
    dir: dir6,
    stdout: false,
    retainDays: 14,
    now: () => clock,
    fsApi: {
      readdirSync: ((...a: Parameters<typeof fs.readdirSync>) => {
        readdirCalls++;
        return fs.readdirSync(...a);
      }) as typeof fs.readdirSync,
      rmSync: (() => {
        throw Object.assign(new Error('EISDIR'), { code: 'ERR_FS_EISDIR' });
      }) as typeof fs.rmSync,
      writeSync: ((fd: number, data: string) => {
        if (failWrite) {
          failWrite = false;
          throw Object.assign(new Error('EIO'), { code: 'EIO' });
        }
        return fs.writeSync(fd, data);
      }) as typeof fs.writeSync,
    },
  });
  lg6.log('l1', {});
  lg6.log('l2', {});
  lg6.log('l3', {});
  const day1 = fs.readFileSync(path.join(dir6, 'helixserver-2026-12-01.log'), 'utf8');
  assert.strictEqual(day1.trim().split('\n').length, 3, `lines written despite prune failure: ${JSON.stringify(day1)}`);
  assert.strictEqual(readdirCalls, 1, 'prune runs once for the day');
  failWrite = true;
  lg6.log('lost', {});  // the write fails → the next one reopens the file
  lg6.log('l4', {});
  assert.strictEqual(readdirCalls, 1, 'reopening after a write failure does not prune again');
  assert.ok(fs.readFileSync(path.join(dir6, 'helixserver-2026-12-01.log'), 'utf8').includes('"event":"l4"'), 'logging continues after reopen');
  clock = new Date('2026-12-02T00:00:01Z');
  lg6.log('next', {});
  assert.strictEqual(readdirCalls, 2, 'prune runs again on the next day');
  assert.ok(fs.readFileSync(path.join(dir6, 'helixserver-2026-12-02.log'), 'utf8').includes('"event":"next"'));
  lg6.close();
  fs.rmSync(dir6, { recursive: true, force: true });
  console.log('ok   logger: a prune failure does not stop file logging; prune runs once a day');
}

// ---- Even if one entry cannot be deleted (a directory whose name looks like a log file), the other expired files are deleted. The failure is reported to stderr only once a day
{
  const dir7 = fs.mkdtempSync(path.join(os.tmpdir(), 'helixlog-'));
  const stuck = 'helixserver-2026-10-02.log';
  const expired = ['helixserver-2026-10-01.log', 'helixserver-2026-10-03.log', 'helixserver-2026-10-04.log'];
  fs.mkdirSync(path.join(dir7, stuck));  // rmSync (without recursive) cannot delete it
  for (const n of expired) fs.writeFileSync(path.join(dir7, n), 'old\n');
  fs.writeFileSync(path.join(dir7, 'helixserver-2026-11-30.log'), 'recent\n');
  const rmTried: string[] = [];
  const errLines: string[] = [];
  const origErrWrite = process.stderr.write;
  process.stderr.write = ((s: string | Uint8Array) => {
    errLines.push(String(s));
    return true;
  }) as typeof process.stderr.write;
  const origOutWrite = process.stdout.write;
  process.stdout.write = (() => true) as typeof process.stdout.write;
  let clock = new Date('2026-12-01T10:00:00Z');
  try {
    const lg7 = new Logger({
      dir: dir7,
      retainDays: 14,
      now: () => clock,
      fsApi: {
        // Make the undeletable entry always come before the expired files (do not depend on the scan order)
        readdirSync: (() => [stuck, ...expired, 'helixserver-2026-11-30.log', 'helixserver-2026-12-01.log']) as unknown as typeof fs.readdirSync,
        rmSync: ((p: fs.PathLike, o?: fs.RmOptions) => {
          rmTried.push(path.basename(String(p)));
          return fs.rmSync(p, o);
        }) as typeof fs.rmSync,
      },
    });
    lg7.log('a', {});
    lg7.log('b', {});
    clock = new Date('2026-12-01T11:00:00Z');
    lg7.log('c', {});
    lg7.close();
  } finally {
    process.stderr.write = origErrWrite;
    process.stdout.write = origOutWrite;
  }
  assert.deepStrictEqual(rmTried, [stuck, ...expired], 'every expired entry is tried, also after a failure');
  for (const n of expired) assert.ok(!fs.existsSync(path.join(dir7, n)), `expired file is deleted despite an undeletable entry: ${n}`);
  assert.ok(fs.existsSync(path.join(dir7, stuck)), 'the undeletable entry stays');
  assert.ok(fs.existsSync(path.join(dir7, 'helixserver-2026-11-30.log')), 'a file within the retention period stays');
  const pruneErrs = errLines.filter((l) => l.startsWith('log prune error: '));
  assert.strictEqual(pruneErrs.length, 1, `the prune failure is reported once per day: ${JSON.stringify(errLines)}`);
  assert.strictEqual(fs.readFileSync(path.join(dir7, 'helixserver-2026-12-01.log'), 'utf8').trim().split('\n').length, 3, 'logging continues');
  fs.rmSync(dir7, { recursive: true, force: true });
  console.log('ok   logger: an undeletable entry does not block deleting later expired files; reported once');
}

// ---- The names of the log fields must not match the redaction rules (needed values would be lost). Names that look like secrets are redacted even when nested
{
  const dir8 = fs.mkdtempSync(path.join(os.tmpdir(), 'helixlog-'));
  const lg8 = new Logger({ dir: dir8, stdout: false });
  const keep = {
    probe: 'abcdef012345',
    kind: 'media',
    reason: 'relay_time_limit',
    retryAfter: 60,
    graceMs: 1000,
    limit: 'maxSessions',
    value: 64,
    current: 52,
    suppressed: 3,
    peaks: { probes: 1, sessions: 2, control: 1, media: 1, bulk: 0, connections: 3, registry: 4 },
    caps: { probes: 200, sessions: 64, control: 64, media: 8, bulk: 8, connections: 1000, registry: 2000 },
    commanders: 2,
    pairing: true,
    extIp: '198.51.100.7',
    port: 47821,
    auth: 'cert',
    by: 'pairing',
    limits: { maxProbes: 200, windowBytes: 524288, maxFingerprints: 32, pairingMaxMs: 300000, registryTtlMs: 3600000, reachPerWindow: 3 },
  };
  lg8.log('field_names', keep);
  lg8.log('secret_names', { keyHash: 'KH-SECRET', pairKey: 'PK-SECRET', nested: { sig: 'SIG-SECRET', nonce: 'NONCE-SECRET', cert: 'CERT-SECRET' } });
  lg8.close();
  const lines = fs.readFileSync(fs.readdirSync(dir8).map((f) => path.join(dir8, f))[0], 'utf8').trim().split('\n').map((l) => JSON.parse(l) as Record<string, unknown>);
  const { ts: _ts, event: _ev, ...rest } = lines[0];
  assert.deepStrictEqual(rest, keep, 'no needed field is redacted');
  const secretLine = JSON.stringify(lines[1]);
  for (const v of ['KH-SECRET', 'PK-SECRET', 'SIG-SECRET', 'NONCE-SECRET', 'CERT-SECRET']) assert.ok(!secretLine.includes(v), v);
  fs.rmSync(dir8, { recursive: true, force: true });
  console.log('ok   logger: new field names (kind, limit, peaks, caps, limits, retryAfter ...) are kept; secret-looking names are redacted');
}
