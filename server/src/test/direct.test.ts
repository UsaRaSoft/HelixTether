// direct.test.ts - direct registration (POST /v1/register), address lookup (POST /v1/lookup), the reachability check, the registry (limits, persistence) and log redaction
// The reachability check really connects to a fake Probe (127.0.0.1) that listens for TLS with a self-signed ECDSA certificate (testPrivateSource, the equivalent of HELIX_RELAY_TEST_PRIVATE_SOURCE).
import assert from 'assert';
import fs from 'fs';
import os from 'os';
import path from 'path';
import tls from 'tls';
import net from 'net';
import { CLOSE } from '../relay';
import { Logger } from '../logger';
import type { ReachFn } from '../reach';
import { isPublicIpv4 } from '../reach';
import { pairKeyHash } from '../sign';
import { closed, connectCommander, fakeProbe, finish, fixture, lookupBody, post, registerBody, sleep, start, test, waitFor } from './helpers';

const C1 = fixture('commander1').id;
const C2 = fixture('commander2').id;

/** TLS listener of a fake Probe (presents its certificate, then closes) */
async function tlsProbe(name: string | number): Promise<{ port: number; close: () => Promise<void> }> {
  const fx = fixture(name);
  const srv = tls.createServer({ cert: fx.certPem, key: fx.keyPem }, (sock) => {
    sock.on('error', () => undefined);
    sock.end();
  });
  srv.on('tlsClientError', () => undefined);
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  const port = (srv.address() as net.AddressInfo).port;
  return { port, close: () => new Promise<void>((r) => srv.close(() => r())) };
}

/** An unused port (a target that cannot be reached) */
async function closedPort(): Promise<number> {
  const s = net.createServer();
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', () => r()));
  const port = (s.address() as net.AddressInfo).port;
  await new Promise<void>((r) => s.close(() => r()));
  return port;
}

const okReach = (calls: Array<{ ip: string; port: number }> = []): ReachFn => async (ip, port) => {
  calls.push({ ip, port });
  return { ok: true };
};
const xff = (ip: string): Record<string, string> => ({ 'X-Forwarded-For': ip });

async function main(): Promise<void> {
  await test('register: a reachable probe (TLS shows its certificate) becomes direct; a listed commander gets the address, others get denied', async () => {
    const s = await start({}, { testPrivateSource: true });
    const p = await tlsProbe(1);
    const r = await post(s.http, '/v1/register', registerBody(1, { seq: 1, port: p.port, extIp: '127.0.0.1', commanders: [C1] }));
    assert.deepStrictEqual(r, { status: 200, json: { state: 'direct', ttl: 3600 } });
    assert.strictEqual(s.server.stats().registry, 1);
    const id = fixture(1).id;
    assert.deepStrictEqual((await post(s.http, '/v1/lookup', lookupBody(id))).json, { result: 'addr', ip: '127.0.0.1', port: p.port });
    // A Commander that is not listed and a Probe that is not registered get the same answer (indistinguishable)
    assert.deepStrictEqual((await post(s.http, '/v1/lookup', lookupBody(id, { cmd: 'commander2' }))).json, { result: 'denied' });
    assert.deepStrictEqual((await post(s.http, '/v1/lookup', lookupBody(fixture(2).id, { cmd: 'commander2' }))).json, { result: 'denied' });
    assert.deepStrictEqual((await post(s.http, '/v1/lookup', lookupBody(fixture(2).id))).json, { result: 'denied' });
    assert.ok(s.logs.some((l) => l.includes('"e":"direct_registered"') && l.includes(`"probe":"${id.slice(0, 12)}"`)));
    const c = s.server.takeCounters();
    assert.deepStrictEqual([c.registers, c.direct, c.lookups, c.addrs], [1, 1, 4, 1]);
    await p.close();
    await s.server.stop();
  });

  await test('register: stale_seq returns the stored seq; the probe recovers with storedSeq + 1', async () => {
    const s = await start({}, { testPrivateSource: true });
    const p = await tlsProbe(1);
    assert.strictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 100, port: p.port, extIp: '127.0.0.1' }))).json.state, 'direct');
    assert.deepStrictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 100, port: p.port, extIp: '127.0.0.1' }))).json, { error: 'stale_seq', storedSeq: 100 }, 'the same seq is a replay');
    assert.deepStrictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 50, port: p.port, extIp: '127.0.0.1' }))).json, { error: 'stale_seq', storedSeq: 100 });
    assert.strictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 101, port: p.port, extIp: '127.0.0.1', commanders: [C1, C2] }))).json.state, 'direct');
    // The new list takes effect
    assert.strictEqual((await post(s.http, '/v1/lookup', lookupBody(fixture(1).id, { cmd: 'commander2' }))).json.result, 'addr');
    await p.close();
    await s.server.stop();
  });

  await test('register: a bad signature / another server name / tampered body is auth_failed; malformed fields are bad_request', async () => {
    const s = await start({}, { testPrivateSource: true });
    const p = await tlsProbe(1);
    assert.deepStrictEqual(await post(s.http, '/v1/register', registerBody(1, { seq: 1, port: p.port, extIp: '127.0.0.1', signer: fixture(2).key })), { status: 403, json: { error: 'auth_failed' } });
    assert.strictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 1, port: p.port, extIp: '127.0.0.1', serverName: 'evil.example' }))).status, 403);
    const tampered = registerBody(1, { seq: 1, port: p.port, extIp: '127.0.0.1', commanders: [C1] });
    tampered.commanders = [C1, C2];  // add to the list after signing
    assert.strictEqual((await post(s.http, '/v1/register', tampered)).status, 403);
    for (const bad of [{ seq: 0 }, { seq: 1.5 }, { port: 0 }, { extIp: '1.2.3' }, { extIp: '01.2.3.4' }, { commanders: ['x'] }, { commanders: [C1, C1] }, { pairing: { keyHash: 'x', expiresIn: 10 } }, { pairing: { keyHash: C1, expiresIn: 301 } }]) {
      const b = { ...registerBody(1, { seq: 2, port: p.port, extIp: '127.0.0.1' }), ...bad };
      const r = await post(s.http, '/v1/register', b);
      assert.deepStrictEqual(r, { status: 400, json: { error: 'bad_request' } }, JSON.stringify(bad));
    }
    const tooMany = Array.from({ length: 33 }, (_, i) => i.toString(16).padStart(64, '0'));
    assert.strictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 3, port: p.port, extIp: '127.0.0.1', commanders: tooMany }))).status, 400, 'more than maxFingerprints (32)');
    assert.strictEqual((await post(s.http, '/v1/register', { ...registerBody(1, { seq: 3, port: p.port, extIp: '127.0.0.1' }), cert: 'AAAA' })).status, 400);
    assert.strictEqual(s.server.stats().registry, 0);
    await p.close();
    await s.server.stop();
  });

  await test('reach: a different certificate and a closed port both answer relay/unreachable (the detail is only logged) and drop the old entry', async () => {
    const s = await start({ reachTimeoutMs: 2000 }, { testPrivateSource: true });
    const good = await tlsProbe(1);
    const other = await tlsProbe(2);
    assert.strictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 1, port: good.port, extIp: '127.0.0.1' }))).json.state, 'direct');
    // A certificate mismatch is also answered as "unreachable" (do not tell the caller whether something is listening for TLS). The detailed reason goes only to the log
    assert.deepStrictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 2, port: other.port, extIp: '127.0.0.1' }))).json, { state: 'relay', reason: 'unreachable' });
    assert.ok(s.logs.some((l) => l.includes('"e":"direct_refused"') && l.includes('"detail":"cert_mismatch"')));
    // A listed Commander is told "not registered" (tombstone)
    assert.deepStrictEqual((await post(s.http, '/v1/lookup', lookupBody(fixture(1).id))).json, { result: 'not_registered' });
    assert.deepStrictEqual((await post(s.http, '/v1/lookup', lookupBody(fixture(1).id, { cmd: 'commander2' }))).json, { result: 'denied' });
    assert.deepStrictEqual((await post(s.http, '/v1/register', registerBody(3, { seq: 1, port: await closedPort(), extIp: '127.0.0.1' }))).json, { state: 'relay', reason: 'unreachable' });
    assert.strictEqual(s.server.stats().registry, 0);
    await good.close();
    await other.close();
    await s.server.stop();
  });

  await test('reach: checks are rate limited per probe and per source IP; an update at the same verified address still goes through', async () => {
    const calls: Array<{ ip: string; port: number }> = [];
    const s = await start({ reachPerWindow: 2 }, { testPrivateSource: true, reach: okReach(calls) });
    for (const seq of [1, 2]) assert.strictEqual((await post(s.http, '/v1/register', registerBody(1, { seq, port: 1000, extIp: '127.0.0.1' }))).json.state, 'direct');
    assert.strictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 3, port: 1000, extIp: '127.0.0.1', commanders: [C2] }))).json.state, 'direct', 'same address: the earlier check is reused');
    assert.strictEqual(calls.length, 2);
    assert.deepStrictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 4, port: 2000, extIp: '127.0.0.1' }))).json, { state: 'relay', reason: 'reach_rate_limited' });
    // Another Probe from the same source also counts towards the per-IP limit
    assert.deepStrictEqual((await post(s.http, '/v1/register', registerBody(2, { seq: 1, port: 3000, extIp: '127.0.0.1' }))).json, { state: 'relay', reason: 'reach_rate_limited' });
    assert.strictEqual(calls.length, 2);
    await s.server.stop();
  });

  await test('address rule: an IPv4 source must equal extIp; an IPv6 source is answered relay without a check; private extIp is refused (unless the test switch is on)', async () => {
    const calls: Array<{ ip: string; port: number }> = [];
    const s = await start({}, { trustProxy: true, reach: okReach(calls) });
    assert.deepStrictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 1, port: 47821, extIp: '8.8.4.4' }), xff('8.8.8.8'))).json, { state: 'relay', reason: 'source_mismatch' });
    assert.strictEqual(calls.length, 0, 'no check for someone else\'s address');
    assert.strictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 2, port: 47821, extIp: '8.8.8.8' }), xff('8.8.8.8'))).json.state, 'direct');
    assert.deepStrictEqual(calls[0], { ip: '8.8.8.8', port: 47821 });
    assert.deepStrictEqual((await post(s.http, '/v1/register', registerBody(2, { seq: 1, port: 47821, extIp: '8.8.8.9' }), xff('2001:4860::1'))).json, { state: 'relay', reason: 'ipv6_source' }, 'IPv6 source: no check of the claimed address');
    assert.deepStrictEqual((await post(s.http, '/v1/register', registerBody(3, { seq: 1, port: 47821, extIp: '10.0.0.5' }), xff('10.0.0.5'))).json, { state: 'relay', reason: 'private_address' });
    assert.deepStrictEqual((await post(s.http, '/v1/register', registerBody(3, { seq: 2, port: 47821, extIp: '100.64.1.1' }), xff('100.64.1.1'))).json, { state: 'relay', reason: 'private_address' }, 'CGNAT');
    assert.strictEqual(calls.length, 1);
    await s.server.stop();
    for (const [ip, pub] of [['8.8.8.8', true], ['1.1.1.1', true], ['10.1.2.3', false], ['172.16.0.1', false], ['172.32.0.1', true], ['192.168.1.1', false], ['127.0.0.1', false], ['169.254.1.1', false], ['100.64.0.1', false], ['100.128.0.1', true], ['0.1.2.3', false], ['224.0.0.1', false], ['255.255.255.255', false], ['192.0.2.1', false]] as Array<[string, boolean]>) {
      assert.strictEqual(isPublicIpv4(ip), pub, ip);
    }
    // Test setting: accept a private source address and use extIp. A mismatch with a public source address is still refused
    const calls2: Array<{ ip: string; port: number }> = [];
    const t = await start({}, { trustProxy: true, testPrivateSource: true, reach: okReach(calls2) });
    assert.strictEqual((await post(t.http, '/v1/register', registerBody(1, { seq: 1, port: 47821, extIp: '192.168.0.10' }))).json.state, 'direct');
    assert.deepStrictEqual(calls2[0], { ip: '192.168.0.10', port: 47821 });
    assert.deepStrictEqual((await post(t.http, '/v1/register', registerBody(2, { seq: 1, port: 47821, extIp: '8.8.4.4' }), xff('8.8.8.8'))).json, { state: 'relay', reason: 'source_mismatch' });
    await t.server.stop();
  });

  await test('registry limits: registry_full, registry_full_ip (per IP); the same IP:port keeps only the newest probe', async () => {
    const s = await start({ maxRegistry: 1 }, { trustProxy: true, reach: okReach() });
    assert.strictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 1, port: 1000, extIp: '8.8.8.8' }), xff('8.8.8.8'))).json.state, 'direct');
    assert.deepStrictEqual((await post(s.http, '/v1/register', registerBody(2, { seq: 1, port: 1000, extIp: '8.8.4.4' }), xff('8.8.4.4'))).json, { state: 'relay', reason: 'registry_full' });
    assert.strictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 2, port: 1000, extIp: '8.8.8.8' }), xff('8.8.8.8'))).json.state, 'direct', 'an update of the same probe is not a new entry');
    assert.ok(s.logs.some((l) => l.includes('"e":"limit_reached"') && l.includes('"limit":"maxRegistry"')));
    await s.server.stop();

    const t = await start({ maxRegistryPerIp: 1 }, { trustProxy: true, reach: okReach() });
    assert.strictEqual((await post(t.http, '/v1/register', registerBody(1, { seq: 1, port: 1000, extIp: '8.8.8.8' }), xff('8.8.8.8'))).json.state, 'direct');
    assert.deepStrictEqual((await post(t.http, '/v1/register', registerBody(2, { seq: 1, port: 2000, extIp: '8.8.8.8' }), xff('8.8.8.8'))).json, { state: 'relay', reason: 'registry_full_ip' });
    await t.server.stop();

    const u = await start({}, { trustProxy: true, reach: okReach() });
    assert.strictEqual((await post(u.http, '/v1/register', registerBody(1, { seq: 1, port: 1000, extIp: '8.8.8.8' }), xff('8.8.8.8'))).json.state, 'direct');
    assert.strictEqual((await post(u.http, '/v1/register', registerBody(2, { seq: 1, port: 1000, extIp: '8.8.8.8' }), xff('8.8.8.8'))).json.state, 'direct');
    assert.strictEqual(u.server.stats().registry, 1, 'the older probe at the same IP:port is dropped (the check proved the newer one is there)');
    assert.deepStrictEqual((await post(u.http, '/v1/lookup', lookupBody(fixture(1).id))).json, { result: 'not_registered' });
    assert.strictEqual((await post(u.http, '/v1/lookup', lookupBody(fixture(2).id))).json.result, 'addr');
    assert.ok(u.logs.some((l) => l.includes('"e":"direct_replaced"')));
    await u.server.stop();
  });

  await test('persistence: the table is written (0600) to the data directory and read back at start; expired entries become tombstones that keep the seq', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'helixdata-'));
    const s = await start({}, { trustProxy: true, reach: okReach(), dataDir: dir });
    assert.strictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 7, port: 1000, extIp: '8.8.8.8' }), xff('8.8.8.8'))).json.state, 'direct');
    await s.server.stop();  // flushes the registry to disk
    const file = path.join(dir, 'registry.json');
    assert.ok(fs.existsSync(file));
    if (process.platform !== 'win32') assert.strictEqual(fs.statSync(file).mode & 0o777, 0o600);
    const text = fs.readFileSync(file, 'utf8');
    assert.ok(!text.includes('keyHash') && !text.includes('sig'), 'no pairing hash or signature is saved');
    const s2 = await start({}, { trustProxy: true, reach: okReach(), dataDir: dir });
    assert.deepStrictEqual((await post(s2.http, '/v1/lookup', lookupBody(fixture(1).id))).json, { result: 'addr', ip: '8.8.8.8', port: 1000 });
    assert.deepStrictEqual((await post(s2.http, '/v1/register', registerBody(1, { seq: 7, port: 1000, extIp: '8.8.8.8' }), xff('8.8.8.8'))).json, { error: 'stale_seq', storedSeq: 7 }, 'the seq survives a restart');
    await s2.server.stop();
    // An expired registration
    const data = JSON.parse(fs.readFileSync(file, 'utf8')) as { entries: Array<{ expiresAt: number }> };
    data.entries[0].expiresAt = Date.now() - 1000;
    fs.writeFileSync(file, JSON.stringify(data));
    const s3 = await start({}, { trustProxy: true, reach: okReach(), dataDir: dir });
    assert.strictEqual(s3.server.stats().registry, 0);
    assert.deepStrictEqual((await post(s3.http, '/v1/lookup', lookupBody(fixture(1).id))).json, { result: 'not_registered' });
    assert.strictEqual((await post(s3.http, '/v1/register', registerBody(1, { seq: 7, port: 1000, extIp: '8.8.8.8' }), xff('8.8.8.8'))).json.error, 'stale_seq');
    assert.ok(s3.logs.some((l) => l.includes('"e":"registry_loaded"')));
    await s3.server.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  await test('an unwritable data directory or a reach check refused by the host (EPERM) is logged clearly and answered with relay', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'helixdata-'));
    const notDir = path.join(dir, 'file');
    fs.writeFileSync(notDir, 'x');
    const s = await start({}, { trustProxy: true, reach: okReach(), dataDir: path.join(notDir, 'sub') });
    assert.ok(s.logs.some((l) => l.includes('"e":"registry_unwritable"')), 'logged at start');
    assert.deepStrictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 1, port: 1000, extIp: '8.8.8.8' }), xff('8.8.8.8'))).json, { state: 'relay', reason: 'registry_unavailable' });
    await s.server.stop();
    const t = await start({}, { trustProxy: true, reach: async () => ({ ok: false, reason: 'eperm' }) });
    assert.deepStrictEqual((await post(t.http, '/v1/register', registerBody(1, { seq: 1, port: 1000, extIp: '8.8.8.8' }), xff('8.8.8.8'))).json, { state: 'relay', reason: 'reach_unavailable' });
    assert.ok(t.logs.some((l) => l.includes('"e":"reach_eperm"') && l.includes('IPAddressDeny')));
    await t.server.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  await test('pairing key: lookup with the key answers the address once within its lifetime; a wrong or expired key is denied', async () => {
    const s = await start({}, { trustProxy: true, reach: okReach() });
    const key = '0123456789abcdef0123456789abcdef';
    const h = pairKeyHash(key) as string;
    assert.strictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 1, port: 1000, extIp: '8.8.8.8', pairing: { keyHash: h, expiresIn: 300 } }), xff('8.8.8.8'))).json.state, 'direct');
    const id = fixture(1).id;
    assert.deepStrictEqual((await post(s.http, '/v1/lookup', { probeId: id, pairKey: 'ffffffffffffffffffffffffffffffff' })).json, { result: 'denied' });
    assert.deepStrictEqual((await post(s.http, '/v1/lookup', { probeId: id, pairKey: key })).json, { result: 'addr', ip: '8.8.8.8', port: 1000 });
    assert.deepStrictEqual((await post(s.http, '/v1/lookup', { probeId: id, pairKey: key })).json, { result: 'denied' }, 'only once');
    assert.strictEqual((await post(s.http, '/v1/lookup', { probeId: id, pairKey: 'xyz' })).status, 400);
    assert.strictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 2, port: 1000, extIp: '8.8.8.8', pairing: { keyHash: h, expiresIn: 1 } }), xff('8.8.8.8'))).json.state, 'direct');
    await sleep(1100);
    assert.deepStrictEqual((await post(s.http, '/v1/lookup', { probeId: id, pairKey: key })).json, { result: 'denied' }, 'expired');
    await s.server.stop();
  });

  await test('relay-state probes: lookup answers relay to listed commanders (and to a valid pairing key); registering over /v1/probe drops the direct entry', async () => {
    const s = await start({}, { testPrivateSource: true, reach: okReach() });
    assert.strictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 1, port: 1000, extIp: '127.0.0.1' }))).json.state, 'direct');
    const p = await fakeProbe(s.url, 1, { commanders: [C1] });
    assert.strictEqual(s.server.stats().registry, 0, 'the probe moved to the relay state');
    const id = p.id;
    assert.deepStrictEqual((await post(s.http, '/v1/lookup', lookupBody(id))).json, { result: 'relay' });
    assert.deepStrictEqual((await post(s.http, '/v1/lookup', lookupBody(id, { cmd: 'commander2' }))).json, { result: 'denied' });
    const key = 'abcdefabcdefabcdefabcdefabcdef12';
    p.ws.send(JSON.stringify({ type: 'pairing', keyHash: pairKeyHash(key), expiresIn: 300 }));
    p.ws.send(JSON.stringify({ type: 'commanders', list: [C1, C2] }));
    await sleep(50);
    assert.deepStrictEqual((await post(s.http, '/v1/lookup', { probeId: id, pairKey: key })).json, { result: 'relay' });
    assert.deepStrictEqual((await post(s.http, '/v1/lookup', lookupBody(id, { cmd: 'commander2' }))).json, { result: 'relay' }, 'the commanders message updates the list');
    // If the direct registration is newer, it is the one returned
    assert.strictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 2, port: 1000, extIp: '127.0.0.1' }))).json.state, 'direct');
    assert.strictEqual((await post(s.http, '/v1/lookup', lookupBody(id))).json.result, 'addr');
    p.ws.close();
    await s.server.stop();
  });

  await test('direct + fallback tunnel (0.18.0): a probe registering over /v1/probe with direct: true keeps its direct entry; lookup answers addr and connect still reaches it over the relay', async () => {
    const s = await start({}, { testPrivateSource: true, reach: okReach() });
    assert.strictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 1, port: 1000, extIp: '127.0.0.1' }))).json.state, 'direct');
    const p = await fakeProbe(s.url, 1, { commanders: [C1], direct: true });
    assert.strictEqual(s.server.stats().registry, 1, 'the direct entry stays');
    assert.strictEqual((await post(s.http, '/v1/lookup', lookupBody(p.id))).json.result, 'addr');
    const c = await connectCommander(s.url, p.id);
    c.close();
    assert.deepStrictEqual((await post(s.http, '/v1/lookup', lookupBody(p.id, { cmd: 'commander2' }))).json, { result: 'denied' }, 'unlisted commanders are still denied');
    // Reconnected without direct (the Probe moved to the relay state): the direct registration is dropped
    p.ws.close();
    await sleep(50);
    const p2 = await fakeProbe(s.url, 1, { commanders: [C1] });
    assert.strictEqual(s.server.stats().registry, 0, 'a register without direct drops the direct entry');
    assert.deepStrictEqual((await post(s.http, '/v1/lookup', lookupBody(p2.id))).json, { result: 'relay' });
    p2.ws.close();
    await s.server.stop();
  });

  await test('lookup signature: clock skew, a reused signature and a signature for another probe are denied; malformed requests are 400', async () => {
    const s = await start({}, { testPrivateSource: true, reach: okReach() });
    assert.strictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 1, port: 1000, extIp: '127.0.0.1' }))).json.state, 'direct');
    const id = fixture(1).id;
    const now = Math.floor(Date.now() / 1000);
    assert.deepStrictEqual((await post(s.http, '/v1/lookup', lookupBody(id, { ts: now - 301 }))).json, { result: 'denied' });
    assert.deepStrictEqual((await post(s.http, '/v1/lookup', lookupBody(id, { ts: now + 301 }))).json, { result: 'denied' });
    const body = lookupBody(id, { ts: now - 5 });
    assert.strictEqual((await post(s.http, '/v1/lookup', body)).json.result, 'addr');
    assert.deepStrictEqual((await post(s.http, '/v1/lookup', body)).json, { result: 'denied' }, 'the same signature twice');
    const other = lookupBody(fixture(2).id);
    assert.deepStrictEqual((await post(s.http, '/v1/lookup', { ...other, probeId: id })).json, { result: 'denied' });
    assert.strictEqual((await post(s.http, '/v1/lookup', { probeId: 'xyz' })).status, 400);
    assert.strictEqual((await post(s.http, '/v1/lookup', { probeId: id })).status, 400);
    assert.strictEqual((await post(s.http, '/v1/lookup', 'not json')).status, 400);
    await s.server.stop();
  });

  await test('HELIX_RELAY_SECRET is required on /v1/register and /v1/lookup; HTTP guards (Origin, body size, rate, unknown paths)', async () => {
    const s = await start({ requestsPerMinutePerIp: 8 }, { secret: 'srv-secret', testPrivateSource: true, reach: okReach() });
    const id = fixture(1).id;
    assert.deepStrictEqual(await post(s.http, '/v1/register', registerBody(1, { seq: 1, port: 1000, extIp: '127.0.0.1' })), { status: 403, json: { error: 'auth_failed' } });
    assert.strictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 1, port: 1000, extIp: '127.0.0.1', secret: 'srv-secret' }))).json.state, 'direct');
    assert.strictEqual((await post(s.http, '/v1/lookup', lookupBody(id))).status, 403);
    assert.strictEqual((await post(s.http, '/v1/lookup', lookupBody(id, { secret: 'srv-secret' }))).json.result, 'addr');
    assert.strictEqual((await post(s.http, '/v1/lookup', lookupBody(id, { secret: 'srv-secret' }), { Origin: 'https://evil.example' })).status, 403);
    assert.strictEqual((await post(s.http, '/v1/lookup', JSON.stringify({ probeId: id, pad: 'x'.repeat(20000) }))).status, 413);
    assert.strictEqual((await fetch(`${s.http}/v1/register`)).status, 404, 'GET is not routed');
    assert.strictEqual((await post(s.http, '/v1/other', {})).status, 404);
    for (let i = 0; i < 3; i++) await post(s.http, '/v1/lookup', {});
    assert.strictEqual((await post(s.http, '/v1/lookup', {})).status, 429);
    assert.ok(s.logs.some((l) => l.includes('"reason":"requests_per_minute"')));
    await s.server.stop();
  });

  await test('connect: a listed commander of a probe that is direct (not on the relay) gets not_registered; others get denied', async () => {
    const s = await start({}, { testPrivateSource: true, reach: okReach() });
    assert.strictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 1, port: 1000, extIp: '127.0.0.1' }))).json.state, 'direct');
    const id = fixture(1).id;
    await assert.rejects(connectCommander(s.url, id), (e: { code?: string }) => e.code === 'not_registered');
    await assert.rejects(connectCommander(s.url, id, { cmd: 'commander2' }), (e: { code?: string }) => e.code === 'denied');
    await s.server.stop();
  });

  await test('log redaction: fingerprints, key hashes, pair keys, signatures, nonces and full probe ids never reach the log file; the needed fields remain', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'helixlog-redact-'));
    const logger = new Logger({ dir, stdout: false });
    const s = await start({}, { testPrivateSource: true, reach: okReach(), log: logger.log, limitLogIntervalMs: 0 });
    const key = '0123456789abcdef0123456789abcdef';
    const h = pairKeyHash(key) as string;
    const reg = registerBody(2, { seq: 1, port: 1000, extIp: '127.0.0.1', commanders: [C1, C2], pairing: { keyHash: h, expiresIn: 300 } });
    assert.strictEqual((await post(s.http, '/v1/register', reg)).json.state, 'direct');
    const lk = lookupBody(fixture(2).id);
    assert.strictEqual((await post(s.http, '/v1/lookup', lk)).json.result, 'addr');
    await post(s.http, '/v1/lookup', lk);  // replay (denied)
    assert.strictEqual((await post(s.http, '/v1/lookup', { probeId: fixture(2).id, pairKey: key })).json.result, 'addr');
    await post(s.http, '/v1/lookup', { probeId: fixture(2).id, pairKey: 'ffffffffffffffffffffffffffffffff' });
    const p = await fakeProbe(s.url, 1, { commanders: [C1, C2] });
    const relayKey = 'fedcba9876543210fedcba9876543210';
    p.ws.send(JSON.stringify({ type: 'pairing', keyHash: pairKeyHash(relayKey), expiresIn: 300 }));
    await sleep(50);
    const nonces: string[] = [];
    const c1 = await connectCommander(s.url, p.id, { nonces });
    const c2 = await connectCommander(s.url, p.id, { pairKey: relayKey, nonces, kind: 'media' });
    await assert.rejects(connectCommander(s.url, p.id, { cmd: 'commander2', nonces, kind: 'media' }), /relay_media_full/);
    await assert.rejects(connectCommander(s.url, p.id, { pairKey: 'ffffffffffffffffffffffffffffffff', nonces }), /denied/);
    c1.close();
    c2.close();
    p.ws.close();
    await waitFor(() => s.server.stats().sessions === 0);
    await s.server.stop();
    logger.close();
    const text = fs.readdirSync(dir).map((f) => fs.readFileSync(path.join(dir, f), 'utf8')).join('\n');
    const secrets: Array<[string, string]> = [
      ['commander1 fingerprint', C1],
      ['commander2 fingerprint', C2],
      ['commander1 fingerprint prefix', C1.slice(0, 12)],
      ['commander2 fingerprint prefix', C2.slice(0, 12)],
      ['probe1 full id', p.id],
      ['probe2 full id', fixture(2).id],
      ['pairing key hash', h],
      ['pairing key', key],
      ['relay pairing key', relayKey],
      ['relay pairing key hash', pairKeyHash(relayKey) as string],
      ['register signature', reg.sig as string],
      ['lookup signature', lk.sig as string],
      ...nonces.map((n, i): [string, string] => [`nonce ${i}`, n]),
    ];
    for (const [what, value] of secrets) assert.ok(!text.includes(value), `${what} is not in the log`);
    for (const needed of ['"event":"direct_registered"', '"event":"lookup"', '"event":"lookup_refused"', '"kind":"media"', '"event":"session_open"', '"reason":"max_media_per_probe"', '"reason":"pair_mismatch"', `"probe":"${p.id.slice(0, 12)}"`]) {
      assert.ok(text.includes(needed), `${needed} is in the log`);
    }
    assert.ok(!text.includes('[redacted]'), 'no field the server writes is hidden by the logger (names do not look like secrets)');
    fs.rmSync(dir, { recursive: true, force: true });
  });

  await test('session close code: connect refusals for a denied commander use 4006', async () => {
    const s = await start();
    const p = await fakeProbe(s.url, 1, { commanders: [C1] });
    let code = 0;
    try {
      await connectCommander(s.url, p.id, { cmd: 'commander2' });
    } catch (e) {
      code = (e as { code?: string }).code === 'denied' ? 1 : 0;
    }
    assert.strictEqual(code, 1);
    // Close code
    const { WebSocket } = await import('ws');
    const ws = new WebSocket(`${s.url}/v1/connect`);
    await new Promise((r) => ws.once('open', r));
    ws.send(JSON.stringify({ type: 'connect', probeId: p.id }));
    await new Promise((r) => ws.once('message', r));
    const cc = closed(ws);
    ws.send(JSON.stringify({ type: 'auth', pairKey: '00000000000000000000000000000000' }));
    assert.strictEqual(await cc, CLOSE.denied);
    p.ws.close();
    await s.server.stop();
  });

  await test('reach: checks are also limited per target IP and globally (a scanner cannot rotate certificates)', async () => {
    const calls: Array<{ ip: string; port: number }> = [];
    const s = await start({ reachPerWindow: 10, reachPerTarget: 2 }, { trustProxy: true, reach: okReach(calls) });
    // To the same target IP (different ports), from different Probes
    assert.strictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 1, port: 1001, extIp: '8.8.8.8' }), xff('8.8.8.8'))).json.state, 'direct');
    assert.strictEqual((await post(s.http, '/v1/register', registerBody(2, { seq: 1, port: 1002, extIp: '8.8.8.8' }), xff('8.8.8.8'))).json.state, 'direct');
    assert.deepStrictEqual((await post(s.http, '/v1/register', registerBody(3, { seq: 1, port: 1003, extIp: '8.8.8.8' }), xff('8.8.8.8'))).json, { state: 'relay', reason: 'reach_rate_limited' }, 'per target IP');
    assert.strictEqual(calls.length, 2);
    await s.server.stop();
    // Global budget
    const u = await start({ reachGlobalPerWindow: 1 }, { trustProxy: true, reach: okReach() });
    assert.strictEqual((await post(u.http, '/v1/register', registerBody(1, { seq: 1, port: 1000, extIp: '8.8.8.1' }), xff('8.8.8.1'))).json.state, 'direct');
    assert.deepStrictEqual((await post(u.http, '/v1/register', registerBody(2, { seq: 1, port: 1000, extIp: '8.8.8.2' }), xff('8.8.8.2'))).json, { state: 'relay', reason: 'reach_rate_limited' }, 'global budget');
    await u.server.stop();
  });

  await test('register race: an older request whose check fails after a newer one succeeded answers stale_seq and keeps the newer entry', async () => {
    let releaseOld: (v: { ok: false; reason: 'unreachable' }) => void = () => undefined;
    const reach: ReachFn = async (_ip, port) => {
      if (port === 1000) return new Promise((r) => (releaseOld = r));
      return { ok: true };
    };
    const s = await start({}, { testPrivateSource: true, reach });
    const old = post(s.http, '/v1/register', registerBody(1, { seq: 1, port: 1000, extIp: '127.0.0.1' }));
    await sleep(100);  // let the old request get as far as waiting for the check
    assert.strictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 2, port: 2000, extIp: '127.0.0.1' }))).json.state, 'direct');
    releaseOld({ ok: false, reason: 'unreachable' });
    assert.deepStrictEqual((await old).json, { error: 'stale_seq', storedSeq: 2 });
    assert.strictEqual(s.server.stats().registry, 1, 'the newer entry is kept');
    assert.deepStrictEqual((await post(s.http, '/v1/lookup', lookupBody(fixture(1).id))).json, { result: 'addr', ip: '127.0.0.1', port: 2000 });
    await s.server.stop();
  });

  await test('tombstones: a fallback to relay keeps the newly signed list; an id that never became direct gets no tombstone', async () => {
    const reach: ReachFn = async (_ip, port) => (port === 2000 ? { ok: false, reason: 'unreachable' } : { ok: true });
    const s = await start({ reachPerWindow: 10 }, { testPrivateSource: true, reach });
    const id = fixture(1).id;
    assert.strictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 1, port: 1000, extIp: '127.0.0.1', commanders: [C1] }))).json.state, 'direct');
    // A registration that removes C1 and adds C2 turns out unreachable and falls back to the relay
    assert.deepStrictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 2, port: 2000, extIp: '127.0.0.1', commanders: [C2] }))).json, { state: 'relay', reason: 'unreachable' });
    assert.deepStrictEqual((await post(s.http, '/v1/lookup', lookupBody(id))).json, { result: 'denied' }, 'the revoked commander');
    assert.deepStrictEqual((await post(s.http, '/v1/lookup', lookupBody(id, { cmd: 'commander2' }))).json, { result: 'not_registered' }, 'the newly listed commander');
    // An ID that has never been in the direct state: the seq of a failed registration is not kept as a tombstone (otherwise the table could be flooded to evict the seqs of other Probes)
    assert.deepStrictEqual((await post(s.http, '/v1/register', registerBody(2, { seq: 5, port: 2000, extIp: '127.0.0.1' }))).json, { state: 'relay', reason: 'unreachable' });
    assert.deepStrictEqual((await post(s.http, '/v1/lookup', lookupBody(fixture(2).id))).json, { result: 'denied' });
    assert.deepStrictEqual((await post(s.http, '/v1/register', registerBody(2, { seq: 3, port: 2000, extIp: '127.0.0.1' }))).json, { state: 'relay', reason: 'unreachable' }, 'no stored seq for it');
    await s.server.stop();
  });

  await test('lookup replay: the same signature with s flipped to n - s is still a replay; unlisted callers are not recorded', async () => {
    const s = await start({}, { testPrivateSource: true, reach: okReach() });
    assert.strictEqual((await post(s.http, '/v1/register', registerBody(1, { seq: 1, port: 1000, extIp: '127.0.0.1' }))).json.state, 'direct');
    const id = fixture(1).id;
    const body = lookupBody(id);
    const sig = Buffer.from(body.sig as string, 'base64');
    const n = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
    const sv = BigInt('0x' + sig.subarray(32).toString('hex'));
    const flipped = Buffer.concat([sig.subarray(0, 32), Buffer.from((n - sv).toString(16).padStart(64, '0'), 'hex')]).toString('base64');
    assert.strictEqual((await post(s.http, '/v1/lookup', body)).json.result, 'addr');
    assert.deepStrictEqual((await post(s.http, '/v1/lookup', { ...body, sig: flipped })).json, { result: 'denied' });
    assert.ok(s.logs.some((l) => l.includes('"e":"lookup_refused"') && l.includes('"reason":"replay"')));
    // Requests from an unlisted peer (commander2) are not recorded: sending the same request twice gives not_listed both times (not replay)
    const other = lookupBody(id, { cmd: 'commander2' });
    await post(s.http, '/v1/lookup', other);
    await post(s.http, '/v1/lookup', other);
    const refused = s.server.takeCounters().refused.filter((x) => x.event === 'lookup_refused');
    assert.strictEqual(refused.find((x) => x.reason === 'replay')?.n, 1, 'only the flipped signature was a replay');
    assert.strictEqual(refused.find((x) => x.reason === 'not_listed')?.n, 2);
    await s.server.stop();
  });

  await test('lookup records: one probe cannot fill the replay records for everyone; a full table refuses only probes that hold many records', async () => {
    const s = await start({ lookupRecordsPerProbe: 3, lookupRecordsFloor: 1, maxTrackedIps: 1, requestsPerMinutePerIp: 1000 }, { testPrivateSource: true, reach: okReach() });
    for (const [n, port] of [[1, 1000], [2, 1001], [3, 1002]] as const) {
      assert.strictEqual((await post(s.http, '/v1/register', registerBody(n, { seq: 1, port, extIp: '127.0.0.1' }))).json.state, 'direct');
    }
    const [p1, p2, p3] = [fixture(1).id, fixture(2).id, fixture(3).id];
    for (let i = 0; i < 3; i += 1) assert.strictEqual((await post(s.http, '/v1/lookup', lookupBody(p1))).json.result, 'addr', 'probe 1 within its quota');
    const over = await post(s.http, '/v1/lookup', lookupBody(p1));
    assert.strictEqual(over.status, 429, 'probe 1 over its own quota');
    assert.ok(s.logs.some((l) => l.includes('"reason":"probe_lookup_rate"')));
    // Global capacity (maxTrackedIps × 5 = 5): once probe 2 brings it to 5 records, probe 2, which holds records, gets 503, while probe 3, which holds none, gets through
    for (let i = 0; i < 2; i += 1) assert.strictEqual((await post(s.http, '/v1/lookup', lookupBody(p2))).json.result, 'addr');
    assert.strictEqual((await post(s.http, '/v1/lookup', lookupBody(p2))).status, 503, 'a full table refuses a probe holding records');
    assert.strictEqual((await post(s.http, '/v1/lookup', lookupBody(p3))).json.result, 'addr', 'a probe below the floor still gets its answer');
    await s.server.stop();
  });

  await test('HTTP: concurrent POSTs are limited per IP (a stalled body cannot hold every slot); refused upgrades carry X-Helix-Reason', async () => {
    const s = await start({ maxHttpInflightPerIp: 2, maxConnections: 1 }, { testPrivateSource: true, reach: okReach() });
    const port = Number(new URL(s.http).port);
    const stalled: net.Socket[] = [];
    for (let i = 0; i < 2; i++) {
      const sock = net.connect(port, '127.0.0.1');
      await new Promise<void>((r) => sock.once('connect', () => r()));
      sock.on('error', () => undefined);
      sock.write('POST /v1/lookup HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{');
      stalled.push(sock);
    }
    await sleep(100);
    assert.deepStrictEqual(await post(s.http, '/v1/lookup', lookupBody(fixture(1).id)), { status: 429, json: { error: 'rate_limited' } });
    assert.ok(s.logs.some((l) => l.includes('"reason":"http_inflight_ip"')));
    for (const sock of stalled) sock.destroy();
    await sleep(100);
    assert.strictEqual((await post(s.http, '/v1/lookup', lookupBody(fixture(1).id))).status, 200, 'the slots are released');
    // An upgrade beyond the total connection limit gets a 503 that carries a reason code
    const p = await fakeProbe(s.url, 1);
    const raw = net.connect(port, '127.0.0.1');
    await new Promise<void>((r) => raw.once('connect', () => r()));
    raw.write('GET /v1/probe HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n');
    let text = '';
    raw.on('data', (d: Buffer) => (text += d.toString('latin1')));
    await new Promise<void>((r) => raw.once('close', () => r()));
    assert.ok(text.startsWith('HTTP/1.1 503'), text);
    assert.ok(/\r\nX-Helix-Reason: relay_connections_full\r\n/.test(text), text);
    p.ws.close();
    await s.server.stop();
  });

  finish();
}

void main();
