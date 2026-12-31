// relay.test.ts - unit tests of the relay server. Fake Probes and Commanders are set up with ws and talk over real WebSockets.
// Direct registration and lookup are in direct.test.ts; kinds, flow control and time limits in flow.test.ts; the golden signature vectors in sign.test.ts.
import assert from 'assert';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { WebSocket } from 'ws';
import type { ClientOptions } from 'ws';
import net from 'net';
import { RelayServer, CLOSE, DEFAULT_LIMITS } from '../relay';
import { relayText } from '../sign';
import { FIX, closed, fakeProbe, finish, fixture as fx, nextJson, nextMessage, opened, sleep, stageRef, start, test, connectCommander as connectSigned } from './helpers';

const fixture = (n: number): { der: Buffer; key: crypto.KeyObject; id: string } => fx(n);
const signText = (nonce: string, name = 'relay.test'): Buffer => Buffer.from(relayText(name, nonce), 'utf8');
/** Connects to probeId with a signature (commander1, which is on the fake Probe's default list) */
const connectCommander = (url: string, probeId: string, headers?: Record<string, string>, ws?: ClientOptions): Promise<WebSocket> => connectSigned(url, probeId, { headers, ws });

async function main(): Promise<void> {
  await test('health endpoint answers', async () => {
    const s = await start();
    const res = await fetch(`${s.url.replace('ws:', 'http:')}/health`);
    const j = (await res.json()) as Record<string, unknown>;
    assert.deepStrictEqual(j, { ok: true });
    assert.strictEqual((await fetch(`${s.url.replace('ws:', 'http:')}/nothing`)).status, 404);
    await s.server.stop();
  });

  await test('Origin header on upgrade is rejected with 403', async () => {
    const s = await start();
    await assert.rejects(
      new Promise((_, rej) => {
        const w = new WebSocket(`${s.url}/v1/connect`, { headers: { Origin: 'https://evil.example' } });
        w.on('error', rej);
        w.on('open', () => rej(new Error('should not open')));
      }),
      /403/,
    );
    await s.server.stop();
  });

  await test('IPv6 /64 bucketing enforces maxProbesPerIp across addresses in same /64', async () => {
    const s = await start({ maxProbesPerIp: 1 }, { trustProxy: true });
    const p1 = await new Promise<WebSocket>((res, rej) => {
      const w = new WebSocket(`${s.url}/v1/probe`, { headers: { 'X-Forwarded-For': '2001:db8:0:1::10' } });
      const f = fixture(1);
      w.on('message', (d) => {
        const m = JSON.parse(d.toString()) as { type: string; nonce?: string };
        if (m.type === 'challenge' && m.nonce) {
          const sig = crypto.sign('sha256', signText(m.nonce), { key: f.key, dsaEncoding: 'ieee-p1363' });
          w.send(JSON.stringify({ type: 'register', cert: f.der.toString('base64'), sig: sig.toString('base64') }));
        } else if (m.type === 'registered') {
          res(w);
        } else {
          rej(new Error(JSON.stringify(m)));
        }
      });
      w.on('error', rej);
    });
    await assert.rejects(
      new Promise((_, rej) => {
        const w = new WebSocket(`${s.url}/v1/probe`, { headers: { 'X-Forwarded-For': '2001:db8:0:1::20' } });
        const f = fixture(2);
        w.on('message', (d) => {
          const m = JSON.parse(d.toString()) as { type: string; nonce?: string; code?: string };
          if (m.type === 'challenge' && m.nonce) {
            const sig = crypto.sign('sha256', signText(m.nonce), { key: f.key, dsaEncoding: 'ieee-p1363' });
            w.send(JSON.stringify({ type: 'register', cert: f.der.toString('base64'), sig: sig.toString('base64') }));
          } else if (m.type === 'error') {
            rej(new Error(m.code));
          }
        });
        w.on('error', rej);
      }),
      /relay_full_ip/,
    );
    p1.close();
    await s.server.stop();
  });

  await test('a probe registers; its id is SHA-256 of its certificate', async () => {
    const s = await start();
    const p = await fakeProbe(s.url, 1);
    assert.strictEqual(p.messages[0].probeId, fixture(1).id);
    assert.strictEqual(s.server.stats().probes, 1);
    p.ws.close();
    await sleep(50);
    assert.strictEqual(s.server.stats().probes, 0, 'the registration disappears with the connection');
    await s.server.stop();
  });

  await test('registration is bound to the server name: a signature for another server (or the old v1 format) is refused', async () => {
    const s = await start();
    await assert.rejects(fakeProbe(s.url, 1, { signName: 'evil.example.org' }), /auth_failed/);
    await assert.rejects(fakeProbe(s.url, 1, { signName: 'relay.test:8443' }), /auth_failed/);
    await assert.rejects(fakeProbe(s.url, 1, { sign: 'v1' }), /auth_failed/);
    const ok = await fakeProbe(s.url, 1);
    assert.strictEqual(ok.messages[0].type, 'registered');
    ok.ws.close();
    await s.server.stop();
  });

  await test('serverName is required and must be normalized', async () => {
    for (const bad of ['', 'Relay.Test', 'wss://relay.test', 'a b', 'relay.test/']) {
      assert.throws(() => new RelayServer({ port: 0, serverName: bad }), /serverName/, bad);
    }
  });

  await test('registration is refused for a bad signature (another key), and for a bad certificate', async () => {
    const s = await start();
    await assert.rejects(fakeProbe(s.url, 1, { sign: 'wrongKey' }), /auth_failed/);
    const ws = new WebSocket(`${s.url}/v1/probe`);
    const first = nextJson(ws);
    await opened(ws);
    await first;
    ws.send(JSON.stringify({ type: 'register', cert: Buffer.alloc(200, 1).toString('base64'), sig: Buffer.alloc(64, 1).toString('base64') }));
    const m = await nextJson(ws);
    assert.strictEqual(m.code, 'bad_cert');
    assert.strictEqual(s.server.stats().probes, 0);
    await s.server.stop();
  });

  await test('an optional shared secret restricts registration', async () => {
    const s = await start({}, { secret: 'custom-server-secret' });
    await assert.rejects(fakeProbe(s.url, 1), /auth_failed/);
    await assert.rejects(fakeProbe(s.url, 1, { secret: 'wrong' }), /auth_failed/);
    const p = await fakeProbe(s.url, 1, { secret: 'custom-server-secret' });
    assert.strictEqual(p.messages[0].type, 'registered');
    p.ws.close();
    await s.server.stop();
  });

  await test('a commander connecting to an offline (unknown) probe gets denied (the same answer as an unlisted commander)', async () => {
    const s = await start();
    await assert.rejects(connectCommander(s.url, fixture(1).id), /denied/);
    await s.server.stop();
  });

  await test('bytes are relayed both ways unchanged (including a 60 KB frame and one at the frame limit); sessions are isolated', async () => {
    const s = await start();
    const p = await fakeProbe(s.url, 1);
    const c1 = await connectCommander(s.url, p.id);
    const c2 = await connectCommander(s.url, p.id);
    c1.send(Buffer.from('hello-1'), { binary: true });
    c2.send(Buffer.from('hello-2'), { binary: true });
    const r1 = await nextMessage(c1);
    const r2 = await nextMessage(c2);
    assert.strictEqual(r1.data.toString(), 'echo:hello-1');
    assert.strictEqual(r2.data.toString(), 'echo:hello-2');
    // Real senders use 64 KB pieces. Exactly at the limit: Commander → Probe adds 4 bytes, and the fake Probe's reply adds 4 + 'echo:' (5), so send limit - 9
    for (const size of [60 * 1024, DEFAULT_LIMITS.maxFrameBytes - 9]) {
      const big = crypto.randomBytes(size);
      c1.send(big, { binary: true });
      const rb = await nextMessage(c1);
      assert.ok(Buffer.from(rb.data as Buffer).subarray(5).equals(big), `a ${size}-byte frame is intact`);
    }
    c1.close();
    c2.close();
    p.ws.close();
    await s.server.stop();
  });

  await test('the server never logs the relayed bytes', async () => {
    const s = await start();
    const p = await fakeProbe(s.url, 1);
    const c = await connectCommander(s.url, p.id);
    c.send(Buffer.from('SECRET-PAYLOAD-123'), { binary: true });
    await nextMessage(c);
    c.close();
    await sleep(50);
    const all = s.logs.join('\n');
    assert.ok(all.includes('session_open') && all.includes('session_end'), 'events are logged');
    assert.ok(!all.includes('SECRET-PAYLOAD'), 'but never the payload');
    p.ws.close();
    await s.server.stop();
  });

  await test('a rejecting probe is reported to the commander', async () => {
    const s = await start();
    const p = await fakeProbe(s.url, 1, { accept: false });
    await assert.rejects(connectCommander(s.url, p.id), /rejected/);
    assert.strictEqual(s.server.stats().sessions, 0);
    p.ws.close();
    await s.server.stop();
  });

  await test('a probe that does not answer open times out; commander gets probe_timeout', async () => {
    const s = await start({ acceptMs: 200 });
    const p = await fakeProbe(s.url, 1);
    p.ws.removeAllListeners('message');  // do not answer open
    await assert.rejects(connectCommander(s.url, p.id), /probe_timeout/);
    p.ws.close();
    await s.server.stop();
  });

  await test('when the probe goes away the commander is closed; when the commander closes the probe is told', async () => {
    const s = await start();
    const p = await fakeProbe(s.url, 1);
    const c = await connectCommander(s.url, p.id);
    const cc = closed(c);
    p.ws.close();
    assert.strictEqual(await cc, CLOSE.probeOffline);
    const p2 = await fakeProbe(s.url, 1);
    const c2 = await connectCommander(s.url, p2.id);
    c2.close();
    await sleep(100);
    assert.ok(p2.messages.some((m) => m.type === 'close'), 'the probe gets a close for the session');
    assert.strictEqual(s.server.stats().sessions, 0);
    p2.ws.close();
    await s.server.stop();
  });

  await test('a probe reconnecting with the same certificate replaces the old connection', async () => {
    const s = await start();
    const p1 = await fakeProbe(s.url, 1);
    const old = closed(p1.ws);
    const p2 = await fakeProbe(s.url, 1);
    assert.strictEqual(await old, CLOSE.replaced);
    assert.strictEqual(s.server.stats().probes, 1);
    const c = await connectCommander(s.url, p2.id);
    c.send(Buffer.from('x'), { binary: true });
    assert.strictEqual((await nextMessage(c)).data.toString(), 'echo:x');
    c.close();
    p2.ws.close();
    await s.server.stop();
  });

  await test('silent connections are cut at the handshake timeout', async () => {
    const s = await start({ handshakeMs: 200 });
    const a = new WebSocket(`${s.url}/v1/connect`);
    await opened(a);
    assert.strictEqual(await closed(a), CLOSE.handshakeTimeout);
    const b = new WebSocket(`${s.url}/v1/probe`);
    await opened(b);
    assert.strictEqual(await closed(b), CLOSE.handshakeTimeout);
    await s.server.stop();
  });

  await test('malformed connect requests are refused', async () => {
    const s = await start();
    const ws = new WebSocket(`${s.url}/v1/connect`);
    await opened(ws);
    ws.send(JSON.stringify({ type: 'connect', probeId: 'not-a-hex-id' }));
    assert.strictEqual((await nextJson(ws)).code, 'bad_request');
    assert.strictEqual(await closed(ws), CLOSE.badRequest);
    const w2 = new WebSocket(`${s.url}/v1/connect`);
    await opened(w2);
    w2.send(Buffer.from('binary first'), { binary: true });
    assert.strictEqual(await closed(w2), CLOSE.badRequest);
    await assert.rejects(new Promise((_, rej) => { const w3 = new WebSocket(`${s.url}/v1/other`); w3.on('error', rej); }), /404/);
    await s.server.stop();
  });

  await test('limits: connects per minute, sessions per probe, connections per IP, probes per IP', async () => {
    stageRef.stage = 'connects per minute: setup';
    const s = await start({ connectsPerMinutePerIp: 2, maxSessionsPerProbe: 1 });
    const p = await fakeProbe(s.url, 1);
    const c = await connectCommander(s.url, p.id);
    stageRef.stage = 'connects per minute: 2nd connect (relay_sessions_full_probe)';
    await assert.rejects(connectCommander(s.url, p.id), /relay_sessions_full_probe/);  // 2nd (within the limit of 2 per minute; refused by the session limit)
    stageRef.stage = 'connects per minute: 3rd connect (rate_limited)';
    await assert.rejects(connectCommander(s.url, p.id), /rate_limited/);  // 3rd (refused by the per-minute limit)
    c.close();
    p.ws.close();
    stageRef.stage = 'connects per minute: stop';
    await s.server.stop();

    stageRef.stage = 'connections per IP: open 2';
    const s2 = await start({ maxConnPerIp: 2 });
    const a = new WebSocket(`${s2.url}/v1/connect`);
    const b = new WebSocket(`${s2.url}/v1/connect`);
    await opened(a);
    await opened(b);
    stageRef.stage = 'connections per IP: 3rd (429)';
    await assert.rejects(new Promise((_, rej) => { const w = new WebSocket(`${s2.url}/v1/connect`); w.on('error', rej); w.on('open', () => rej(new Error('opened'))); }), /429/);
    a.close();
    b.close();
    stageRef.stage = 'connections per IP: stop';
    await s2.server.stop();

    stageRef.stage = 'probes per IP: register';
    const s3 = await start({ maxProbesPerIp: 1 });
    const p1 = await fakeProbe(s3.url, 1);
    stageRef.stage = 'probes per IP: 2nd probe (relay_full_ip)';
    await assert.rejects(fakeProbe(s3.url, 2), /relay_full_ip/);
    p1.ws.close();
    stageRef.stage = 'probes per IP: stop';
    await s3.server.stop();
  });

  await test('behind a proxy, the client IP is the LAST X-Forwarded-For entry from loopback; a spoofed first entry is ignored', async () => {
    const s = await start({ maxConnPerIp: 1 }, { trustProxy: true });
    const a = new WebSocket(`${s.url}/v1/connect`, { headers: { 'X-Forwarded-For': 'spoofed-1, 203.0.113.5' } });
    await opened(a);
    // Changing only the leading value does not help: with the same last element it counts as the same IP and is refused
    await assert.rejects(new Promise((_, rej) => { const w = new WebSocket(`${s.url}/v1/connect`, { headers: { 'X-Forwarded-For': 'spoofed-2, 203.0.113.5' } }); w.on('error', rej); w.on('open', () => rej(new Error('opened'))); }), /429/);
    // A different IP gets through
    const b = new WebSocket(`${s.url}/v1/connect`, { headers: { 'X-Forwarded-For': '198.51.100.7' } });
    await opened(b);
    a.close();
    b.close();
    await s.server.stop();
    // When the proxy is not trusted, the header is ignored
    const s2 = await start({ maxConnPerIp: 1 }, { trustProxy: false });
    const x = new WebSocket(`${s2.url}/v1/connect`, { headers: { 'X-Forwarded-For': '1.1.1.1' } });
    await opened(x);
    await assert.rejects(new Promise((_, rej) => { const w = new WebSocket(`${s2.url}/v1/connect`, { headers: { 'X-Forwarded-For': '2.2.2.2' } }); w.on('error', rej); w.on('open', () => rej(new Error('opened'))); }), /429/);
    x.close();
    await s2.server.stop();
  });

  await test('a session over its byte limit is ended', async () => {
    const s = await start({ sessionMaxBytes: 1000 });
    const p = await fakeProbe(s.url, 1);
    const c = await connectCommander(s.url, p.id);
    const end = closed(c);
    c.send(crypto.randomBytes(600), { binary: true });
    await nextMessage(c).catch(() => undefined);
    c.send(crypto.randomBytes(600), { binary: true });
    assert.strictEqual(await end, CLOSE.limits);
    p.ws.close();
    await s.server.stop();
  });

  await test('a probe that stops answering pings is dropped; a normal one stays', async () => {
    const s = await start({ pingMs: 100 });
    const good = await fakeProbe(s.url, 1);
    const bad = await fakeProbe(s.url, 2, { ws: { autoPong: false } });
    const badClosed = closed(bad.ws);
    await badClosed;
    await sleep(100);
    assert.strictEqual(s.server.stats().probes, 1);
    assert.strictEqual(good.ws.readyState, WebSocket.OPEN);
    good.ws.close();
    await s.server.stop();
  });

  // ---- Hardening: malformed registrations, dead peers, re-registration, rate records, shutdown

  /** Tries to register with an arbitrary certificate (DER) and signature. Returns the first reply (JSON) or the close code */
  async function rawRegister(url: string, cert: Buffer | string, sig: Buffer | string, extra: Record<string, unknown> = {}): Promise<{ reply?: Record<string, unknown>; closeCode?: number }> {
    const ws = new WebSocket(`${url}/v1/probe`);
    const first = nextJson(ws);
    await opened(ws);
    await first;
    const code = closed(ws);
    const reply = new Promise<Record<string, unknown> | undefined>((resolve) => {
      ws.once('message', (d) => resolve(JSON.parse(d.toString()) as Record<string, unknown>));
      ws.once('close', () => resolve(undefined));
    });
    ws.send(JSON.stringify({ type: 'register', cert: typeof cert === 'string' ? cert : cert.toString('base64'), sig: typeof sig === 'string' ? sig : sig.toString('base64'), ...extra }));
    const r = await reply;
    return { reply: r, closeCode: await code };
  }
  function pemFixture(name: string): { der: Buffer; key: crypto.KeyObject } {
    const cert = new crypto.X509Certificate(fs.readFileSync(path.join(FIX, `${name}.cert.pem`)));
    return { der: cert.raw, key: crypto.createPrivateKey(fs.readFileSync(path.join(FIX, `${name}.key.pem`))) };
  }
  const health = async (url: string): Promise<boolean> => (await fetch(`${url.replace('ws:', 'http:')}/health`)).status === 200;

  await test('a non-ECDSA-P-256 certificate (Ed25519 / RSA / P-384) is refused as bad_cert, and the server stays alive', async () => {
    const s = await start();
    for (const name of ['ed25519', 'rsa', 'p384']) {
      const fx = pemFixture(name);
      const r = await rawRegister(s.url, fx.der, crypto.randomBytes(64));
      assert.strictEqual(r.reply?.code, 'bad_cert', `${name}: ${JSON.stringify(r.reply)}`);
    }
    assert.ok(await health(s.url), 'the server is still up');
    const p = await fakeProbe(s.url, 1);  // a valid Probe can still register afterwards
    assert.strictEqual(p.messages[0].type, 'registered');
    p.ws.close();
    await s.server.stop();
  });

  await test('a DER with trailing bytes, or a PEM, is refused (the id must be the SHA-256 of the canonical DER)', async () => {
    const s = await start();
    const fx = fixture(1);
    const nonceSig = (nonce: string): Buffer => crypto.sign('sha256', signText(nonce), { key: fx.key, dsaEncoding: 'ieee-p1363' });
    for (const variant of ['trailing', 'pem']) {
      const ws = new WebSocket(`${s.url}/v1/probe`);
      const first = nextJson(ws);
      await opened(ws);
      const challenge = await first;
      const cert = variant === 'trailing' ? Buffer.concat([fx.der, Buffer.from('garbage')]) : fs.readFileSync(path.join(FIX, 'probe1.cert.pem'));
      const reply = nextJson(ws).catch(() => ({ code: 'closed' }));
      ws.send(JSON.stringify({ type: 'register', cert: cert.toString('base64'), sig: nonceSig(challenge.nonce as string).toString('base64') }));
      assert.strictEqual(((await reply) as { code: string }).code, 'bad_cert', variant);
    }
    assert.strictEqual(s.server.stats().probes, 0);
    await s.server.stop();
  });

  await test('wrong types / oversized fields in register are refused as bad_request (no crash)', async () => {
    const s = await start();
    const ws = new WebSocket(`${s.url}/v1/probe`);
    const first = nextJson(ws);
    await opened(ws);
    await first;
    const reply = nextJson(ws);
    ws.send(JSON.stringify({ type: 'register', cert: 12345, sig: { a: 1 } }));
    assert.strictEqual((await reply).code, 'bad_request');
    assert.ok(await health(s.url));
    const big = await rawRegister(s.url, 'A'.repeat(7000), 'A'.repeat(88));
    assert.strictEqual(big.reply?.code, 'bad_request');
    await s.server.stop();
  });

  await test('register failures close with 4001 (bad request / cert), 4002 (auth) or 4003 (limits), and are logged', async () => {
    const s = await start({ maxProbesPerIp: 1 });
    const bad = await rawRegister(s.url, Buffer.alloc(200, 1), crypto.randomBytes(64));
    assert.strictEqual(bad.closeCode, CLOSE.badRequest);
    const fx = fixture(1);
    const wrongSig = await rawRegister(s.url, fx.der, crypto.randomBytes(64));
    assert.strictEqual(wrongSig.reply?.code, 'auth_failed');
    assert.strictEqual(wrongSig.closeCode, CLOSE.authFailed);
    const p = await fakeProbe(s.url, 1);
    const fx2 = fixture(2);
    const ws2 = new WebSocket(`${s.url}/v1/probe`);
    const f2 = nextJson(ws2);
    await opened(ws2);
    const ch = await f2;
    const sig2 = crypto.sign('sha256', signText(ch.nonce as string), { key: fx2.key, dsaEncoding: 'ieee-p1363' });
    const cc = closed(ws2);
    ws2.send(JSON.stringify({ type: 'register', cert: fx2.der.toString('base64'), sig: sig2.toString('base64') }));
    assert.strictEqual(await cc, CLOSE.limits);
    const all = s.logs.join('\n');
    assert.ok(all.includes('"reason":"non_canonical_der"') || all.includes('"reason":"bad_cert"') || all.includes('"reason":"bad_size"'), 'bad cert refusal is logged');
    assert.ok(all.includes('"reason":"max_probes_per_ip"'), 'limits refusal is logged');
    p.ws.close();
    await s.server.stop();
  });

  await test('messages pipelined after a failed handshake are dropped (one authentication attempt per connection)', async () => {
    const s = await start();
    const fx = fixture(1);
    const ws = new WebSocket(`${s.url}/v1/probe`);
    const first = nextJson(ws);
    await opened(ws);
    const challenge = await first;
    const sig = crypto.sign('sha256', signText(challenge.nonce as string), { key: fx.key, dsaEncoding: 'ieee-p1363' });
    const good = JSON.stringify({ type: 'register', cert: fx.der.toString('base64'), sig: sig.toString('base64') });
    ws.send('not json');  // the 1st message is invalid
    ws.send(good);  // the 2nd is valid, but is not accepted
    await closed(ws);
    assert.strictEqual(s.server.stats().probes, 0);
    await s.server.stop();
  });

  await test('a commander that stops answering pings is cut, and its session ends (not kept until the time limit)', async () => {
    const s = await start({ pingMs: 100 });
    const p = await fakeProbe(s.url, 1);
    const c = await connectCommander(s.url, p.id, undefined, { autoPong: false });
    assert.strictEqual(s.server.stats().sessions, 1);
    await closed(c);
    await sleep(50);
    assert.strictEqual(s.server.stats().sessions, 0);
    assert.ok(s.logs.join('\n').includes('ping_timeout'));
    p.ws.close();
    await s.server.stop();
  });

  await test('re-registration ends the old probe\'s sessions at once and keeps the per-IP count right', async () => {
    const s = await start({ maxProbesPerIp: 2 });
    const p1 = await fakeProbe(s.url, 1);
    const c = await connectCommander(s.url, p1.id);
    const cClosed = closed(c);
    const p2 = await fakeProbe(s.url, 1);  // the same Probe reconnects
    assert.strictEqual(await cClosed, CLOSE.probeOffline);
    assert.strictEqual(s.server.stats().sessions, 0);
    assert.strictEqual(s.server.stats().probes, 1);
    // However often it reconnects from the same IP, it does not use up the quota (a second, different Probe can still register)
    for (let i = 0; i < 4; i++) {
      const again = await fakeProbe(s.url, 1);
      again.ws.removeAllListeners('message');
    }
    const other = await fakeProbe(s.url, 2);
    assert.strictEqual(other.messages[0].type, 'registered');
    p1.ws.close();
    p2.ws.close();
    other.ws.close();
    await s.server.stop();
  });

  await test('a commander frame that would exceed the frame limit once the 4-byte session id is added ends the session', async () => {
    const s = await start({ maxFrameBytes: 4000 });
    const p = await fakeProbe(s.url, 1);
    const c = await connectCommander(s.url, p.id);
    const end = closed(c);
    c.send(crypto.randomBytes(3997), { binary: true });  // 3997 + 4 > 4000
    assert.strictEqual(await end, CLOSE.limits);
    const c2 = await connectCommander(s.url, p.id);
    c2.send(crypto.randomBytes(3990), { binary: true });  // 3990 + 4 <= 4000: passes (the Probe's reply comes back with 'echo:' added)
    const r = await nextMessage(c2);
    assert.strictEqual((r.data as Buffer).length, 3990 + 5);
    c2.close();
    p.ws.close();
    await s.server.stop();
  });

  await test('rate records are pruned and bounded; upgrade attempts per minute are limited', async () => {
    const s = await start({ pingMs: 50, rateWindowMs: 100, upgradesPerMinutePerIp: 3, maxTrackedIps: 5 }, { trustProxy: true });
    const url = s.url;
    // The first 3 get through, the 4th gets 429
    for (let i = 0; i < 3; i++) {
      const w = new WebSocket(`${url}/v1/connect`, { headers: { 'X-Forwarded-For': '203.0.113.10' } });
      await opened(w);
      w.close();
    }
    await assert.rejects(new Promise((_, rej) => { const w = new WebSocket(`${url}/v1/connect`, { headers: { 'X-Forwarded-For': '203.0.113.10' } }); w.on('error', rej); w.on('open', () => rej(new Error('opened'))); }), /429/);
    // Even with requests from many IPs, the records do not exceed the limit
    for (let i = 0; i < 20; i++) {
      const w = new WebSocket(`${url}/v1/connect`, { headers: { 'X-Forwarded-For': `198.51.100.${i + 1}` } });
      await opened(w);
      w.close();
    }
    assert.ok(s.server.trackedIps() <= 5 + 5, `tracked ${s.server.trackedIps()}`);
    await sleep(300);  // once the window has passed, they are pruned on the ping cycle
    assert.strictEqual(s.server.trackedIps(), 0);
    await s.server.stop();
  });

  await test('stop() finishes promptly even with an idle HTTP keep-alive connection', async () => {
    const s = await start();
    const http = await import('http');
    const agent = new http.Agent({ keepAlive: true });
    await new Promise<void>((resolve, reject) => {
      http.get(`${s.url.replace('ws:', 'http:')}/health`, { agent }, (res) => {
        res.resume();
        res.on('end', resolve);
      }).on('error', reject);
    });
    const t0 = Date.now();
    await s.server.stop();
    assert.ok(Date.now() - t0 < 3000, `stop took ${Date.now() - t0} ms`);
    agent.destroy();
  });

  await test('/health accepts a query string; an X-Forwarded-For that is not an IP is not trusted', async () => {
    const s = await start({ maxConnPerIp: 1 }, { trustProxy: true });
    assert.strictEqual((await fetch(`${s.url.replace('ws:', 'http:')}/health?x=1`)).status, 200);
    const a = new WebSocket(`${s.url}/v1/connect`, { headers: { 'X-Forwarded-For': 'not-an-ip' } });
    await opened(a);
    // An invalid value is counted as 127.0.0.1 (the actual peer) → whether the value is the same or different, anything beyond 1 connection gets 429
    await assert.rejects(new Promise((_, rej) => { const w = new WebSocket(`${s.url}/v1/connect`, { headers: { 'X-Forwarded-For': 'another-junk' } }); w.on('error', rej); w.on('open', () => rej(new Error('opened'))); }), /429/);
    a.close();
    await s.server.stop();
  });

  await test('a probe\'s "rejected" after the session is ready is ignored; a probe-initiated close is not echoed back', async () => {
    const s = await start();
    const p = await fakeProbe(s.url, 1);
    const c = await connectCommander(s.url, p.id);
    p.ws.send(JSON.stringify({ type: 'rejected', session: (p.messages.find((m) => m.type === 'open') as { session: number }).session }));
    await sleep(100);
    assert.strictEqual(s.server.stats().sessions, 1, 'the ready session survives a late rejected');
    const before = p.messages.filter((m) => m.type === 'close').length;
    p.ws.send(JSON.stringify({ type: 'close', session: (p.messages.find((m) => m.type === 'open') as { session: number }).session }));
    await closed(c);
    await sleep(100);
    assert.strictEqual(p.messages.filter((m) => m.type === 'close').length, before, 'no echo of close to the probe');
    p.ws.close();
    await s.server.stop();
  });

  // ---- Frame limit, unresponsive peers, handshake timeout, missed pongs, connection cap, idle sessions

  /** The client's underlying socket. Pausing it stops the client from receiving (so it does not answer the server's close), while it can still send */
  const rawSocket = (w: WebSocket): net.Socket => (w as unknown as { _socket: net.Socket })._socket;

  await test('the default frame limit is small (real senders use 64 KB); an oversized frame before authentication is refused with 1009', async () => {
    assert.ok(DEFAULT_LIMITS.maxFrameBytes >= 64 * 1024 + 4 && DEFAULT_LIMITS.maxFrameBytes <= 256 * 1024, `maxFrameBytes ${DEFAULT_LIMITS.maxFrameBytes}`);
    const s = await start();
    const ws = new WebSocket(`${s.url}/v1/connect`);
    await opened(ws);
    const code = closed(ws);
    ws.send('x'.repeat(DEFAULT_LIMITS.maxFrameBytes + 1));
    assert.strictEqual(await code, 1009);
    await sleep(50);
    assert.strictEqual(s.server.stats().connections, 0);
    await s.server.stop();
  });

  await test('a message in too many fragments is refused with 1008, before authentication and in a session; a message in a few fragments passes', async () => {
    const s = await start();
    const early = new WebSocket(`${s.url}/v1/connect`);
    await opened(early);
    const earlyCode = closed(early);
    for (let i = 0; i < 17; i++) early.send('x', { fin: false });
    assert.strictEqual(await earlyCode, 1008);

    const p = await fakeProbe(s.url, 1);
    const c = await connectCommander(s.url, p.id);
    const reply = nextMessage(c);
    for (let i = 0; i < 16; i++) c.send(Buffer.from([i]), { binary: true, fin: i === 15 });
    assert.strictEqual(((await reply).data as Buffer).length, 16 + 5);  // the Probe's reply has 'echo:' added
    const end = closed(c);
    for (let i = 0; i < 17; i++) c.send(Buffer.from([i]), { binary: true, fin: false });
    assert.strictEqual(await end, 1008);
    await sleep(50);
    assert.strictEqual(s.server.stats().sessions, 0);
    p.ws.close();
    await s.server.stop();
  });

  await test('a frame that arrives in thousands of tiny network packets is cut before it is complete', async () => {
    const s = await start();
    const ws = new WebSocket(`${s.url}/v1/connect`);
    await opened(ws);
    const code = closed(ws);
    const socket = rawSocket(ws);
    socket.setNoDelay(true);
    const head = Buffer.alloc(14);
    head[0] = 0x82;
    head[1] = 0x80 | 127;
    head.writeBigUInt64BE(BigInt(128 * 1024), 2);
    socket.write(head);
    let written = 0;
    while (ws.readyState === WebSocket.OPEN && written < 100 * 1024) {  // never the whole frame
      socket.write(Buffer.alloc(8));
      written += 8;
      await new Promise((r) => setImmediate(r));
    }
    assert.strictEqual(await code, 1008);
    await s.server.stop();
  });

  await test('a full-size frame that arrives in small network packets passes', async () => {
    const s = await start();
    const p = await fakeProbe(s.url, 1);
    const c = await connectCommander(s.url, p.id);
    const reply = nextMessage(c);
    // One masked binary frame of 64 KB, written to the socket in pieces of 536 bytes (the smallest common segment size)
    const size = 64 * 1024;
    const head = Buffer.alloc(14);
    head[0] = 0x82;
    head[1] = 0x80 | 127;
    head.writeBigUInt64BE(BigInt(size), 2);  // the mask stays 0, so the payload is unchanged
    const frame = Buffer.concat([head, Buffer.alloc(size, 7)]);
    const socket = rawSocket(c);
    socket.setNoDelay(true);
    for (let i = 0; i < frame.length; i += 536) {
      socket.write(frame.subarray(i, i + 536));
      await new Promise((r) => setImmediate(r));
    }
    assert.strictEqual(((await reply).data as Buffer).length, size + 5);
    c.close();
    p.ws.close();
    await s.server.stop();
  });

  await test('a peer that does not answer the close is cut after closeMs (not kept for 30 s)', async () => {
    const s = await start({ handshakeMs: 100, closeMs: 200 });
    const ws = new WebSocket(`${s.url}/v1/connect`);
    await opened(ws);
    assert.strictEqual(s.server.stats().connections, 1);
    rawSocket(ws).pause();  // do not read the server's close (so it is not answered)
    stageRef.stage = 'waiting for the server to drop the socket';
    const t0 = Date.now();
    while (s.server.stats().connections !== 0 && Date.now() - t0 < 3000) await sleep(20);
    assert.strictEqual(s.server.stats().connections, 0, 'the server dropped the socket');
    assert.ok(Date.now() - t0 < 1500, `took ${Date.now() - t0} ms`);
    rawSocket(ws).resume();
    await closed(ws);
    await s.server.stop();
  });

  await test('a connect that arrives after the handshake timeout is not processed (no session, no open to the probe)', async () => {
    const s = await start({ handshakeMs: 100 });
    const p = await fakeProbe(s.url, 1);
    const c = new WebSocket(`${s.url}/v1/connect`);
    await opened(c);
    rawSocket(c).pause();  // do not read the close sent on timeout (stands in for a slow link)
    await sleep(200);
    c.send(JSON.stringify({ type: 'connect', probeId: p.id }));
    await sleep(150);
    assert.strictEqual(s.server.stats().sessions, 0);
    assert.ok(!p.messages.some((m) => m.type === 'open'), 'the probe got no open');
    assert.ok(!s.logs.join('\n').includes('session_open'), 'no session_open');
    rawSocket(c).resume();
    c.terminate();
    p.ws.close();
    await s.server.stop();
  });

  await test('a register that arrives after the handshake timeout does not replace the live probe', async () => {
    const s = await start({ handshakeMs: 100 });
    const live = await fakeProbe(s.url, 1);
    const fx = fixture(1);
    const ws = new WebSocket(`${s.url}/v1/probe`);
    const first = nextJson(ws);
    await opened(ws);
    const challenge = await first;
    rawSocket(ws).pause();
    await sleep(200);
    const sig = crypto.sign('sha256', signText(challenge.nonce as string), { key: fx.key, dsaEncoding: 'ieee-p1363' });
    ws.send(JSON.stringify({ type: 'register', cert: fx.der.toString('base64'), sig: sig.toString('base64') }));
    await sleep(150);
    assert.strictEqual(live.ws.readyState, WebSocket.OPEN, 'the live probe is not replaced');
    assert.strictEqual(s.server.stats().probes, 1);
    assert.ok(!s.logs.join('\n').includes('probe_replaced'), 'no probe_replaced');
    rawSocket(ws).resume();
    ws.terminate();
    live.ws.close();
    await s.server.stop();
  });

  await test('one missed pong does not cut the commander; it is cut only after consecutive misses', async () => {
    const s = await start({ pingMs: 100 });
    const p = await fakeProbe(s.url, 1);
    const c = await connectCommander(s.url, p.id, undefined, { autoPong: false });
    let pings = 0;
    c.on('ping', () => {
      pings++;
      if (pings >= 2) c.pong();  // miss only the first one (stands in for a ping delayed behind queued data)
    });
    await sleep(600);
    assert.ok(pings >= 3, `pings ${pings}`);
    assert.strictEqual(c.readyState, WebSocket.OPEN, 'still connected after one missed pong');
    assert.strictEqual(s.server.stats().sessions, 1);
    c.close();
    p.ws.close();
    await s.server.stop();
  });

  await test('the total number of connections is capped (503), and frees up when one closes', async () => {
    const s = await start({ maxConnections: 2, maxConnPerIp: 10 });
    const a = new WebSocket(`${s.url}/v1/connect`);
    const b = new WebSocket(`${s.url}/v1/connect`);
    await opened(a);
    await opened(b);
    await assert.rejects(new Promise((_, rej) => { const w = new WebSocket(`${s.url}/v1/connect`); w.on('error', rej); w.on('open', () => rej(new Error('opened'))); }), /503/);
    await assert.rejects(new Promise((_, rej) => { const w = new WebSocket(`${s.url}/v1/probe`); w.on('error', rej); w.on('open', () => rej(new Error('opened'))); }), /503/);
    assert.ok(s.logs.join('\n').includes('"reason":"max_connections"'), 'the refusal is logged');
    const ac = closed(a);
    a.close();
    await ac;
    await sleep(50);
    const d = new WebSocket(`${s.url}/v1/connect`);
    await opened(d);
    b.close();
    d.close();
    await s.server.stop();
  });

  await test('a ready session with no data in both directions is ended as ready_idle (4012); one that carries data both ways stays', async () => {
    assert.strictEqual(DEFAULT_LIMITS.readyIdleMs, 15000);
    const s = await start({ readyIdleMs: 200 });
    const p = await fakeProbe(s.url, 1);
    stageRef.stage = 'silent session';
    const silent = await connectCommander(s.url, p.id);
    assert.strictEqual(await closed(silent), CLOSE.idle, 'nothing was sent after ready');
    assert.ok(p.messages.some((m) => m.type === 'close'), 'the probe is told, so its slot is freed');
    stageRef.stage = 'one-way session (the probe never answers)';
    const mute = await fakeProbe(s.url, 2);
    mute.ws.removeAllListeners('message');
    mute.ws.on('message', (data, isBinary) => {
      if (isBinary) return;  // accept, but return no data
      const m = JSON.parse(data.toString('utf8')) as Record<string, unknown>;
      if (m.type === 'open') mute.ws.send(JSON.stringify({ type: 'accepted', session: m.session }));
    });
    const oneWay = await connectCommander(s.url, mute.id);
    oneWay.send(Buffer.from('hello'), { binary: true });
    assert.strictEqual(await closed(oneWay), CLOSE.idle, 'data in one direction only is not enough');
    stageRef.stage = 'active session';
    const active = await connectCommander(s.url, p.id);
    const echo = nextMessage(active);
    active.send(Buffer.from('hello'), { binary: true });
    assert.strictEqual((await echo).data.toString('utf8'), 'echo:hello');
    await sleep(500);
    assert.strictEqual(active.readyState, WebSocket.OPEN, 'a session that carried data both ways is kept, even if it then goes quiet');
    assert.strictEqual(s.server.stats().sessions, 1);
    const ends = s.logs.filter((l) => l.includes('"e":"session_end"') && l.includes('"reason":"ready_idle"'));
    assert.strictEqual(ends.length, 2, 'each idle close is logged with its own reason');
    const c = s.server.takeCounters();
    assert.deepStrictEqual(c.ended, [{ reason: 'ready_idle', n: 2 }]);
    assert.deepStrictEqual([c.connects, c.opened, c.ready, c.registered], [3, 3, 3, 2]);
    active.close();
    p.ws.close();
    mute.ws.close();
    await s.server.stop();

    stageRef.stage = 'disabled';
    const s2 = await start({ readyIdleMs: 0 });
    const p2 = await fakeProbe(s2.url, 1);
    const quiet = await connectCommander(s2.url, p2.id);
    await sleep(300);
    assert.strictEqual(quiet.readyState, WebSocket.OPEN, '0 disables the idle check');
    quiet.close();
    p2.ws.close();
    await s2.server.stop();
  });

  await test('control sessions from one source to one probe are capped (relay_sessions_full_probe); another source and another probe are not affected', async () => {
    assert.strictEqual(DEFAULT_LIMITS.maxSessionsPerIpPerProbe, 2);
    assert.ok(DEFAULT_LIMITS.maxSessionsPerIpPerProbe < DEFAULT_LIMITS.maxSessionsPerProbe, 'one source alone cannot fill a probe');
    const s = await start({ maxSessionsPerProbe: 4 }, { trustProxy: true });
    const p = await fakeProbe(s.url, 1);
    const other = await fakeProbe(s.url, 2);
    const from = (ip: string): Record<string, string> => ({ 'X-Forwarded-For': ip });
    const a1 = await connectCommander(s.url, p.id, from('203.0.113.5'));
    const a2 = await connectCommander(s.url, p.id, from('203.0.113.5'));
    stageRef.stage = '3rd from the same source';
    await assert.rejects(connectCommander(s.url, p.id, from('203.0.113.5')), /relay_sessions_full_probe/);
    assert.ok(s.logs.some((l) => l.includes('"e":"connect_refused"') && l.includes('"reason":"max_sessions_per_ip_probe"')), 'the log tells which limit was hit');
    stageRef.stage = 'same source, another probe';
    const a3 = await connectCommander(s.url, other.id, from('203.0.113.5'));
    stageRef.stage = 'another source, same probe';
    const b1 = await connectCommander(s.url, p.id, from('203.0.113.6'));
    const b2 = await connectCommander(s.url, p.id, from('203.0.113.6'));
    stageRef.stage = 'the probe is full (4)';
    await assert.rejects(connectCommander(s.url, p.id, from('203.0.113.7')), /relay_sessions_full_probe/);
    assert.ok(s.logs.some((l) => l.includes('"reason":"max_sessions_per_probe"')));
    stageRef.stage = 'IPv6: the same /64 is one source';
    const v1 = await connectCommander(s.url, other.id, from('2001:db8:0:1::10'));
    const v2 = await connectCommander(s.url, other.id, from('2001:db8:0:1::20'));
    await assert.rejects(connectCommander(s.url, other.id, from('2001:db8:0:1::30')), /relay_sessions_full_probe/);
    stageRef.stage = 'a slot frees up when a session ends';
    const gone = closed(a1);
    a1.close();
    await gone;
    await sleep(50);
    const a4 = await connectCommander(s.url, p.id, from('203.0.113.5'));
    for (const w of [a2, a3, a4, b1, b2, v1, v2, p.ws, other.ws]) w.close();
    await s.server.stop();
  });

  await test('counters for the stats line (requests, refusals by reason, session ends) are complete, reset when taken, and carry no addresses or ids', async () => {
    const s = await start({ handshakeMs: 150, connectsPerMinutePerIp: 4 });
    const p = await fakeProbe(s.url, 1);
    const unknown = 'ab'.repeat(32);
    stageRef.stage = 'unknown probe x3 (the log line is throttled, the counter is not)';
    for (let i = 0; i < 3; i++) await assert.rejects(connectCommander(s.url, unknown), /denied/);
    assert.strictEqual(s.logs.filter((l) => l.includes('"e":"connect_refused"') && l.includes('"reason":"unknown_probe"')).length, 1);
    stageRef.stage = 'session + rate limit';
    const c1 = await connectCommander(s.url, p.id);
    await assert.rejects(connectCommander(s.url, p.id), /rate_limited/);
    stageRef.stage = 'bad handshakes';
    const bad = new WebSocket(`${s.url}/v1/connect`);
    await opened(bad);
    bad.send('not json');
    assert.strictEqual(await closed(bad), CLOSE.badRequest);
    const badProbe = new WebSocket(`${s.url}/v1/probe`);
    await opened(badProbe);
    badProbe.send(JSON.stringify({ type: 'hello' }));
    assert.strictEqual(await closed(badProbe), CLOSE.badRequest);
    const silent = new WebSocket(`${s.url}/v1/connect`);
    assert.strictEqual(await closed(silent), CLOSE.handshakeTimeout);
    await assert.rejects(new Promise((_, rej) => { const w = new WebSocket(`${s.url}/v1/other`); w.on('error', rej); }), /404/);
    const done = closed(c1);
    c1.close();
    await done;
    await sleep(50);
    const c = s.server.takeCounters();
    const refused = (event: string, reason: string): number => c.refused.find((r) => r.event === event && r.reason === reason)?.n ?? 0;
    assert.strictEqual(c.upgrades, 10, 'every upgrade request is counted (1 probe + 5 connects + 3 bad handshakes + 1 unknown path)');
    assert.strictEqual(c.connects, 5);
    assert.deepStrictEqual([c.registered, c.opened, c.ready], [1, 1, 1]);
    assert.strictEqual(refused('connect_refused', 'unknown_probe'), 3);
    assert.strictEqual(refused('connect_refused', 'rate_limited'), 1);
    assert.strictEqual(refused('connect_refused', 'bad_request'), 1);
    assert.strictEqual(refused('connect_refused', 'handshake_timeout'), 1);
    assert.strictEqual(refused('register_refused', 'bad_request'), 1);
    assert.strictEqual(refused('reject', 'not_found'), 1);
    assert.deepStrictEqual(c.ended, [{ reason: 'commander_closed', n: 1 }]);
    const text = JSON.stringify(c);
    assert.ok(!text.includes('127.0.0.1') && !text.includes(p.id.slice(0, 12)) && !text.includes(unknown.slice(0, 12)), 'counters hold no address and no probe id');
    assert.ok(s.logs.some((l) => l.includes('"e":"connect_refused"') && l.includes('"reason":"handshake_timeout"')), 'a silent connection is logged');
    const again = s.server.takeCounters();
    assert.deepStrictEqual([again.upgrades, again.connects, again.registered, again.opened, again.ready, again.registers, again.direct, again.lookups, again.addrs, again.refused, again.ended], [0, 0, 0, 0, 0, 0, 0, 0, 0, [], []]);
    p.ws.close();
    await s.server.stop();
  });

  finish();
}

void main();
