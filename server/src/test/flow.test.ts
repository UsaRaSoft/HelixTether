// flow.test.ts - signed connect, session kinds and per-kind limits, flow control (credit, token bucket, pausing reads),
// the time limit, grace periods and interval of persistent connections, and the peaks in stats with limit_reached / limit_near
import assert from 'assert';
import crypto from 'crypto';
import net from 'net';
import { WebSocket } from 'ws';
import { CLOSE } from '../relay';
import { ByteQueue, CreditLedger, TokenBucket } from '../flow';
import { connectText, pairKeyHash } from '../sign';
import { SERVER_NAME, closed, connectCommander, fakeProbe, finish, fixture, nextJson, opened, sleep, stageRef, start, test, waitFor } from './helpers';
import type { FakeProbe } from './helpers';

const C1 = fixture('commander1').id;
const C2 = fixture('commander2').id;
const KB = 1024;
const MB = 1024 * 1024;
const rawSocket = (w: WebSocket): net.Socket => (w as unknown as { _socket: net.Socket })._socket;
const codeOf = (re: string) => (e: unknown): boolean => (e as { code?: string }).code === re;

/** The open message a fake Probe received for a session (the latest one) */
function lastOpen(p: FakeProbe): { session: number; kind: string; window: number } {
  const m = [...p.messages].reverse().find((x) => x.type === 'open');
  if (!m) throw new Error('no open');
  return m as unknown as { session: number; kind: string; window: number };
}

/** Sends data from Probe to Commander within the granted credit (in 64 KB pieces) */
function sendWithCredit(p: FakeProbe, session: number, window: number, data: Buffer): { done: Promise<void>; maxInflight: () => number } {
  let credit = window;
  let sent = 0;
  let maxIn = 0;
  let resolveDone: () => void = () => undefined;
  const done = new Promise<void>((r) => (resolveDone = r));
  const prefix = Buffer.alloc(4);
  prefix.writeUInt32BE(session, 0);
  const pump = (): void => {
    while (credit > 0 && sent < data.length) {
      const n = Math.min(64 * KB, credit, data.length - sent);
      p.ws.send(Buffer.concat([prefix, data.subarray(sent, sent + n)]), { binary: true });
      sent += n;
      credit -= n;
      maxIn = Math.max(maxIn, window - credit);
    }
    if (sent >= data.length) resolveDone();
  };
  p.ws.on('message', (d, isBinary) => {
    if (isBinary) return;
    const m = JSON.parse(d.toString('utf8')) as { type: string; session?: number; bytes?: number };
    if (m.type === 'credit' && m.session === session) {
      credit += m.bytes as number;
      pump();
    }
  });
  pump();
  return { done, maxInflight: () => maxIn };
}

async function main(): Promise<void> {
  await test('flow units: the token bucket lends one frame and recovers at its rate; credit grants are batched but never starve the probe', async () => {
    let t = 0;
    const b = new TokenBucket(1000, 500, () => t);  // 1000 bytes per second, burst of 500
    assert.ok(b.ready());
    b.take(800);  // a single frame larger than the burst is still let through (borrowed)
    assert.ok(!b.ready());
    assert.strictEqual(b.waitMs(), 300);
    t = 300;
    assert.ok(b.ready());
    t = 10000;
    assert.strictEqual(b.available(), 500, 'capped at the burst');
    const l = new CreditLedger(128 * KB, 16 * KB);
    l.received(4 * KB);
    assert.strictEqual(l.grant(0, 0), 0, 'a small grant waits (the probe still has plenty of credit)');
    l.received(12 * KB);
    assert.strictEqual(l.grant(0, 0), 16 * KB, 'batched up to minGrant');
    l.received(100 * KB);
    assert.strictEqual(l.grant(90 * KB, 5 * KB), 0, 'still queued or buffered at the commander');
    l.received(14 * KB);  // inflight 114 KB > window - minGrant (112 KB): grant even a small amount
    assert.strictEqual(l.grant(100 * KB, 0), 14 * KB);
    assert.ok(l.overflowing(129 * KB) && !l.overflowing(128 * KB));

    // The queue: every byte in order, and few chunks however small the payloads are
    const q = new ByteQueue();
    const parts: Buffer[] = [];
    for (let i = 0; i < 20000; i++) parts.push(crypto.randomBytes(i % 50 === 0 ? 1 + (i * 7) % 9000 : 1 + (i % 5)));
    for (const x of parts) q.push(x);
    const all = Buffer.concat(parts);
    assert.strictEqual(q.bytes, all.length);
    assert.ok(q.length < all.length / 2048 + 2, `${q.length} chunks for ${all.length} bytes`);
    const out: Buffer[] = [];
    while (q.length > 0) out.push(q.shift());
    assert.ok(Buffer.concat(out).equals(all));
    assert.strictEqual(q.bytes, 0);
  });

  // ---- signed connect
  await test('signed connect: challenge → auth with the commander certificate; open carries the kind and the window', async () => {
    const s = await start();
    const p = await fakeProbe(s.url, 1, { commanders: [C1] });
    const c = await connectCommander(s.url, p.id, { kind: 'control' });
    assert.deepStrictEqual(lastOpen(p), { type: 'open', session: lastOpen(p).session, kind: 'control', window: 512 * KB } as never);
    const m = await connectCommander(s.url, p.id, { kind: 'media' });
    assert.strictEqual(lastOpen(p).kind, 'media');
    // Without kind, the session is control
    const ws = new WebSocket(`${s.url}/v1/connect`);
    await opened(ws);
    ws.send(JSON.stringify({ type: 'connect', probeId: p.id }));
    const ch = await nextJson(ws);
    assert.strictEqual(ch.type, 'challenge');
    const fx = fixture('commander1');
    ws.send(JSON.stringify({ type: 'auth', cert: fx.der.toString('base64'), sig: crypto.sign('sha256', Buffer.from(connectText(SERVER_NAME, ch.nonce as string, p.id, 'control')), { key: fx.key, dsaEncoding: 'ieee-p1363' }).toString('base64') }));
    assert.strictEqual((await nextJson(ws)).type, 'ready');
    assert.strictEqual(lastOpen(p).kind, 'control');
    assert.deepStrictEqual([s.server.stats().control, s.server.stats().media], [2, 1]);
    for (const w of [c, m, ws, p.ws]) w.close();
    await s.server.stop();
  });

  await test('signed connect: old clients (no auth), wrong signatures, unlisted commanders and unknown probes are refused; denied looks the same for all', async () => {
    const s = await start({ handshakeMs: 300 });
    const p = await fakeProbe(s.url, 1, { commanders: [C1] });
    stageRef.stage = 'old client';
    const old = new WebSocket(`${s.url}/v1/connect`);
    await opened(old);
    old.send(JSON.stringify({ type: 'connect', probeId: p.id }));
    assert.strictEqual((await nextJson(old)).type, 'challenge');
    assert.strictEqual(await closed(old), CLOSE.handshakeTimeout, 'no auth → cut at the handshake timeout');
    assert.ok(!p.messages.some((m) => m.type === 'open'), 'the probe got no open');
    stageRef.stage = 'wrong signatures';
    await assert.rejects(connectCommander(s.url, p.id, { signText: (n) => connectText(SERVER_NAME, n, p.id, 'media') }), codeOf('denied'));  // signature for a different kind
    await assert.rejects(connectCommander(s.url, p.id, { signText: (n) => connectText('evil.example', n, p.id, 'control') }), codeOf('denied'));
    await assert.rejects(connectCommander(s.url, p.id, { signText: (n) => connectText(SERVER_NAME, `${n}x`, p.id, 'control') }), codeOf('denied'));
    await assert.rejects(connectCommander(s.url, p.id, { signText: (n) => connectText(SERVER_NAME, n, fixture(2).id, 'control') }), codeOf('denied'));
    stageRef.stage = 'unlisted / unknown';
    await assert.rejects(connectCommander(s.url, p.id, { cmd: 'commander2' }), codeOf('denied'));
    await assert.rejects(connectCommander(s.url, fixture(2).id), codeOf('denied'));
    await assert.rejects(connectCommander(s.url, fixture(2).id, { cmd: 'commander2' }), codeOf('denied'));
    stageRef.stage = 'bad shapes';
    const bad = new WebSocket(`${s.url}/v1/connect`);
    await opened(bad);
    bad.send(JSON.stringify({ type: 'connect', probeId: p.id, kind: 'video' }));
    assert.strictEqual((await nextJson(bad)).code, 'bad_request');
    const bad2 = new WebSocket(`${s.url}/v1/connect`);
    await opened(bad2);
    bad2.send(JSON.stringify({ type: 'connect', probeId: p.id }));
    await nextJson(bad2);
    bad2.send(JSON.stringify({ type: 'auth' }));
    assert.strictEqual((await nextJson(bad2)).code, 'bad_request');
    stageRef.stage = 'the commanders message adds a commander';
    p.ws.send(JSON.stringify({ type: 'commanders', list: [C1, C2] }));
    await sleep(50);
    const c2 = await connectCommander(s.url, p.id, { cmd: 'commander2' });
    p.ws.send(JSON.stringify({ type: 'commanders', list: [C1] }));
    await sleep(50);
    await assert.rejects(connectCommander(s.url, p.id, { cmd: 'commander2' }), codeOf('denied'), 'removed from the list');
    assert.strictEqual(c2.readyState, WebSocket.OPEN, 'an open session is not cut by a list change');
    const refusedReasons = s.server.takeCounters().refused.filter((r) => r.event === 'connect_refused').map((r) => r.reason).sort();
    assert.deepStrictEqual(refusedReasons, ['bad_request', 'handshake_timeout', 'not_listed', 'signature', 'unknown_probe']);
    c2.close();
    p.ws.close();
    await s.server.stop();
  });

  await test('signed connect with a pairing key: valid while the probe\'s pairing lasts; wrong, cleared or expired keys are denied', async () => {
    const s = await start();
    const p = await fakeProbe(s.url, 1, { commanders: [] });
    const key = '11112222333344445555666677778888';
    await assert.rejects(connectCommander(s.url, p.id, { pairKey: key }), codeOf('denied'));
    p.ws.send(JSON.stringify({ type: 'pairing', keyHash: pairKeyHash(key), expiresIn: 1 }));
    await sleep(50);
    const c = await connectCommander(s.url, p.id, { pairKey: key });
    await assert.rejects(connectCommander(s.url, p.id, { pairKey: 'ffffffffffffffffffffffffffffffff' }), codeOf('denied'));
    await sleep(1100);
    await assert.rejects(connectCommander(s.url, p.id, { pairKey: key }), codeOf('denied'), 'expired');
    p.ws.send(JSON.stringify({ type: 'pairing', keyHash: pairKeyHash(key), expiresIn: 300 }));
    await sleep(50);
    const c2 = await connectCommander(s.url, p.id, { pairKey: key });
    p.ws.send(JSON.stringify({ type: 'pairing', keyHash: null }));
    await sleep(50);
    await assert.rejects(connectCommander(s.url, p.id, { pairKey: key }), codeOf('denied'), 'cleared');
    for (const w of [c, c2, p.ws]) w.close();
    await s.server.stop();
  });

  // ---- per-kind limits and reason codes
  await test('per-kind limits per probe: media 1 per probe, bulk 1 per commander (per IP with a pairing key); bulk per IP (default 2)', async () => {
    const s = await start({ maxBulkSessionsPerIp: 3 });
    const p = await fakeProbe(s.url, 1, { commanders: [C1, C2] });
    const key = '0123456789abcdef0123456789abcdef';
    p.ws.send(JSON.stringify({ type: 'pairing', keyHash: pairKeyHash(key), expiresIn: 300 }));
    await sleep(50);
    const m1 = await connectCommander(s.url, p.id, { kind: 'media' });
    await assert.rejects(connectCommander(s.url, p.id, { kind: 'media', cmd: 'commander2' }), codeOf('relay_media_full'));
    const b1 = await connectCommander(s.url, p.id, { kind: 'bulk' });
    await assert.rejects(connectCommander(s.url, p.id, { kind: 'bulk' }), codeOf('relay_bulk_full'));
    const b2 = await connectCommander(s.url, p.id, { kind: 'bulk', cmd: 'commander2' });
    const b3 = await connectCommander(s.url, p.id, { kind: 'bulk', pairKey: key });
    await assert.rejects(connectCommander(s.url, p.id, { kind: 'bulk', pairKey: key }), codeOf('relay_bulk_full'));
    assert.ok(s.logs.some((l) => l.includes('"reason":"max_media_per_probe"')));
    assert.ok(s.logs.some((l) => l.includes('"reason":"max_bulk_per_commander_probe"')));
    for (const w of [m1, b1, b2, b3, p.ws]) w.close();
    await s.server.stop();
    // Default per-IP limit for bulk (2)
    const t = await start();
    const q = await fakeProbe(t.url, 1, { commanders: [C1, C2] });
    const x1 = await connectCommander(t.url, q.id, { kind: 'bulk' });
    const x2 = await connectCommander(t.url, q.id, { kind: 'bulk', cmd: 'commander2' });
    q.ws.send(JSON.stringify({ type: 'pairing', keyHash: pairKeyHash(key), expiresIn: 300 }));
    await sleep(50);
    await assert.rejects(connectCommander(t.url, q.id, { kind: 'bulk', pairKey: key }), codeOf('relay_bulk_full'));
    assert.ok(t.logs.some((l) => l.includes('"reason":"max_bulk_sessions_per_ip"')));
    for (const w of [x1, x2, q.ws]) w.close();
    await t.server.stop();
  });

  await test('reason codes for the totals: relay_full, relay_full_ip, relay_sessions_full, relay_sessions_full_ip, relay_media_full, relay_bulk_full', async () => {
    let s = await start({ maxProbes: 1 });
    const p1 = await fakeProbe(s.url, 1);
    await assert.rejects(fakeProbe(s.url, 2), codeOf('relay_full'));
    assert.ok(s.logs.some((l) => l.includes('"e":"limit_reached"') && l.includes('"limit":"maxProbes"')));
    p1.ws.close();
    await s.server.stop();

    s = await start({ maxProbesPerIp: 1 });
    const q1 = await fakeProbe(s.url, 1);
    await assert.rejects(fakeProbe(s.url, 2), codeOf('relay_full_ip'));
    q1.ws.close();
    await s.server.stop();

    s = await start({ maxSessions: 1 });
    let a = await fakeProbe(s.url, 1);
    let b = await fakeProbe(s.url, 2);
    let w = await connectCommander(s.url, a.id);
    await assert.rejects(connectCommander(s.url, b.id), codeOf('relay_sessions_full'));
    for (const x of [w, a.ws, b.ws]) x.close();
    await s.server.stop();

    s = await start({ maxControlSessions: 1 });
    a = await fakeProbe(s.url, 1);
    b = await fakeProbe(s.url, 2);
    w = await connectCommander(s.url, a.id);
    await assert.rejects(connectCommander(s.url, b.id), codeOf('relay_sessions_full'));
    const mm = await connectCommander(s.url, b.id, { kind: 'media' });  // media is still available when control is full
    for (const x of [w, mm, a.ws, b.ws]) x.close();
    await s.server.stop();

    s = await start({ maxSessionsPerIp: 1 });
    a = await fakeProbe(s.url, 1);
    b = await fakeProbe(s.url, 2);
    w = await connectCommander(s.url, a.id);
    await assert.rejects(connectCommander(s.url, b.id, { kind: 'media' }), codeOf('relay_sessions_full_ip'));
    for (const x of [w, a.ws, b.ws]) x.close();
    await s.server.stop();

    s = await start({ maxControlSessionsPerIp: 1 });
    a = await fakeProbe(s.url, 1);
    b = await fakeProbe(s.url, 2);
    w = await connectCommander(s.url, a.id);
    await assert.rejects(connectCommander(s.url, b.id), codeOf('relay_sessions_full_ip'));
    for (const x of [w, a.ws, b.ws]) x.close();
    await s.server.stop();

    s = await start({ maxMediaSessions: 1, maxBulkSessions: 1 });
    a = await fakeProbe(s.url, 1);
    b = await fakeProbe(s.url, 2);
    const m1 = await connectCommander(s.url, a.id, { kind: 'media' });
    await assert.rejects(connectCommander(s.url, b.id, { kind: 'media' }), codeOf('relay_media_full'));
    const bb = await connectCommander(s.url, a.id, { kind: 'bulk' });
    await assert.rejects(connectCommander(s.url, b.id, { kind: 'bulk' }), codeOf('relay_bulk_full'));
    for (const x of [m1, bb, a.ws, b.ws]) x.close();
    await s.server.stop();
  });

  // ---- flow control
  await test('flow: a 10 MB message from the probe passes through a control session at the limited rate without being cut; the server queue stays within the window', async () => {
    const s = await start({ controlRateBytes: 2 * MB, controlBurstBytes: 256 * KB, windowBytes: 256 * KB });
    const p = await fakeProbe(s.url, 1, { echo: false });
    const c = await connectCommander(s.url, p.id);
    const open = lastOpen(p);
    assert.strictEqual(open.window, 256 * KB);
    const data = crypto.randomBytes(10 * MB);
    const chunks: Buffer[] = [];
    let got = 0;
    const all = new Promise<void>((resolve) => {
      c.on('message', (d, isBinary) => {
        if (!isBinary) return;
        chunks.push(d as Buffer);
        got += (d as Buffer).length;
        if (got >= data.length) resolve();
      });
    });
    let maxQueue = 0;
    const watch = setInterval(() => {
      for (const f of s.server.sessionFlow()) maxQueue = Math.max(maxQueue, f.queueBytes);
    }, 5);
    const t0 = Date.now();
    const sender = sendWithCredit(p, open.session, open.window, data);
    await all;
    clearInterval(watch);
    const ms = Date.now() - t0;
    assert.ok(Buffer.concat(chunks).equals(data), 'all bytes arrive intact');
    assert.ok(ms >= 3500, `rate limited (took ${ms} ms; 10 MB at 2 MB/s after a 256 KB burst is about 4.9 s)`);
    assert.ok(ms < 20000, `took ${ms} ms`);
    assert.ok(maxQueue <= 256 * KB, `queue ${maxQueue} stays within the window`);
    assert.ok(sender.maxInflight() <= 256 * KB);
    assert.strictEqual(c.readyState, WebSocket.OPEN, 'the session is not cut');
    assert.ok(!s.logs.some((l) => l.includes('slow_peer')));
    c.close();
    p.ws.close();
    await s.server.stop();
  });

  await test('flow: a 10 MB upload from the commander is delayed (its socket is paused), not cut', async () => {
    const s = await start({ controlRateBytes: 2 * MB, controlBurstBytes: 256 * KB });
    const p = await fakeProbe(s.url, 1, { echo: false });
    let got = 0;
    p.ws.on('message', (d, isBinary) => {
      if (isBinary) got += (d as Buffer).length - 4;
    });
    const c = await connectCommander(s.url, p.id);
    let sawPause = false;
    const watch = setInterval(() => {
      if (s.server.sessionFlow().some((f) => f.commanderPaused)) sawPause = true;
    }, 5);
    const t0 = Date.now();
    const data = crypto.randomBytes(10 * MB);
    for (let off = 0; off < data.length; off += 64 * KB) c.send(data.subarray(off, off + 64 * KB), { binary: true });
    await waitFor(() => got >= data.length, 25000, 'all bytes at the probe');
    clearInterval(watch);
    const ms = Date.now() - t0;
    assert.ok(ms >= 3500, `rate limited (took ${ms} ms)`);
    assert.ok(sawPause, 'the commander socket was paused');
    assert.strictEqual(c.readyState, WebSocket.OPEN);
    assert.strictEqual(s.server.stats().sessions, 1);
    c.close();
    p.ws.close();
    await s.server.stop();
  });

  await test('flow: while the commander socket is paused, missed pongs are not counted (the session survives many ping periods)', async () => {
    const s = await start({ pingMs: 100, controlRateBytes: 100 * KB, controlBurstBytes: 128 * KB });
    const p = await fakeProbe(s.url, 1, { echo: false });
    let got = 0;
    p.ws.on('message', (d, isBinary) => {
      if (isBinary) got += (d as Buffer).length - 4;
    });
    const c = await connectCommander(s.url, p.id);
    const data = crypto.randomBytes(400 * KB);
    for (let off = 0; off < data.length; off += 64 * KB) c.send(data.subarray(off, off + 64 * KB), { binary: true });
    await waitFor(() => got >= data.length, 15000, 'all bytes at the probe');
    assert.strictEqual(c.readyState, WebSocket.OPEN);
    assert.ok(!s.logs.some((l) => l.includes('ping_timeout')), 'no ping_timeout while paused (about 25 ping periods)');
    await sleep(400);
    assert.strictEqual(c.readyState, WebSocket.OPEN, 'pings work again after the pause');
    c.close();
    p.ws.close();
    await s.server.stop();
  });

  await test('flow: slow_peer only when the commander makes no progress for slowPeerMs', async () => {
    const s = await start({ slowPeerMs: 500, peerBufferedBytes: 64 * KB, controlRateBytes: 50 * MB, controlBurstBytes: 4 * MB, closeMs: 300 });
    const p = await fakeProbe(s.url, 1, { echo: false });
    const c = await connectCommander(s.url, p.id);
    rawSocket(c).pause();  // a Commander that does not read
    const open = lastOpen(p);
    sendWithCredit(p, open.session, open.window, crypto.randomBytes(64 * MB));
    stageRef.stage = 'waiting for slow_peer';
    await waitFor(() => s.logs.some((l) => l.includes('"e":"session_end"') && l.includes('"reason":"slow_peer"')), 15000, 'slow_peer');
    await waitFor(() => p.messages.some((m) => m.type === 'close' && m.session === open.session), 5000, 'the probe is told');
    rawSocket(c).resume();
    c.terminate();
    p.ws.close();
    await s.server.stop();
  });

  await test('flow: a commander that reads slowly but steadily is not cut with slow_peer', async () => {
    const s = await start({ slowPeerMs: 500, peerBufferedBytes: 64 * KB, controlRateBytes: 50 * MB, controlBurstBytes: 4 * MB, closeMs: 300 });
    const p = await fakeProbe(s.url, 1, { echo: false });
    const c = await connectCommander(s.url, p.id);
    let got = 0;
    c.on('message', (d, isBinary) => {
      if (isBinary) got += (d as Buffer).length;
    });
    const socket = rawSocket(c);
    const slow = setInterval(() => {
      socket.resume();
      setImmediate(() => socket.pause());
    }, 10);
    const open = lastOpen(p);
    sendWithCredit(p, open.session, open.window, crypto.randomBytes(256 * MB));
    await sleep(3000);  // six times slowPeerMs, always with data waiting
    clearInterval(slow);
    assert.ok(got > 0 && got < 256 * MB, `still under way (${got} bytes)`);
    assert.ok(!s.logs.some((l) => l.includes('"reason":"slow_peer"')), 'not cut');
    assert.strictEqual(s.server.stats().sessions, 1);
    c.terminate();
    p.ws.terminate();
    await s.server.stop();
  });

  await test('flow: tiny frames cannot pile up in either direction; they all arrive once the peer reads', async () => {
    const s = await start({ controlRateBytes: 50 * MB, controlBurstBytes: 4 * MB, windowBytes: 128 * KB });
    const p = await fakeProbe(s.url, 1, { echo: false });
    const c = await connectCommander(s.url, p.id);
    let atCommander = 0;
    c.on('message', (d, isBinary) => {
      if (isBinary) atCommander += (d as Buffer).length;
    });
    const paused = (): boolean => s.logs.some((l) => l.includes('"e":"probe_paused"'));

    // Probe → Commander: the Commander does not read, and the Probe ignores its credit (128 KB). Go on until the buffers of the system are full too
    rawSocket(c).pause();
    const size = 10;
    const frame = Buffer.alloc(4 + size, 1);
    frame.writeUInt32BE(lastOpen(p).session, 0);
    let sent = 0;
    const deadline = Date.now() + 30000;
    while (!paused() && Date.now() < deadline) {
      for (let i = 0; i < 5000; i++) p.ws.send(frame, { binary: true });
      sent += 5000 * size;
      await sleep(5);
    }
    assert.ok(paused(), 'the probe is paused');
    await sleep(300);
    const f = s.server.sessionFlow()[0];
    assert.ok(f.queueBytes > 128 * KB && f.queueFrames < f.queueBytes / 2048 + 2, `queued: ${f.queueBytes} bytes in ${f.queueFrames} chunks`);
    assert.ok(f.toCommander < 260 * KB, `waiting for the commander: ${f.toCommander}`);
    rawSocket(c).resume();
    await waitFor(() => atCommander === sent, 20000, 'everything at the commander');
    await waitFor(() => s.server.sessionFlow()[0].toCommander === 0, 5000, 'nothing is counted once it is written');

    // Commander → Probe: the Probe does not read
    let atProbe = 0;
    p.ws.on('message', (d, isBinary) => {
      if (isBinary) atProbe += (d as Buffer).length - 4;
    });
    rawSocket(p.ws).pause();
    let up = 0;
    while (!s.server.sessionFlow()[0].commanderPaused && Date.now() < deadline + 30000) {
      for (let i = 0; i < 5000; i++) c.send(Buffer.alloc(size), { binary: true });
      up += 5000 * size;
      await sleep(5);
    }
    assert.ok(s.server.sessionFlow()[0].commanderPaused, 'the commander is paused');
    await sleep(300);
    // 512 frames reach the limit of 256 KB. One read from the network (64 KB) can still bring 4096 frames of 16 bytes after reading was paused
    const waiting = s.server.sessionFlow()[0].toProbeFrames;
    assert.ok(waiting <= 512 + 2 * 4096, `waiting for the probe: ${waiting} frames`);
    rawSocket(p.ws).resume();
    await waitFor(() => atProbe === up, 20000, 'everything at the probe');
    c.close();
    p.ws.close();
    await s.server.stop();
  });

  await test('flow: small frames for a commander that does not read do not hold up another session of the same probe', async () => {
    const s = await start({ controlRateBytes: 50 * MB, controlBurstBytes: 4 * MB, mediaRateBytes: 50 * MB, mediaBurstBytes: 4 * MB });
    const p = await fakeProbe(s.url, 1, { echo: false });
    const media = await connectCommander(s.url, p.id, { kind: 'media' });
    const open = lastOpen(p);
    rawSocket(media).pause();
    const control = await connectCommander(s.url, p.id);
    const other = lastOpen(p);
    p.ws.on('message', (d, isBinary) => {
      if (isBinary && (d as Buffer).readUInt32BE(0) === other.session) p.ws.send(d as Buffer, { binary: true });
    });
    // The whole credit in frames of 200 bytes
    const frame = Buffer.alloc(204, 1);
    frame.writeUInt32BE(open.session, 0);
    for (let sent = 0; sent + 200 <= open.window; sent += 200) p.ws.send(frame, { binary: true });
    for (let i = 0; i < 20; i++) {
      const t0 = Date.now();
      const reply = new Promise((r) => control.once('message', r));
      control.send(Buffer.from('ping'), { binary: true });
      await reply;
      assert.ok(Date.now() - t0 < 2000, `round trip ${Date.now() - t0} ms`);
      await sleep(20);
    }
    assert.ok(!s.logs.some((l) => l.includes('"e":"probe_paused"')), 'a probe that respects its credit is not paused');
    media.terminate();
    control.close();
    p.ws.close();
    await s.server.stop();
  });

  await test('flow: answers and credit for a probe that does not read them do not pile up', async () => {
    const s = await start({ controlRateBytes: 200 * MB, controlBurstBytes: 4 * MB, windowBytes: 128 * KB, peerBufferedBytes: 64 * KB });
    const p = await fakeProbe(s.url, 1, { echo: false });
    const c = await connectCommander(s.url, p.id);
    let got = 0;
    c.on('message', (d, isBinary) => {
      if (isBinary) got += (d as Buffer).length;
    });
    const open = lastOpen(p);
    const toProbe = (): number => s.server.sessionFlow()[0].toProbe;
    // The Probe does not read. Fill the buffers of the system first, so that everything further has to wait in the server
    rawSocket(p.ws).pause();
    const deadline = Date.now() + 30000;
    let before = 0;
    while (before <= 64 * KB && Date.now() < deadline) {
      for (let i = 0; i < 16; i++) c.send(Buffer.alloc(16 * KB), { binary: true });
      await sleep(100);  // long enough for the system to take what it can
      before = toProbe();
    }
    assert.ok(before > 64 * KB, 'the buffers are full');
    // Malformed messages, each of which asks for an answer. The binary frame at the end shows that all of them were processed
    const mark = Buffer.alloc(5, 1);
    mark.writeUInt32BE(open.session, 0);
    for (let i = 0; i < 20000; i++) p.ws.send('x');
    p.ws.send(mark, { binary: true });
    await waitFor(() => got === 1, 30000, 'the messages are processed');
    assert.ok(toProbe() < before + 4 * KB, `answers waiting: ${toProbe() - before}`);
    // Data that the Commander reads right away, sent without waiting for credit: the server would return credit all the time
    const data = Buffer.alloc(4 + 16 * KB, 1);
    data.writeUInt32BE(open.session, 0);
    let peak = 0;
    for (let i = 0; i < 100; i++) {
      for (let k = 0; k < 20; k++) p.ws.send(data, { binary: true });
      await waitFor(() => got === 1 + (i + 1) * 20 * 16 * KB, 10000, 'the data arrives');
      peak = Math.max(peak, toProbe());
    }
    assert.ok(peak <= Math.max(before, 128 * KB) + 4 * KB, `waiting for the probe: ${peak}`);
    c.terminate();
    p.ws.terminate();
    await s.server.stop();
  });

  await test('flow: one session after another cannot pile up data for a probe that does not read', async () => {
    // A paused Commander connection does not notice that the peer is gone, so its session ends with slow_peer. The watch of the Probe itself does not run here (it follows pingMs)
    const s = await start({ controlRateBytes: 50 * MB, controlBurstBytes: 4 * MB, connectsPerMinutePerIp: 1000, slowPeerMs: 100 });
    const p = await fakeProbe(s.url, 1, { echo: false });
    const first = await connectCommander(s.url, p.id);
    let id = lastOpen(p).session;
    first.close();
    await waitFor(() => s.server.stats().sessions === 0);
    rawSocket(p.ws).pause();
    // The Probe cannot see open, but the numbers are easy to guess: it accepts the next one again and again
    const accept = setInterval(() => p.ws.send(JSON.stringify({ type: 'accepted', session: id + 1 })), 10);
    let most = 0;
    let refused = '';
    const deadline = Date.now() + 25000;
    while (!refused && Date.now() < deadline) {
      let c;
      try {
        c = await connectCommander(s.url, p.id);
      } catch (e) {
        refused = String((e as { code?: string }).code);
        break;
      }
      id++;
      // The first sessions fill the buffers of the system. After that, every session gets at least one read (64 KB) through before it is paused
      const t0 = Date.now();
      while (s.server.stats().sessions > 0 && Date.now() - t0 < 5000) {
        if (c.bufferedAmount < MB) for (let i = 0; i < 64; i++) c.send(Buffer.alloc(16 * KB), { binary: true });
        most = Math.max(most, s.server.sessionFlow()[0].toProbe);
        await sleep(5);
      }
      c.terminate();
      await waitFor(() => s.server.stats().sessions === 0);
    }
    clearInterval(accept);
    assert.equal(refused, 'relay_sessions_full_probe');
    assert.ok(s.logs.some((l) => l.includes('"reason":"probe_backlog"')), 'the reason is in the log');
    assert.ok(most > 256 * KB && most < 2 * MB, `waiting for the probe: ${most}`);
    // Once the Probe has read what was waiting, it takes new sessions again
    rawSocket(p.ws).resume();
    let again: Awaited<ReturnType<typeof connectCommander>> | null = null;
    while (!again && Date.now() < deadline + 5000) {
      again = await connectCommander(s.url, p.id).catch(() => null);
      if (!again) await sleep(50);
    }
    assert.ok(again, 'a new session after the backlog is gone');
    again.close();
    p.ws.close();
    await s.server.stop();
  });

  await test('flow: a probe that never reads is cut even if it keeps sending pongs; one that reads now and then is not', async () => {
    for (const reads of [true, false]) {
      const s = await start({ controlRateBytes: 50 * MB, controlBurstBytes: 4 * MB, pingMs: 100, slowPeerMs: 1500, maxMissedPings: 5 });
      const p = await fakeProbe(s.url, 1, { echo: false });
      const c = await connectCommander(s.url, p.id);
      rawSocket(p.ws).pause();
      const pong = setInterval(() => p.ws.readyState === p.ws.OPEN && p.ws.pong(), 50);
      while (!s.server.sessionFlow()[0].commanderPaused) {
        for (let i = 0; i < 64; i++) c.send(Buffer.alloc(16 * KB), { binary: true });
        await sleep(5);
      }
      c.terminate();  // nobody else watches the Probe now
      const stuck = (): boolean => s.logs.some((l) => l.includes('"e":"probe_stuck"'));
      if (reads) {
        // New data keeps coming, so the amount waiting does not shrink much, but the Probe is reading
        const feeder = await (async () => {
          rawSocket(p.ws).resume();
          return connectCommander(s.url, p.id);
        })();
        rawSocket(p.ws).pause();
        const feed = setInterval(() => {
          for (let i = 0; i < 64 && feeder.bufferedAmount < 4 * MB; i++) feeder.send(Buffer.alloc(16 * KB), { binary: true });
        }, 2);
        await waitFor(() => s.server.sessionFlow()[0].commanderPaused, 10000, 'data waits for the probe');
        // A short read every 800 ms (well within slowPeerMs). In between, data is waiting again
        for (let i = 0; i < 8; i++) {
          rawSocket(p.ws).resume();
          await sleep(5);
          rawSocket(p.ws).pause();
          await sleep(800);
          assert.ok(s.server.sessionFlow()[0].toProbe > 256 * KB, 'data waits for the probe');
        }
        clearInterval(feed);
        assert.ok(!stuck(), 'not cut while it reads');
        assert.equal(s.server.stats().probes, 1);
        feeder.terminate();
      } else {
        await waitFor(stuck, 8000, 'probe_stuck');
        await waitFor(() => s.server.stats().probes === 0, 2000, 'the probe is gone');
      }
      clearInterval(pong);
      p.ws.terminate();
      await s.server.stop();
    }
  });

  await test('flow: a probe that ignores credit is paused (TCP backpressure), not cut; everything still arrives', async () => {
    const s = await start({ controlRateBytes: 1 * MB, controlBurstBytes: 128 * KB, windowBytes: 128 * KB });
    const p = await fakeProbe(s.url, 1, { echo: false });
    const c = await connectCommander(s.url, p.id);
    let got = 0;
    c.on('message', (d, isBinary) => {
      if (isBinary) got += (d as Buffer).length;
    });
    const open = lastOpen(p);
    const prefix = Buffer.alloc(4);
    prefix.writeUInt32BE(open.session, 0);
    const total = 2 * MB;
    for (let off = 0; off < total; off += 64 * KB) p.ws.send(Buffer.concat([prefix, crypto.randomBytes(64 * KB)]), { binary: true });
    await waitFor(() => got >= total, 20000, 'all bytes at the commander');
    assert.ok(s.logs.some((l) => l.includes('"e":"probe_paused"')), 'the probe was paused');
    assert.strictEqual(c.readyState, WebSocket.OPEN);
    c.close();
    p.ws.close();
    await s.server.stop();
  });

  // ---- time limit of persistent connections
  await test('time limit: time_limit notice, new sessions refused, media cut at once (grace 0), control after its grace, then the probe is closed and the interval applies to the id and the IP', async () => {
    const s = await start({ pingMs: 100, probeTimeLimitMs: 400, graceControlMs: 700, graceMediaMs: 0, graceBulkMs: 700, probeIntervalMs: 1000 });
    const p = await fakeProbe(s.url, 1, { commanders: [C1, C2] });
    const c = await connectCommander(s.url, p.id);
    const m = await connectCommander(s.url, p.id, { kind: 'media' });
    const mMsgs: Array<Record<string, unknown>> = [];
    m.on('message', (d, isBinary) => {
      if (!isBinary) mMsgs.push(JSON.parse(d.toString('utf8')) as Record<string, unknown>);
    });
    const cClosed = closed(c);
    const mClosed = closed(m);
    const pClosed = closed(p.ws);
    stageRef.stage = 'time_limit notice';
    await waitFor(() => p.messages.some((x) => x.type === 'time_limit'), 3000, 'time_limit');
    const tl = p.messages.find((x) => x.type === 'time_limit') as Record<string, unknown>;
    assert.deepStrictEqual(tl, { type: 'time_limit', graceMs: 700, retryAfter: 2 });
    const tLimit = Date.now();
    stageRef.stage = 'media cut';
    assert.strictEqual(await mClosed, CLOSE.timeLimit);
    assert.ok(mMsgs.some((x) => x.code === 'relay_time_limit'), 'the commander gets the reason code');
    stageRef.stage = 'new session refused';
    await assert.rejects(connectCommander(s.url, p.id, { cmd: 'commander2' }), (e: unknown) => (e as { code?: string; reply?: { retryAfter?: number } }).code === 'relay_time_limit' && typeof (e as { reply?: { retryAfter?: number } }).reply?.retryAfter === 'number');
    assert.strictEqual(c.readyState, WebSocket.OPEN, 'control keeps working during its grace');
    stageRef.stage = 'control cut after the grace';
    assert.strictEqual(await cClosed, CLOSE.timeLimit);
    assert.ok(Date.now() - tLimit >= 500, `control grace (${Date.now() - tLimit} ms)`);
    stageRef.stage = 'probe closed';
    assert.strictEqual(await pClosed, CLOSE.timeLimit);
    const last = p.messages.filter((x) => x.type === 'error').pop() as Record<string, unknown>;
    assert.deepStrictEqual(last, { type: 'error', code: 'relay_time_limit', retryAfter: 1 });
    stageRef.stage = 'interval';
    await assert.rejects(fakeProbe(s.url, 1), (e: unknown) => (e as { code?: string }).code === 'relay_time_limit' && typeof (e as { reply: { retryAfter?: number } }).reply.retryAfter === 'number');
    await assert.rejects(fakeProbe(s.url, 2), codeOf('relay_time_limit'), 'another id from the same IP');
    await sleep(1100);
    const again = await fakeProbe(s.url, 1);
    assert.strictEqual(again.messages[0].type, 'registered', 'after the interval the probe can connect again');
    assert.ok(s.logs.some((l) => l.includes('"e":"probe_time_limit"')));
    again.ws.close();
    await s.server.stop();
  });

  await test('time limit: no sessions → closed right away; reconnecting does not restart the clock; disabled by default', async () => {
    const s = await start({ pingMs: 100, probeTimeLimitMs: 1500, probeIntervalMs: 200 });
    const t0 = Date.now();
    const p = await fakeProbe(s.url, 1);
    await sleep(700);
    const gone = closed(p.ws);
    p.ws.close();
    await gone;
    await sleep(50);
    const p2 = await fakeProbe(s.url, 1);
    const pClosed = closed(p2.ws);
    assert.strictEqual(await pClosed, CLOSE.timeLimit);
    const ms = Date.now() - t0;
    assert.ok(ms < 1950, `the clock is kept across a reconnect (${ms} ms; a restart would be about 2.25 s)`);
    await s.server.stop();
    // Disabled by default
    const d = await start({ pingMs: 100 });
    const q = await fakeProbe(d.url, 1);
    await sleep(400);
    assert.strictEqual(q.ws.readyState, WebSocket.OPEN);
    assert.ok(!q.messages.some((x) => x.type === 'time_limit'));
    q.ws.close();
    await d.server.stop();
  });

  await test('time limit: a probe that drops its own connection during the grace and reconnects is refused for the interval (the limit is not restarted)', async () => {
    const s = await start({ pingMs: 100, probeTimeLimitMs: 300, graceControlMs: 10_000, probeIntervalMs: 2000 });
    const p = await fakeProbe(s.url, 1);
    const c = await connectCommander(s.url, p.id);
    stageRef.stage = 'time_limit notice';
    await waitFor(() => p.messages.some((x) => x.type === 'time_limit'), 3000, 'time_limit');
    const cClosed = closed(c);
    const gone = closed(p.ws);
    p.ws.close();  // the Probe itself disconnects during the grace period
    await gone;
    await cClosed;
    stageRef.stage = 'reconnect during the interval';
    await assert.rejects(fakeProbe(s.url, 1), (e: unknown) => (e as { code?: string }).code === 'relay_time_limit' && (e as { reply: { retryAfter?: number } }).reply.retryAfter === 2);
    await s.server.stop();
  });

  await test('time limit: with an interval shorter than 10 minutes, the probe gets a full new period after the interval (no loop)', async () => {
    const s = await start({ pingMs: 100, probeTimeLimitMs: 600, probeIntervalMs: 300 });
    const p = await fakeProbe(s.url, 1);
    stageRef.stage = 'closed by the limit';
    assert.strictEqual(await closed(p.ws), CLOSE.timeLimit);
    await sleep(400);
    stageRef.stage = 'reconnect after the interval';
    const t0 = Date.now();
    const p2 = await fakeProbe(s.url, 1);
    const c2 = closed(p2.ws);
    await sleep(400);
    assert.strictEqual(p2.ws.readyState, WebSocket.OPEN, 'still connected well within the new period');
    assert.strictEqual(await c2, CLOSE.timeLimit);
    const ms = Date.now() - t0;
    assert.ok(ms >= 550, `a full new period (${ms} ms)`);
    await s.server.stop();
  });

  // ---- peaks in stats, limit_reached and limit_near
  await test('stats: per-interval peaks and caps; limit_near at 80 % and limit_reached are logged once per limit per interval', async () => {
    const s = await start({ maxSessions: 4, maxSessionsPerIpPerProbe: 10, maxSessionsPerProbe: 10 });
    const p = await fakeProbe(s.url, 1, { commanders: [C1, C2] });
    const ws: WebSocket[] = [];
    ws.push(await connectCommander(s.url, p.id));
    ws.push(await connectCommander(s.url, p.id));
    ws.push(await connectCommander(s.url, p.id, { kind: 'media' }));
    ws.push(await connectCommander(s.url, p.id, { kind: 'bulk' }));
    await assert.rejects(connectCommander(s.url, p.id), codeOf('relay_sessions_full'));
    await assert.rejects(connectCommander(s.url, p.id, { cmd: 'commander2' }), codeOf('relay_sessions_full'));
    const near = s.logs.filter((l) => l.includes('"e":"limit_near"') && l.includes('"limit":"maxSessions"'));
    const reached = s.logs.filter((l) => l.includes('"e":"limit_reached"') && l.includes('"limit":"maxSessions"'));
    assert.strictEqual(near.length, 1, 'limit_near once');
    assert.strictEqual(reached.length, 1, 'limit_reached once (the second refusal is counted, not logged)');
    const r = JSON.parse(reached[0]) as Record<string, unknown>;
    assert.deepStrictEqual([r.value, r.current], [4, 4]);
    assert.ok(!reached[0].includes('127.0.0.1') && !reached[0].includes(p.id.slice(0, 12)), 'no address or id in limit events');
    for (const w of ws) w.close();
    await waitFor(() => s.server.stats().sessions === 0);
    const c = s.server.takeCounters();
    assert.ok(c.peaks.connections >= 6, `connections ${c.peaks.connections} (the probe, 4 sessions and the refused connect while it handshakes)`);
    assert.deepStrictEqual({ ...c.peaks, connections: 0 }, { probes: 1, sessions: 4, control: 2, media: 1, bulk: 1, connections: 0, registry: 0 });
    assert.deepStrictEqual(c.caps, { probes: 200, sessions: 4, control: 64, media: 8, bulk: 8, connections: 1000, registry: 2000 });
    assert.strictEqual(c.refused.find((x) => x.reason === 'max_sessions')?.n, 2);
    const c2 = s.server.takeCounters();
    assert.deepStrictEqual(c2.peaks, { probes: 1, sessions: 0, control: 0, media: 0, bulk: 0, connections: 1, registry: 0 }, 'the next interval starts from the current numbers');
    p.ws.close();
    await s.server.stop();
  });

  finish();
}

void main();
