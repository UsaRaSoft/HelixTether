// helpers.ts - shared helpers for the relay server tests (fake Probe and Commander, startup, waiting)
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { WebSocket } from 'ws';
import type { ClientOptions, RawData } from 'ws';
import { RelayServer } from '../relay';
import type { RelayLimits, RelayOptions, SessionKind } from '../relay';
import { connectText, lookupText, registerBodyHash, registerText, relayText } from '../sign';

let failed = 0;
/** Time limit for one test. A test that would wait forever is reported as FAIL instead of hanging the run */
const TEST_TIMEOUT_MS = 30_000;
/** Current stage (reported on a timeout to show where the test was waiting) */
export const stageRef = { stage: '' };
export async function test(name: string, fn: () => Promise<void>, timeoutMs = TEST_TIMEOUT_MS): Promise<void> {
  stageRef.stage = '';
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`timed out after ${timeoutMs} ms${stageRef.stage ? ` (stage: ${stageRef.stage})` : ''}`)), timeoutMs);
  });
  try {
    await Promise.race([fn(), timeout]);
    console.log(`ok   ${name}`);
  } catch (e) {
    failed++;
    console.log(`FAIL ${name}: ${e instanceof Error ? `${e.message.split('\n').join(' | ')} @ ${(e.stack ?? '').split('\n').find((l) => l.includes('test.js')) ?? ''}` : String(e)}`);
  } finally {
    clearTimeout(timer);
  }
}
export function finish(): void {
  console.log(failed === 0 ? 'ALL PASS' : `${failed} FAILED`);
  process.exit(failed === 0 ? 0 : 1);
}

export const FIX = path.join(__dirname, '..', '..', 'test', 'fixtures');
export interface Fixture {
  der: Buffer;
  key: crypto.KeyObject;
  id: string;
  certPem: Buffer;
  keyPem: Buffer;
}
/** Certificate fixtures for the tests (probe1, probe2, probe3, commander1 and commander2 are self-signed ECDSA P-256) */
export function fixture(name: string | number): Fixture {
  const n = typeof name === 'number' ? `probe${name}` : name;
  const certPem = fs.readFileSync(path.join(FIX, `${n}.cert.pem`));
  const keyPem = fs.readFileSync(path.join(FIX, `${n}.key.pem`));
  const cert = new crypto.X509Certificate(certPem);
  return { der: cert.raw, key: crypto.createPrivateKey(keyPem), id: crypto.createHash('sha256').update(cert.raw).digest('hex'), certPem, keyPem };
}
export const sign = (key: crypto.KeyObject, text: string): string => crypto.sign('sha256', Buffer.from(text, 'utf8'), { key, dsaEncoding: 'ieee-p1363' }).toString('base64');

export const SERVER_NAME = 'relay.test';

export interface Started {
  server: RelayServer;
  url: string;
  http: string;
  logs: string[];
}
// Ports that fetch refuses by specification ("bad ports" in WHATWG Fetch; those from 1024 up). On machines whose OS dynamic port range starts at 1024,
// a free port (port: 0) occasionally hits one of them, and only fetch fails with "fetch failed" (this is not a server defect)
const FETCH_BAD_PORTS: ReadonlySet<number> = new Set([1719, 1720, 1723, 2049, 3659, 4045, 4190, 5060, 5061, 6000, 6566, 6665, 6666, 6667, 6668, 6669, 6679, 6697, 10080]);

export async function start(limits: Partial<RelayLimits> = {}, extra: Partial<Omit<RelayOptions, 'limits' | 'port' | 'serverName'>> = {}): Promise<Started> {
  const logs: string[] = [];
  const create = (): RelayServer => new RelayServer({ port: 0, host: '127.0.0.1', serverName: SERVER_NAME, limits, log: (e, f) => logs.push(JSON.stringify({ e, ...f })), ...extra });
  let server = create();
  let port = await server.start();
  while (FETCH_BAD_PORTS.has(port)) {
    await server.stop();
    logs.length = 0;
    server = create();
    port = await server.start();
  }
  return { server, url: `ws://127.0.0.1:${port}`, http: `http://127.0.0.1:${port}`, logs };
}

export const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

export function nextMessage(ws: WebSocket): Promise<{ data: RawData; isBinary: boolean }> {
  return new Promise((resolve, reject) => {
    const onClose = (code: number): void => reject(Object.assign(new Error(`closed ${code}`), { code: `closed_${code}` }));
    ws.once('close', onClose);
    ws.once('message', (data, isBinary) => {
      ws.off('close', onClose);
      resolve({ data, isBinary });
    });
  });
}
export const nextJson = async (ws: WebSocket): Promise<Record<string, unknown>> => JSON.parse((await nextMessage(ws)).data.toString('utf8')) as Record<string, unknown>;
export function closed(ws: WebSocket): Promise<number> {
  return new Promise((resolve) => (ws.readyState === WebSocket.CLOSED ? resolve(-1) : ws.once('close', (code) => resolve(code))));
}
/** Waits for the connection to open. Resolves at once if it was already open before the wait started */
export function opened(ws: WebSocket): Promise<void> {
  if (ws.readyState === WebSocket.OPEN) return Promise.resolve();
  if (ws.readyState === WebSocket.CLOSING || ws.readyState === WebSocket.CLOSED) return Promise.reject(new Error('closed before open'));
  return new Promise((resolve, reject) => {
    ws.once('open', () => resolve());
    ws.once('error', reject);
  });
}
export async function waitFor(cond: () => boolean, ms = 5000, what = 'condition'): Promise<void> {
  const t0 = Date.now();
  while (!cond()) {
    if (Date.now() - t0 > ms) throw new Error(`timed out waiting for ${what}`);
    await sleep(10);
  }
}

export interface FakeProbe {
  ws: WebSocket;
  id: string;
  messages: Array<Record<string, unknown>>;
}
export interface FakeProbeOptions {
  sign?: 'ok' | 'wrongKey' | 'v1';
  signName?: string;
  secret?: string;
  accept?: boolean;
  ws?: ClientOptions;
  headers?: Record<string, string>;
  /** Paired Commanders (default: commander1) */
  commanders?: string[];
  /** Sends direct: true when registering (the standby persistent connection of a Probe in the direct state; clients 0.18.0 and later) */
  direct?: boolean;
  /** Returns binary messages prefixed with "echo:" (default true) */
  echo?: boolean;
}
/** A fake Probe. Registers, answers open with accepted (by default), and returns binary messages prefixed with "echo:" */
export async function fakeProbe(url: string, n: number | string = 1, opt: FakeProbeOptions = {}): Promise<FakeProbe> {
  const fx = fixture(n);
  const ws = new WebSocket(`${url}/v1/probe`, { ...(opt.ws ?? {}), headers: opt.headers });
  const messages: Array<Record<string, unknown>> = [];
  const probe: FakeProbe = { ws, id: fx.id, messages };
  const first = nextJson(ws);  // the challenge arrives right after the connection opens, so get ready to receive it before waiting for open
  await opened(ws);
  const challenge = await first;
  const signer = opt.sign === 'wrongKey' ? fixture(typeof n === 'number' && n === 1 ? 2 : 1).key : fx.key;
  const text = opt.sign === 'v1' ? `helix-relay-v1\n${challenge.nonce as string}` : relayText(opt.signName ?? SERVER_NAME, challenge.nonce as string);
  ws.send(JSON.stringify({ type: 'register', cert: fx.der.toString('base64'), sig: sign(signer, text), name: `probe${n}`, version: 'test', commanders: opt.commanders ?? [fixture('commander1').id], ...(opt.secret !== undefined ? { secret: opt.secret } : {}), ...(opt.direct ? { direct: true } : {}) }));
  const reply = await nextJson(ws);
  messages.push(reply);
  if (reply.type !== 'registered') throw Object.assign(new Error(`register failed: ${JSON.stringify(reply)}`), { code: reply.code, reply });
  ws.on('message', (data, isBinary) => {
    if (isBinary) {
      if (opt.echo === false) return;
      const buf = data as Buffer;
      ws.send(Buffer.concat([buf.subarray(0, 4), Buffer.from('echo:'), buf.subarray(4)]), { binary: true });
      return;
    }
    const m = JSON.parse(data.toString('utf8')) as Record<string, unknown>;
    messages.push(m);
    if (m.type === 'open') ws.send(JSON.stringify({ type: opt.accept === false ? 'rejected' : 'accepted', session: m.session }));
  });
  return probe;
}

export interface CommanderOptions {
  /** Certificate fixture of the Commander (default commander1) */
  cmd?: string;
  kind?: SessionKind;
  headers?: Record<string, string>;
  /** Connects with a pairing key */
  pairKey?: string;
  ws?: ClientOptions;
  /** Overrides the text to be signed (for tests) */
  signText?: (nonce: string) => string;
  /** Collects the nonces received (for the log tests) */
  nonces?: string[];
}
/** Connects to probeId as a Commander, with a signature. Proceeds until ready and returns the socket (on failure, rejects with the error's code) */
export async function connectCommander(url: string, probeId: string, opt: CommanderOptions = {}): Promise<WebSocket> {
  const ws = new WebSocket(`${url}/v1/connect`, { ...(opt.ws ?? {}), headers: opt.headers });
  await opened(ws);
  const kind = opt.kind ?? 'control';
  ws.send(JSON.stringify({ type: 'connect', probeId, kind }));
  const ch = await nextJson(ws);
  if (ch.type !== 'challenge') throw Object.assign(new Error(String(ch.code)), { code: ch.code, reply: ch });
  const nonce = ch.nonce as string;
  opt.nonces?.push(nonce);
  if (opt.pairKey !== undefined) {
    ws.send(JSON.stringify({ type: 'auth', pairKey: opt.pairKey }));
  } else {
    const fx = fixture(opt.cmd ?? 'commander1');
    const text = opt.signText ? opt.signText(nonce) : connectText(SERVER_NAME, nonce, probeId, kind);
    ws.send(JSON.stringify({ type: 'auth', cert: fx.der.toString('base64'), sig: sign(fx.key, text) }));
  }
  const m = await nextJson(ws);
  if (m.type !== 'ready') throw Object.assign(new Error(String(m.code)), { code: m.code, reply: m });
  return ws;
}

/** Builds the body of a direct registration (signed) */
export function registerBody(n: number | string, f: { seq: number; port: number; extIp: string; commanders?: string[]; pairing?: { keyHash: string; expiresIn: number }; serverName?: string; secret?: string; signer?: crypto.KeyObject }): Record<string, unknown> {
  const fx = fixture(n);
  const commanders = f.commanders ?? [fixture('commander1').id];
  const h = registerBodyHash({ probeId: fx.id, port: f.port, extIp: f.extIp, commanders, pairingKeyHash: f.pairing?.keyHash, pairingExpiresIn: f.pairing?.expiresIn });
  return {
    cert: fx.der.toString('base64'),
    seq: f.seq,
    port: f.port,
    extIp: f.extIp,
    commanders,
    ...(f.pairing ? { pairing: f.pairing } : {}),
    name: `probe${n}`,
    version: 'test',
    ...(f.secret !== undefined ? { secret: f.secret } : {}),
    sig: sign(f.signer ?? fx.key, registerText(f.serverName ?? SERVER_NAME, f.seq, h)),
  };
}

/** Body of an address lookup (signed by the Commander) */
export function lookupBody(probeId: string, f: { cmd?: string; ts?: number; secret?: string } = {}): Record<string, unknown> {
  const fx = fixture(f.cmd ?? 'commander1');
  const ts = f.ts ?? Math.floor(Date.now() / 1000);
  return { probeId, cert: fx.der.toString('base64'), ts, sig: sign(fx.key, lookupText(SERVER_NAME, probeId, ts)), ...(f.secret !== undefined ? { secret: f.secret } : {}) };
}

export async function post(base: string, p: string, body: unknown, headers: Record<string, string> = {}): Promise<{ status: number; json: Record<string, unknown> }> {
  const res = await fetch(`${base}${p}`, { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: typeof body === 'string' ? body : JSON.stringify(body) });
  const text = await res.text();
  let json: Record<string, unknown> = {};
  try {
    json = JSON.parse(text) as Record<string, unknown>;
  } catch {
    json = { raw: text };
  }
  return { status: res.status, json };
}
