// tools.test.ts - the sample log reader (tools/notify-limits.js): remembering the read position, sending to a webhook, resending after a failure, daily summary
import assert from 'assert';
import { spawn } from 'child_process';
import fs from 'fs';
import http from 'http';
import net from 'net';
import os from 'os';
import path from 'path';
import { finish, test } from './helpers';

const SCRIPT = path.join(__dirname, '..', '..', 'tools', 'notify-limits.js');

function run(args: string[], env: Record<string, string>): Promise<{ code: number; out: string; err: string }> {
  return new Promise((resolve) => {
    const ch = spawn(process.execPath, [SCRIPT, ...args], { env: { ...process.env, ...env } });
    let out = '';
    let err = '';
    ch.stdout.on('data', (d: Buffer) => (out += d.toString()));
    ch.stderr.on('data', (d: Buffer) => (err += d.toString()));
    ch.on('exit', (code) => resolve({ code: code ?? -1, out, err }));
  });
}

const line = (o: Record<string, unknown>): string => `${JSON.stringify(o)}\n`;

async function main(): Promise<void> {
  await test('notify-limits: posts new limit events once, remembers the offset, retries after a failed post, keeps partial lines; --summary gives daily peaks', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'helixnotify-'));
    const logDir = path.join(dir, 'logs');
    fs.mkdirSync(logDir);
    const stateFile = path.join(dir, 'state.json');
    const day1 = path.join(logDir, 'helixserver-2026-12-19.log');
    const day2 = path.join(logDir, 'helixserver-2026-12-20.log');
    fs.writeFileSync(day1, line({ ts: '2026-12-19T10:00:00Z', event: 'limit_reached', limit: 'old', value: 1, current: 1 }));
    const bodies: Array<Record<string, unknown>> = [];
    let status = 200;
    const srv = http.createServer((req, res) => {
      let b = '';
      req.on('data', (c: Buffer) => (b += c.toString()));
      req.on('end', () => {
        bodies.push(JSON.parse(b) as Record<string, unknown>);
        res.writeHead(status);
        res.end();
      });
    });
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
    const env = { HELIX_NOTIFY_LOG_DIR: logDir, HELIX_NOTIFY_STATE_FILE: stateFile, HELIX_NOTIFY_WEBHOOK_URL: `http://127.0.0.1:${(srv.address() as net.AddressInfo).port}/hook`, HELIX_NOTIFY_SOURCE: 'helix-test' };

    // The first run starts at the end (past events are not sent)
    let r = await run([], env);
    assert.strictEqual(r.code, 0, r.err);
    assert.strictEqual(bodies.length, 0);
    assert.ok(fs.existsSync(stateFile));

    fs.appendFileSync(day1, line({ ts: '2026-12-19T23:59:00Z', event: 'stats', probes: 1, peaks: { probes: 3, sessions: 5 }, caps: { probes: 10, sessions: 10 } }));
    fs.appendFileSync(day1, line({ ts: '2026-12-19T23:59:30Z', event: 'limit_near', limit: 'maxSessions', value: 10, current: 8, suppressed: 0 }));
    fs.writeFileSync(day2, line({ ts: '2026-12-20T00:01:00Z', event: 'limit_reached', limit: 'maxProbes', value: 10, current: 10, suppressed: 2 }) + '{"ts":"2026-12-20T00:02:00Z","event":"limit_rea');
    r = await run([], env);
    assert.strictEqual(r.code, 0, r.err);
    assert.strictEqual(bodies.length, 1);
    const text = bodies[0].text as string;
    assert.ok(text.includes('[HelixServer helix-test] 2 event(s)'), text);
    assert.ok(text.includes('limit near (80%): maxSessions = 10 (current 8)'), text);
    assert.ok(text.includes('limit reached: maxProbes = 10 (current 10, 2 more since the last line)'), text);
    assert.strictEqual(bodies[0].content, text);

    // The same event is not sent twice
    r = await run([], env);
    assert.strictEqual(bodies.length, 1);

    // A partially written line is sent once it is complete. If sending fails, the position does not advance and the next run sends it again
    fs.appendFileSync(day2, 'ched","limit":"maxSessions","value":10,"current":10,"suppressed":0}\n');
    status = 500;
    r = await run([], env);
    assert.strictEqual(r.code, 1);
    assert.strictEqual(bodies.length, 2);
    status = 200;
    r = await run([], env);
    assert.strictEqual(r.code, 0, r.err);
    assert.strictEqual(bodies.length, 3);
    assert.ok((bodies[2].text as string).includes('limit reached: maxSessions = 10'));

    // Look without sending
    fs.appendFileSync(day2, line({ ts: '2026-12-20T01:00:00Z', event: 'limit_near', limit: 'maxProbes', value: 10, current: 8 }));
    r = await run(['--dry-run'], { ...env, HELIX_NOTIFY_WEBHOOK_URL: '' });
    assert.strictEqual(r.code, 0, r.err);
    assert.ok(r.out.includes('limit near (80%): maxProbes'));
    assert.strictEqual(bodies.length, 3);

    // Daily summary
    r = await run(['--summary'], { ...env, HELIX_NOTIFY_WEBHOOK_URL: '' });
    const days = r.out.trim().split('\n').map((l) => JSON.parse(l) as Record<string, unknown>);
    assert.deepStrictEqual(days[0], { day: '2026-12-19', limitReached: 1, limitNear: 1, max_probes: 3, max_sessions: 5, caps: { probes: 10, sessions: 10 } });
    assert.strictEqual(days[1].limitReached, 2);

    // Without a URL, exit without sending
    r = await run([], { ...env, HELIX_NOTIFY_WEBHOOK_URL: '' });
    assert.strictEqual(r.code, 2);
    await new Promise<void>((res) => srv.close(() => res()));
    fs.rmSync(dir, { recursive: true, force: true });
  });

  await test('notify-limits: sends mail through sendmail (headers without CR/LF injection), retries after a sendmail failure', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'helixnotify-mail-'));
    const logDir = path.join(dir, 'logs');
    fs.mkdirSync(logDir);
    const stateFile = path.join(dir, 'state.json');
    const log = path.join(logDir, 'helixserver-2026-12-20.log');
    fs.writeFileSync(log, '');
    // Fake sendmail: writes its arguments and the body to out, and fails if the fail file exists
    const out = path.join(dir, 'mail.txt');
    const failFlag = path.join(dir, 'fail');
    const fake = path.join(dir, 'fake-sendmail.js');
    fs.writeFileSync(fake, `let b='';process.stdin.on('data',c=>b+=c);process.stdin.on('end',()=>{if(require('fs').existsSync(${JSON.stringify(failFlag)})){process.stderr.write('refused');process.exit(75);}require('fs').appendFileSync(${JSON.stringify(out)},JSON.stringify({args:process.argv.slice(2),body:b})+'\\n');});`);
    const env = {
      HELIX_NOTIFY_LOG_DIR: logDir,
      HELIX_NOTIFY_STATE_FILE: stateFile,
      HELIX_NOTIFY_WEBHOOK_URL: '',
      HELIX_NOTIFY_SOURCE: 'helix-test',
      HELIX_NOTIFY_MAIL_TO: 'ops@example.invalid, second@example.invalid',
      HELIX_NOTIFY_MAIL_FROM: 'relay@example.invalid\r\nBcc: evil@example.invalid',
      HELIX_NOTIFY_SENDMAIL: process.execPath,
      HELIX_NOTIFY_SENDMAIL_ARGS: JSON.stringify([fake, '-t', '-i']),
    };
    let r = await run([], env);  // the first run starts at the end
    assert.strictEqual(r.code, 0, r.err);
    fs.appendFileSync(log, line({ ts: '2026-12-20T02:00:00Z', event: 'limit_reached', limit: 'maxProbes', value: 100, current: 100, suppressed: 0 }));
    fs.writeFileSync(failFlag, '');
    r = await run([], env);
    assert.strictEqual(r.code, 1, 'a sendmail failure keeps the position');
    assert.ok(r.err.includes('mail failed'), r.err);
    assert.ok(!fs.existsSync(out));
    fs.rmSync(failFlag);
    r = await run([], env);
    assert.strictEqual(r.code, 0, r.err);
    const mails = fs.readFileSync(out, 'utf8').trim().split('\n').map((l) => JSON.parse(l) as { args: string[]; body: string });
    assert.strictEqual(mails.length, 1);
    assert.deepStrictEqual(mails[0].args, ['-t', '-i']);
    const [head, body] = mails[0].body.split('\n\n');
    const headers = head.split('\n');
    assert.ok(headers.includes('To: ops@example.invalid, second@example.invalid'), head);
    assert.ok(headers.includes('From: relay@example.invalid Bcc: evil@example.invalid'), 'CR/LF in a header value is flattened');
    assert.ok(!headers.some((h) => h.startsWith('Bcc:')), head);
    assert.ok(headers.includes('Subject: [HelixServer helix-test] 1 limit event(s)'), head);
    assert.ok(body.includes('limit reached: maxProbes = 100 (current 100)'), body);
    // The same event is not sent twice
    r = await run([], env);
    assert.strictEqual(fs.readFileSync(out, 'utf8').trim().split('\n').length, 1);
    fs.rmSync(dir, { recursive: true, force: true });
  });
  finish();
}

void main();
