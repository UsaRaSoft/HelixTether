#!/usr/bin/env node
// notify-limits.js - sample that reads the HelixServer logs and reports events about limits (limit_reached, limit_near, log_file_capped) to a webhook or by mail (sendmail).
// See server/tools/README.md. No dependencies (only the standard library of Node.js 20 or later). Operators are expected to adapt it to their own way of being notified.
//
// How it works:
//   - Reads the daily logs in HELIX_NOTIFY_LOG_DIR (helixserver-YYYY-MM-DD.log, one JSON object per line), continuing from where the previous run stopped.
//   - Remembers the position (file name and byte offset) in HELIX_NOTIFY_STATE_FILE. The position advances only when the notification succeeded (after a failure, the next run sends it again).
//   - The first run (no state file) starts at the end of the newest file, so that old events are not sent in bulk. Use --from-start to begin with the oldest file.
//   - A partially written line (the tail without a newline) is left for the next run.
// Usage:
//   node notify-limits.js             ... report new events (run it every 5 minutes or so from cron or a systemd timer)
//   node notify-limits.js --dry-run   ... print what would be sent to standard output without sending it (the position does not advance)
//   node notify-limits.js --summary   ... print the highest concurrent counts per day (peaks in the stats events); neither uses nor advances the position
// Environment variables:
//   HELIX_NOTIFY_WEBHOOK_URL  URL of the webhook to notify. Do not write it in a repository or in documents
//   HELIX_NOTIFY_MAIL_TO      mail addresses to notify (comma separated), sent through the server's sendmail (MTA). Do not write them in a repository or in documents
//                             (either WEBHOOK_URL or MAIL_TO is required; if both are set, both are notified. Not needed for --dry-run and --summary)
//   HELIX_NOTIFY_MAIL_FROM    sender (default helixserver@<host name>)
//   HELIX_NOTIFY_SENDMAIL     path of sendmail (default /usr/sbin/sendmail; any compatible command such as those of postfix, exim or msmtp)
//   HELIX_NOTIFY_SENDMAIL_ARGS arguments for sendmail (JSON array, default ["-t","-i"]; the recipients are read from the To: header of the message)
//   HELIX_NOTIFY_LOG_DIR      log directory (default /var/log/helixserver/prod)
//   HELIX_NOTIFY_STATE_FILE   where the position is stored (default ./notify-limits.state.json; choose a place that the user running the script can write to)
//   HELIX_NOTIFY_EVENTS       events to report (comma separated, default limit_reached,limit_near,log_file_capped)
//   HELIX_NOTIFY_SOURCE       name shown in the notification (e.g. helix-stg; default: name of the log directory)
//   HELIX_NOTIFY_MAX_LINES    maximum number of lines in one notification (default 20; only the count is given for the rest)
'use strict';
const fs = require('fs');
const os = require('os');
const { spawn } = require('child_process');
const path = require('path');

const args = new Set(process.argv.slice(2));
const dryRun = args.has('--dry-run');
const summary = args.has('--summary');
const fromStart = args.has('--from-start');
const env = (k, d) => {
  const v = (process.env[k] || '').trim();
  return v || d;
};
const logDir = env('HELIX_NOTIFY_LOG_DIR', '/var/log/helixserver/prod');
const stateFile = env('HELIX_NOTIFY_STATE_FILE', path.resolve('notify-limits.state.json'));
const events = new Set(env('HELIX_NOTIFY_EVENTS', 'limit_reached,limit_near,log_file_capped').split(',').map((s) => s.trim()).filter(Boolean));
const source = env('HELIX_NOTIFY_SOURCE', path.basename(logDir));
const maxLines = Math.max(1, Number(env('HELIX_NOTIFY_MAX_LINES', '20')) || 20);
const webhook = env('HELIX_NOTIFY_WEBHOOK_URL', '');
// Strip line breaks from values that go into mail headers (prevents header injection)
const oneLine = (v) => String(v).replace(/[\r\n]+/g, ' ').trim();
const mailTo = env('HELIX_NOTIFY_MAIL_TO', '').split(',').map(oneLine).filter(Boolean);
const mailFrom = oneLine(env('HELIX_NOTIFY_MAIL_FROM', `helixserver@${os.hostname()}`));
const sendmailPath = env('HELIX_NOTIFY_SENDMAIL', '/usr/sbin/sendmail');
const sendmailArgs = (() => {
  const raw = env('HELIX_NOTIFY_SENDMAIL_ARGS', '');
  if (!raw) return ['-t', '-i'];
  const a = JSON.parse(raw);
  if (!Array.isArray(a) || !a.every((x) => typeof x === 'string')) throw new Error('HELIX_NOTIFY_SENDMAIL_ARGS must be a JSON array of strings');
  return a;
})();

const LOG_RE = /^helixserver-(\d{4}-\d{2}-\d{2})\.log$/;

function logFiles() {
  return fs
    .readdirSync(logDir)
    .filter((n) => LOG_RE.test(n))
    .sort();
}

function readState() {
  try {
    const s = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    if (s && typeof s.file === 'string' && Number.isInteger(s.offset) && s.offset >= 0) return s;
  } catch {
    // Missing or corrupt: treat it as the first run
  }
  return null;
}

function writeState(s) {
  const tmp = `${stateFile}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(s), { mode: 0o600 });
  fs.renameSync(tmp, stateFile);
}

/** Reads only the lines of file that end with a newline, starting at offset. {lines, end} (end = position after the last line read) */
function readLines(file, offset) {
  const full = path.join(logDir, file);
  const size = fs.statSync(full).size;
  if (size <= offset) return { lines: [], end: size < offset ? 0 : offset, truncated: size < offset };
  const fd = fs.openSync(full, 'r');
  try {
    const buf = Buffer.alloc(size - offset);
    fs.readSync(fd, buf, 0, buf.length, offset);
    const lastNl = buf.lastIndexOf(0x0a);
    if (lastNl < 0) return { lines: [], end: offset, truncated: false };
    const text = buf.subarray(0, lastNl + 1).toString('utf8');
    return { lines: text.split('\n').filter(Boolean), end: offset + lastNl + 1, truncated: false };
  } finally {
    fs.closeSync(fd);
  }
}

function parse(line) {
  try {
    const v = JSON.parse(line);
    return v && typeof v === 'object' ? v : null;
  } catch {
    return null;
  }
}

/** Turns one log entry into one human-readable line (these events never contain IP addresses or IDs) */
function describe(e) {
  if (e.event === 'limit_reached') return `${e.ts} limit reached: ${e.limit} = ${e.value} (current ${e.current}${e.suppressed ? `, ${e.suppressed} more since the last line` : ''})`;
  if (e.event === 'limit_near') return `${e.ts} limit near (80%): ${e.limit} = ${e.value} (current ${e.current})`;
  if (e.event === 'log_file_capped') return `${e.ts} the log file reached its daily cap (${e.maxDailyBytes} bytes); only limits, stats and errors are written for the rest of the day`;
  return `${e.ts} ${e.event}`;
}

async function send(found) {
  const shown = found.slice(0, maxLines).map(describe);
  const more = found.length > shown.length ? `\n... and ${found.length - shown.length} more` : '';
  const text = `[HelixServer ${source}] ${found.length} event(s)\n${shown.join('\n')}${more}`;
  // Readable by both Slack (text) and Discord (content). Change this for other destinations
  const body = JSON.stringify({ text, content: text.slice(0, 1900), source, events: found.slice(0, maxLines) });
  if (dryRun) {
    process.stdout.write(`${text}\n`);
    return true;
  }
  // Succeeds only if every configured destination was notified (if any fails, the position does not advance and the next run sends to all of them again)
  let ok = true;
  if (webhook) {
    const res = await fetch(webhook, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body, signal: AbortSignal.timeout(15000) });
    if (!res.ok) {
      process.stderr.write(`webhook failed: HTTP ${res.status}\n`);
      ok = false;
    }
  }
  if (mailTo.length > 0) {
    const subject = oneLine(`[HelixServer ${source}] ${found.length} limit event(s)`);
    const msg = [
      `From: ${mailFrom}`,
      `To: ${mailTo.join(', ')}`,
      `Subject: ${subject}`,
      'MIME-Version: 1.0',
      'Content-Type: text/plain; charset=UTF-8',
      'Content-Transfer-Encoding: 8bit',
      '',
      text,
      '',
    ].join('\n');
    if (!(await sendMail(msg))) ok = false;
  }
  return ok;
}

/** Hands the message to sendmail (MTA). Exit code 0 means success. Gives up after 30 seconds */
function sendMail(msg) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (ok, why) => {
      if (done) return;
      done = true;
      if (!ok) process.stderr.write(`mail failed: ${why}\n`);
      resolve(ok);
    };
    let ch;
    try {
      ch = spawn(sendmailPath, sendmailArgs, { stdio: ['pipe', 'ignore', 'pipe'] });
    } catch (e) {
      return finish(false, e && e.message ? e.message : String(e));
    }
    let err = '';
    ch.stderr.on('data', (c) => (err = (err + c.toString()).slice(-500)));
    const timer = setTimeout(() => {
      ch.kill();
      finish(false, 'sendmail timed out');
    }, 30000);
    ch.on('error', (e) => {
      clearTimeout(timer);
      finish(false, e.message);
    });
    ch.on('exit', (code) => {
      clearTimeout(timer);
      finish(code === 0, `sendmail exited with ${code}${err ? `: ${err.trim()}` : ''}`);
    });
    ch.stdin.on('error', () => undefined);
    ch.stdin.end(msg);
  });
}

function runSummary() {
  const days = new Map();
  for (const f of logFiles()) {
    const day = LOG_RE.exec(f)[1];
    const { lines } = readLines(f, 0);
    const d = days.get(day) || { limitReached: 0, limitNear: 0 };
    for (const l of lines) {
      const e = parse(l);
      if (!e) continue;
      if (e.event === 'limit_reached') d.limitReached++;
      if (e.event === 'limit_near') d.limitNear++;
      if (e.event === 'stats' && e.peaks && typeof e.peaks === 'object') {
        for (const [k, v] of Object.entries(e.peaks)) if (typeof v === 'number') d[`max_${k}`] = Math.max(d[`max_${k}`] || 0, v);
        if (e.caps && typeof e.caps === 'object') d.caps = e.caps;
      }
    }
    days.set(day, d);
  }
  for (const [day, d] of days) process.stdout.write(`${JSON.stringify({ day, ...d })}\n`);
}

async function main() {
  if (summary) return runSummary();
  if (!dryRun && !webhook && mailTo.length === 0) {
    process.stderr.write('HELIX_NOTIFY_WEBHOOK_URL or HELIX_NOTIFY_MAIL_TO is required (or use --dry-run / --summary)\n');
    process.exit(2);
  }
  const files = logFiles();
  if (files.length === 0) return;
  let state = readState();
  if (!state) {
    const newest = files[files.length - 1];
    state = fromStart ? { file: files[0], offset: 0 } : { file: newest, offset: fs.statSync(path.join(logDir, newest)).size };
    if (!fromStart) {
      if (!dryRun) writeState(state);
      return;
    }
  }
  // If the remembered file is gone (deleted when its retention period ended), continue with the oldest remaining file after it
  let idx = files.indexOf(state.file);
  let offset = state.offset;
  if (idx < 0) {
    idx = files.findIndex((f) => f > state.file);
    if (idx < 0) return;
    offset = 0;
  }
  const found = [];
  let pos = { file: files[idx], offset };
  for (let i = idx; i < files.length; i++) {
    let r = readLines(files[i], i === idx ? offset : 0);
    if (r.truncated) r = readLines(files[i], 0);  // shorter than the remembered position (the file was recreated): read from the start
    for (const l of r.lines) {
      const e = parse(l);
      if (e && events.has(e.event)) found.push(e);
    }
    pos = { file: files[i], offset: r.end };
  }
  if (found.length > 0) {
    const ok = await send(found);
    if (!ok) process.exit(1);  // do not advance the position (the next run sends it again)
  }
  if (!dryRun) writeState(pos);
}

main().catch((e) => {
  process.stderr.write(`notify-limits: ${e && e.message ? e.message : String(e)}\n`);
  process.exit(1);
});
