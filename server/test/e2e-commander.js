// e2e-commander.js - plays the Commander in an end-to-end test (run together with a real Probe that echoes data back with an "echo:" prefix).
// Usage: node e2e-commander.js <ws://host:port> <file containing the probeId> <file that signals completion> [server name]
// Signed connect: connect → challenge → auth (signed with the key of the test/fixtures/commander1 certificate) → ready.
// The Probe must include the fingerprint of commander1 (SHA-256(DER)) in the commanders of its registration.
// Without a server name, host[:port] of the URL is used (a default port is dropped), by the same rules as normalizeServerName in src/config.ts.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { WebSocket } = require('ws');
const [, , url, idFile, doneFile, nameArg] = process.argv;
function serverNameOf(u) {
  const x = new URL(u);
  const def = x.protocol === 'wss:' ? '443' : '80';
  return (x.port && x.port !== def ? `${x.hostname}:${x.port}` : x.hostname).toLowerCase();
}
const serverName = nameArg || serverNameOf(url);
const fix = path.join(__dirname, 'fixtures');
const cert = new crypto.X509Certificate(fs.readFileSync(path.join(fix, 'commander1.cert.pem')));
const key = crypto.createPrivateKey(fs.readFileSync(path.join(fix, 'commander1.key.pem')));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function main() {
  while (!fs.existsSync(idFile) || fs.readFileSync(idFile, 'utf8').trim().length < 64) await sleep(100);
  run(fs.readFileSync(idFile, 'utf8').trim());
}
void main();
function run(probeId) {
const ws = new WebSocket(`${url}/v1/connect`);
const fail = (m) => { console.log('E2E FAIL ' + m); fs.writeFileSync(doneFile, 'fail'); process.exit(1); };
setTimeout(() => fail('timeout'), 30000);
let step = 0;
ws.on('open', () => ws.send(JSON.stringify({ type: 'connect', probeId, kind: 'control' })));
ws.on('message', (data, isBinary) => {
  if (!isBinary) {
    const m = JSON.parse(data.toString());
    if (m.type === 'challenge') {
      const text = `helix-connect-v1\n${serverName}\n${m.nonce}\n${probeId}\ncontrol`;
      const sig = crypto.sign('sha256', Buffer.from(text, 'utf8'), { key, dsaEncoding: 'ieee-p1363' }).toString('base64');
      ws.send(JSON.stringify({ type: 'auth', cert: cert.raw.toString('base64'), sig }));
      return;
    }
    if (m.type !== 'ready') return fail('not ready: ' + data);
    ws.send(Buffer.from('hello-through-relay'), { binary: true });
    return;
  }
  const t = data.toString();
  if (step === 0) {
    if (t !== 'echo:hello-through-relay') return fail('bad echo: ' + t);
    step = 1;
    // Larger data (comes back split by TCP). Sent in pieces smaller than the frame limit (default 128 KB)
    for (let i = 0; i < 200000; i += 50000) ws.send(Buffer.alloc(50000, 7), { binary: true });
    ws.big = 0;
    return;
  }
  ws.big += data.length - (data.toString('latin1').startsWith('echo:') ? 5 : 0);
  if (ws.big >= 200000) {
    step = 2;
    console.log('E2E OK');
    ws.close();
    setTimeout(() => { fs.writeFileSync(doneFile, 'ok'); process.exit(0); }, 300);
  }
});
ws.on('error', (e) => fail(String(e)));
ws.on('close', (code) => { if (step !== 2) fail('closed: ' + code); });
}
