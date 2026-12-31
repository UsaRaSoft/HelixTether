// sign.test.ts - golden values of the signed texts (src/test/vectors.json; the client's own tests read the same file, so both sides stay in agreement) and the verification functions
import assert from 'assert';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { connectText, lookupText, pairKeyHash, parseCert, parseFingerprints, registerBodyCanonical, registerBodyHash, registerText, relayText, verifySig } from '../sign';
import type { RegisterBody } from '../sign';
import type { SessionKind } from '../limits';

interface Signed {
  text: string;
  textSha256: string;
  cert: string;
  sig: string;
}
interface Vectors {
  serverName: string;
  relay: Signed & { nonce: string };
  pairKey: { pairKey: string; keyHash: string };
  register: Array<Signed & { name: string; seq: number; body: RegisterBody; bodyCanonical: string; bodyHash: string }>;
  lookup: Signed & { probeId: string; ts: number };
  connect: Array<Signed & { nonce: string; probeId: string; kind: SessionKind }>;
}

const v = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'test', 'vectors.json'), 'utf8')) as Vectors;
const sha = (t: string): string => crypto.createHash('sha256').update(Buffer.from(t, 'utf8')).digest('hex');

function checkSigned(name: string, s: Signed, expectedText: string): void {
  assert.strictEqual(s.text, expectedText, `${name}: text`);
  assert.strictEqual(sha(s.text), s.textSha256, `${name}: textSha256`);
  const cert = parseCert(s.cert);
  assert.ok(cert.ok, `${name}: cert`);
  if (!cert.ok) return;
  assert.strictEqual(verifySig(cert.publicKey, s.text, s.sig), 'ok', `${name}: signature verifies`);
  assert.strictEqual(verifySig(cert.publicKey, `${s.text}x`, s.sig), 'signature', `${name}: a changed text does not verify`);
}

// Each text must match both the function in sign.ts and the one assembled by hand here (if only one side changes, the test fails)
const sn = v.serverName;
checkSigned('relay', v.relay, relayText(sn, v.relay.nonce));
assert.strictEqual(v.relay.text, `helix-relay-v2\n${sn}\n${v.relay.nonce}`);

assert.strictEqual(pairKeyHash(v.pairKey.pairKey), v.pairKey.keyHash);
assert.strictEqual(v.pairKey.keyHash, crypto.createHash('sha256').update(Buffer.from(v.pairKey.pairKey, 'hex')).digest('hex'), 'keyHash = SHA-256 of the 16 raw bytes');
assert.strictEqual(pairKeyHash('00112233445566778899AABBCCDDEEFF'), undefined, 'upper-case hex is not a pair key');
assert.strictEqual(pairKeyHash('0011'), undefined);

for (const r of v.register) {
  assert.strictEqual(registerBodyCanonical(r.body), r.bodyCanonical, `${r.name}: canonical body`);
  assert.strictEqual(registerBodyHash(r.body), r.bodyHash, `${r.name}: body hash`);
  assert.strictEqual(sha(r.bodyCanonical), r.bodyHash);
  checkSigned(`register ${r.name}`, r, registerText(sn, r.seq, r.bodyHash));
  assert.strictEqual(r.text, `helix-register-v1\n${sn}\n${r.seq}\n${r.bodyHash}`);
  const cert = parseCert(r.cert);
  assert.ok(cert.ok && cert.id === r.body.probeId, 'probeId = SHA-256 of the certificate DER');
}
// Body assembled by hand (the 1st vector: fingerprints reordered, with pairing)
{
  const r = v.register[0];
  const sorted = [...r.body.commanders].sort();
  assert.notDeepStrictEqual(sorted, r.body.commanders, 'the vector gives the commanders unsorted on purpose');
  assert.strictEqual(r.bodyCanonical, ['helix-register-body-v1', `probeId=${r.body.probeId}`, `port=${r.body.port}`, `extIp=${r.body.extIp}`, `commanders=${sorted.join(',')}`, `pairingKeyHash=${r.body.pairingKeyHash}`, `pairingExpiresIn=${r.body.pairingExpiresIn}`].join('\n'));
  const r2 = v.register[1];
  assert.ok(r2.bodyCanonical.endsWith('\ncommanders=\npairingKeyHash=\npairingExpiresIn='), 'empty list and no pairing are empty strings');
}

checkSigned('lookup', v.lookup, lookupText(sn, v.lookup.probeId, v.lookup.ts));
assert.strictEqual(v.lookup.text, `helix-lookup-v1\n${sn}\n${v.lookup.probeId}\n${v.lookup.ts}`);
assert.deepStrictEqual(v.connect.map((c) => c.kind), ['control', 'media', 'bulk']);
for (const c of v.connect) {
  checkSigned(`connect ${c.kind}`, c, connectText(sn, c.nonce, c.probeId, c.kind));
  assert.strictEqual(c.text, `helix-connect-v1\n${sn}\n${c.nonce}\n${c.probeId}\n${c.kind}`);
}
console.log('ok   sign: golden vectors (relay / register / lookup / connect / pair key) match and verify');

// Fingerprint list: 64 lowercase hex characters each, no duplicates, limited count. Returned in ascending order
{
  const a = 'a'.repeat(64);
  const b = 'b'.repeat(64);
  assert.deepStrictEqual(parseFingerprints([b, a], 32), [a, b]);
  assert.deepStrictEqual(parseFingerprints(undefined, 32), []);
  assert.strictEqual(parseFingerprints([a, a], 32), undefined, 'duplicates');
  assert.strictEqual(parseFingerprints(['A'.repeat(64)], 32), undefined, 'upper case');
  assert.strictEqual(parseFingerprints([a, b], 1), undefined, 'too many');
  assert.strictEqual(parseFingerprints('x', 32), undefined);
  // Size and format of the signature
  const cert = parseCert(v.lookup.cert);
  assert.ok(cert.ok);
  if (cert.ok) {
    assert.strictEqual(verifySig(cert.publicKey, 'x', 'AAAA'), 'bad_size');
    assert.strictEqual(verifySig(cert.publicKey, 'x', 12), 'bad_size');
  }
  assert.deepStrictEqual(parseCert(12), { ok: false, code: 'bad_request', reason: 'bad_request' });
  console.log('ok   sign: fingerprint lists and signature shapes are checked');
}
console.log('ALL PASS');
