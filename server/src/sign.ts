// sign.ts - The strings to be signed, and signature verification. The comments below define the signature format.
//
// All keys are ECDSA P-256. Signatures are ECDSA over SHA-256, encoded as the Base64 of r||s (ieee-p1363, 64 bytes). Certificates are the Base64 of DER (canonical DER only).
// The strings to be signed are UTF-8. Lines are separated by "\n" (LF) only, with no trailing newline.
//
//   /v1/probe   : "helix-relay-v2\n"    + server name + "\n" + nonce (the Base64 string itself)
//   /v1/register: "helix-register-v1\n" + server name + "\n" + seq (decimal) + "\n" + body hash (see below; 64 lowercase hex characters)
//   /v1/lookup  : "helix-lookup-v1\n"   + server name + "\n" + probeId + "\n" + ts (UNIX seconds, decimal)
//   /v1/connect : "helix-connect-v1\n"  + server name + "\n" + nonce + "\n" + probeId + "\n" + kind
//
// Registration body hash = lowercase hex SHA-256 of the UTF-8 bytes of the following 7 lines joined with "\n" (no trailing newline):
//   helix-register-body-v1
//   probeId=<lowercase hex SHA-256 of the certificate DER>
//   port=<decimal>
//   extIp=<IPv4 as four decimal octets (no leading zeros)>
//   commanders=<fingerprints (64 lowercase hex characters) sorted in ascending order and joined with ","; empty string if none>
//   pairingKeyHash=<64 lowercase hex characters; empty string if there is no pairing>
//   pairingExpiresIn=<seconds, decimal; empty string if there is no pairing>
// name, version and secret are not signed (name and version are for display and not used in verification; secret is checked separately).
// seq is part of the string to be signed (it is not included in the body hash).
// The expected values for tests (golden vectors) are in src/test/vectors.json. Client implementations should be tested against the same file.
//
// Pairing lookup key (pairKey): a 128-bit random number written as 32 lowercase hex characters.
// keyHash = lowercase hex SHA-256 of the 16 raw bytes decoded from that hex.
import crypto from 'crypto';
import type { SessionKind } from './limits';

export const HEX64 = /^[0-9a-f]{64}$/;
export const HEX32 = /^[0-9a-f]{32}$/;

export function relayText(serverName: string, nonce: string): string {
  return `helix-relay-v2\n${serverName}\n${nonce}`;
}

export interface RegisterBody {
  probeId: string;
  port: number;
  extIp: string;
  /** Need not be sorted (it is sorted in ascending order here) */
  commanders: readonly string[];
  pairingKeyHash?: string;
  pairingExpiresIn?: number;
}

export function registerBodyCanonical(b: RegisterBody): string {
  const commanders = [...b.commanders].sort().join(',');
  const hasPairing = b.pairingKeyHash !== undefined && b.pairingExpiresIn !== undefined;
  return [
    'helix-register-body-v1',
    `probeId=${b.probeId}`,
    `port=${b.port}`,
    `extIp=${b.extIp}`,
    `commanders=${commanders}`,
    `pairingKeyHash=${hasPairing ? b.pairingKeyHash : ''}`,
    `pairingExpiresIn=${hasPairing ? String(b.pairingExpiresIn) : ''}`,
  ].join('\n');
}

export function sha256Hex(data: string | Buffer): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

export function registerBodyHash(b: RegisterBody): string {
  return sha256Hex(Buffer.from(registerBodyCanonical(b), 'utf8'));
}

export function registerText(serverName: string, seq: number, bodyHash: string): string {
  return `helix-register-v1\n${serverName}\n${seq}\n${bodyHash}`;
}

export function lookupText(serverName: string, probeId: string, ts: number): string {
  return `helix-lookup-v1\n${serverName}\n${probeId}\n${ts}`;
}

export function connectText(serverName: string, nonce: string, probeId: string, kind: SessionKind): string {
  return `helix-connect-v1\n${serverName}\n${nonce}\n${probeId}\n${kind}`;
}

/** Hash of a pairing lookup key (32 hex characters). undefined if malformed */
export function pairKeyHash(pairKey: string): string | undefined {
  if (!HEX32.test(pairKey)) return undefined;
  return sha256Hex(Buffer.from(pairKey, 'hex'));
}

/** Constant-time comparison of two strings (compares their SHA-256 hashes, so the lengths may differ and the time taken does not reveal how much matched) */
export function safeEqual(a: string, b: string): boolean {
  const ha = crypto.createHash('sha256').update(a).digest();
  const hb = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(ha, hb);
}

export type CertResult = { ok: true; der: Buffer; id: string; publicKey: crypto.KeyObject } | { ok: false; code: 'bad_request' | 'bad_cert'; reason: string };

/**
 * Checks a certificate (Base64 of DER): size, canonical DER (rejects trailing data and PEM, so that the ID always equals the SHA-256 of the canonical DER), and an ECDSA P-256 key.
 * id = lowercase hex SHA-256(DER) (the Probe's ID or the Commander's fingerprint).
 */
export function parseCert(b64: unknown): CertResult {
  if (typeof b64 !== 'string' || b64.length > 6000) return { ok: false, code: 'bad_request', reason: 'bad_request' };
  const der = Buffer.from(b64, 'base64');
  if (der.length < 64 || der.length > 4096) return { ok: false, code: 'bad_request', reason: 'bad_size' };
  let x509: crypto.X509Certificate;
  try {
    x509 = new crypto.X509Certificate(der);
  } catch {
    return { ok: false, code: 'bad_cert', reason: 'bad_cert' };
  }
  if (!x509.raw.equals(der)) return { ok: false, code: 'bad_cert', reason: 'non_canonical_der' };
  const publicKey = x509.publicKey;
  // Only ECDSA P-256 keys (with Ed25519, RSA and others, signature verification would throw)
  if (publicKey.asymmetricKeyType !== 'ec' || publicKey.asymmetricKeyDetails?.namedCurve !== 'prime256v1') return { ok: false, code: 'bad_cert', reason: 'unsupported_key' };
  return { ok: true, der: x509.raw, id: sha256Hex(x509.raw), publicKey };
}

export type VerifyResult = 'ok' | 'bad_size' | 'signature' | 'verify_error';

/** Verifies a signature (Base64 of r||s, 64 bytes) */
export function verifySig(publicKey: crypto.KeyObject, text: string, sigB64: unknown): VerifyResult {
  if (typeof sigB64 !== 'string' || sigB64.length > 128) return 'bad_size';
  const sig = Buffer.from(sigB64, 'base64');
  if (sig.length !== 64) return 'bad_size';
  try {
    return crypto.verify('sha256', Buffer.from(text, 'utf8'), { key: publicKey, dsaEncoding: 'ieee-p1363' }, sig) ? 'ok' : 'signature';
  } catch {
    return 'verify_error';
  }
}

/** Order n of the P-256 group */
const P256_N = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');

/**
 * Key for the signature replay records: hex SHA-256 of r and s normalized to its low form (min(s, n-s)).
 * Both (r, s) and (r, n-s) verify as ECDSA signatures, so using the raw bytes as the key would miss a replay with s flipped. undefined if malformed
 */
export function lookupReplayKey(sigB64: string): string | undefined {
  const sig = Buffer.from(sigB64, 'base64');
  if (sig.length !== 64) return undefined;
  const s = BigInt('0x' + sig.subarray(32).toString('hex'));
  const low = s > P256_N / 2n ? P256_N - s : s;
  const norm = Buffer.concat([sig.subarray(0, 32), Buffer.from(low.toString(16).padStart(64, '0'), 'hex')]);
  return sha256Hex(norm);
}

/** Checks a list of fingerprints (64 lowercase hex characters, no duplicates, limited count). Returns the array in ascending order, or undefined if invalid */
export function parseFingerprints(v: unknown, max: number): string[] | undefined {
  if (v === undefined) return [];
  if (!Array.isArray(v) || v.length > max) return undefined;
  const set = new Set<string>();
  for (const x of v) {
    if (typeof x !== 'string' || !HEX64.test(x) || set.has(x)) return undefined;
    set.add(x);
  }
  return [...set].sort();
}
