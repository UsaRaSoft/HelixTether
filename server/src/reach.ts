// reach.ts - Reachability check (before a direct registration, confirms that the Probe itself is listening at that address).
//
// - Connects to extIp:port over TLS (without a client certificate or SNI) and checks that the SHA-256(DER) of the peer's server certificate matches the ID of the registering Probe.
//   A successful TCP connection alone does not count as "direct" (so that another PC behind the same router is not recorded).
// - To keep the server from being used as a scanning tool, private, reserved, loopback, link-local, CGNAT and similar addresses are never checked (except with HELIX_RELAY_TEST_PRIVATE_SOURCE=1, for tests).
//   The number of checks is also limited per Probe ID, per source IP, per target and overall (defaults: 3 per 10 minutes / 10 per target IP / 600 overall).
//   The reason for a failure (certificate mismatch or unreachable) is only logged. The client gets the same answer either way (so as not to reveal whether a TLS listener exists).
// - If systemd's IPAddressDeny blocks outgoing traffic, connect fails with EPERM. The caller logs a clear message for this.
import crypto from 'crypto';
import net from 'net';
import tls from 'tls';

/** IPv4 ranges that are not public Internet addresses. Not accepted as direct addresses */
const NON_PUBLIC_V4 = new net.BlockList();
for (const [addr, prefix] of [
  ['0.0.0.0', 8], // "This" network
  ['10.0.0.0', 8], // Private
  ['100.64.0.0', 10], // CGNAT
  ['127.0.0.0', 8], // Loopback
  ['169.254.0.0', 16], // Link-local
  ['172.16.0.0', 12], // Private
  ['192.0.0.0', 24], // IETF protocol assignments
  ['192.0.2.0', 24], // Documentation
  ['192.88.99.0', 24], // 6to4 relay (deprecated)
  ['192.168.0.0', 16], // Private
  ['198.18.0.0', 15], // Benchmarking
  ['198.51.100.0', 24], // Documentation
  ['203.0.113.0', 24], // Documentation
  ['224.0.0.0', 4], // Multicast
  ['240.0.0.0', 4], // Reserved (includes 255.255.255.255)
] as Array<[string, number]>) {
  NON_PUBLIC_V4.addSubnet(addr, prefix, 'ipv4');
}

/** Ranges treated as a "private or loopback" source (used when the test setting lifts the requirement that the source matches extIp) */
const PRIVATE_SOURCE = new net.BlockList();
for (const [addr, prefix] of [
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.168.0.0', 16],
] as Array<[string, number]>) {
  PRIVATE_SOURCE.addSubnet(addr, prefix, 'ipv4');
}
PRIVATE_SOURCE.addAddress('::1', 'ipv6');
PRIVATE_SOURCE.addSubnet('fc00::', 7, 'ipv6');
PRIVATE_SOURCE.addSubnet('fe80::', 10, 'ipv6');

/** Whether this IPv4 address may be accepted as a direct address (a public Internet address) */
export function isPublicIpv4(ip: string): boolean {
  return net.isIPv4(ip) && !NON_PUBLIC_V4.check(ip, 'ipv4');
}

export function isPrivateSource(ip: string): boolean {
  const fam = net.isIP(ip);
  if (fam === 4) return PRIVATE_SOURCE.check(ip, 'ipv4');
  if (fam === 6) return PRIVATE_SOURCE.check(ip, 'ipv6');
  return false;
}

export type ReachResult = { ok: true } | { ok: false; reason: 'unreachable' | 'timeout' | 'cert_mismatch' | 'no_peer_cert' | 'eperm' };

/** Reachability check function (replaceable in tests) */
export type ReachFn = (ip: string, port: number, probeId: string, timeoutMs: number) => Promise<ReachResult>;

/** Connects to extIp:port over TLS and compares the SHA-256(DER) of the server certificate with probeId */
export const checkReach: ReachFn = (ip, port, probeId, timeoutMs) =>
  new Promise((resolve) => {
    let done = false;
    let socket: tls.TLSSocket | null = null;
    const finish = (r: ReachResult): void => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      if (socket) socket.destroy();
      resolve(r);
    };
    const timer = setTimeout(() => finish({ ok: false, reason: 'timeout' }), timeoutMs);
    try {
      // The certificate chain is not verified (Probe certificates are self-signed; identity is established by the fingerprint match)
      socket = tls.connect({ host: ip, port, rejectUnauthorized: false, minVersion: 'TLSv1.2' });
    } catch (e) {
      finish({ ok: false, reason: (e as NodeJS.ErrnoException).code === 'EPERM' ? 'eperm' : 'unreachable' });
      return;
    }
    socket.once('secureConnect', () => {
      const cert = socket?.getPeerCertificate(false);
      const raw = cert && 'raw' in cert ? (cert.raw as Buffer | undefined) : undefined;
      if (!raw || raw.length === 0) return finish({ ok: false, reason: 'no_peer_cert' });
      const id = crypto.createHash('sha256').update(raw).digest('hex');
      finish(id === probeId ? { ok: true } : { ok: false, reason: 'cert_mismatch' });
    });
    socket.once('error', (e: NodeJS.ErrnoException) => finish({ ok: false, reason: e.code === 'EPERM' ? 'eperm' : 'unreachable' }));
    socket.once('close', () => finish({ ok: false, reason: 'unreachable' }));
  });

/** Limits on the number of checks (per window) */
export interface ReachQuota {
  /** Per Probe ID, per source IP (one address for IPv4, a /64 for IPv6), and per target IP:port */
  perKey: number;
  /** Per target IP (may be larger than perKey, to allow several Probes behind the same NAT), and per /48 of an IPv6 source */
  perTarget: number;
  /** Whole server */
  global: number;
}

/**
 * Limits the number of checks. Refuses if any of these is at its limit: Probe ID, source (/64, plus /48 for IPv6), target IP, target IP:port, or the overall count.
 * Targets are counted too, so that nobody can scan the same host by regenerating certificates and changing the source /64.
 * The number of records is bounded (on overflow the oldest are dropped; the records for the overall count are never dropped)
 */
export class ReachLimiter {
  private readonly counts = new Map<string, number[]>();
  private globalTimes: number[] = [];

  constructor(
    private readonly quota: ReachQuota,
    private readonly windowMs: number,
    private readonly maxTracked: number,
    private readonly now: () => number = Date.now,
  ) {}

  private recent(k: string, t: number): number[] {
    return (this.counts.get(k) ?? []).filter((x) => t - x < this.windowMs);
  }

  /** Returns true if one check may be used (and records it). src48 is the /48 of an IPv6 source (undefined for IPv4) */
  allow(probeId: string, srcBucket: string, targetIp: string, targetPort: number, src48?: string): boolean {
    const t = this.now();
    const keys: Array<[string, number]> = [
      [`p:${probeId}`, this.quota.perKey],
      [`s:${srcBucket}`, this.quota.perKey],
      [`t:${targetIp}:${targetPort}`, this.quota.perKey],
      [`t:${targetIp}`, this.quota.perTarget],
    ];
    if (src48 !== undefined) keys.push([`s48:${src48}`, this.quota.perTarget]);
    this.globalTimes = this.globalTimes.filter((x) => t - x < this.windowMs);
    if (this.globalTimes.length >= this.quota.global) return false;
    const lists = keys.map(([k, max]) => ({ k, max, list: this.recent(k, t) }));
    if (lists.some((x) => x.list.length >= x.max)) return false;
    this.globalTimes.push(t);
    for (const x of lists) {
      x.list.push(t);
      this.counts.delete(x.k);
      this.counts.set(x.k, x.list);
    }
    while (this.counts.size > this.maxTracked) {
      const oldest = this.counts.keys().next().value;
      if (oldest === undefined) break;
      this.counts.delete(oldest);
    }
    return true;
  }

  /** Drops old records */
  prune(): void {
    const t = this.now();
    for (const [k, list] of this.counts) if (list.length === 0 || t - list[list.length - 1] >= this.windowMs) this.counts.delete(k);
    this.globalTimes = this.globalTimes.filter((x) => t - x < this.windowMs);
  }

  tracked(): number {
    return this.counts.size;
  }
}
