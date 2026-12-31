// ip.ts - IP address normalization and the unit used for counting (one address for IPv4, a /64 for IPv6). Shared by the relay, the registry and the reachability check
function expandIpv6(raw: string): string[] | null {
  const noZone = raw.split('%')[0].toLowerCase();
  const parts = noZone.split('::');
  if (parts.length > 2) return null;
  const parsePart = (p: string, isTail: boolean): string[] | null => {
    if (!p) return [];
    const segs = p.split(':');
    const out: string[] = [];
    for (let i = 0; i < segs.length; i++) {
      const seg = segs[i];
      if (seg.includes('.')) {
        if (!isTail && parts.length === 2) return null;
        if (i !== segs.length - 1) return null;
        const octets = seg.split('.').map(Number);
        if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
        out.push(((octets[0] << 8) | octets[1]).toString(16).padStart(4, '0'));
        out.push(((octets[2] << 8) | octets[3]).toString(16).padStart(4, '0'));
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(seg)) return null;
        out.push(seg.padStart(4, '0'));
      }
    }
    return out;
  };
  const head = parsePart(parts[0] ?? '', false);
  const tail = parts.length === 2 ? parsePart(parts[1] ?? '', true) : [];
  if (!head || !tail) return null;
  const missing = 8 - head.length - tail.length;
  if (parts.length === 1 ? missing !== 0 : missing < 0) return null;
  return [...head, ...Array<string>(Math.max(0, missing)).fill('0000'), ...tail];
}

/** Lowercases the address, and converts IPv4-mapped IPv6 (::ffff:a.b.c.d) to IPv4 and the IPv6 loopback to ::1 */
export function normalizeIp(raw: string): string {
  const lower = raw.toLowerCase();
  if (!lower.includes(':')) return lower;
  const hextets = expandIpv6(lower);
  if (!hextets) return lower;
  if (hextets.slice(0, 7).every((h) => h === '0000') && hextets[7] === '0001') return '::1';
  if (hextets.slice(0, 5).every((h) => h === '0000') && hextets[5] === 'ffff') {
    const hi = parseInt(hextets[6], 16);
    const lo = parseInt(hextets[7], 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }
  return hextets.join(':');
}

/** Unit used for counting (IPv4 as is, IPv6 by /64) */
export function ipBucket(ip: string): string {
  const norm = normalizeIp(ip);
  if (!norm.includes(':') || norm === '::1') return norm;
  const hextets = expandIpv6(norm);
  if (!hextets) return norm;
  return `${hextets.slice(0, 4).join(':')}::/64`;
}

/** Whether this is a canonical IPv4 address (four decimal octets without leading zeros) */
export function isCanonicalIpv4(s: string): boolean {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return false;
  return m.slice(1).every((o) => String(Number(o)) === o && Number(o) <= 255);
}

/** The /48 of an IPv6 address (undefined for IPv4 and loopback). Counts clients that keep changing their /64 at one level higher */
export function ipv6Bucket48(ip: string): string | undefined {
  const norm = normalizeIp(ip);
  if (!norm.includes(':') || norm === '::1') return undefined;
  const hextets = expandIpv6(norm);
  if (!hextets) return undefined;
  return `${hextets.slice(0, 3).join(':')}::/48`;
}
