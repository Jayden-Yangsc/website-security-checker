const dns = require('dns').promises;
const net = require('net');

/**
 * SSRF guard.
 *
 * The scanner fetches a user-supplied URL from the server, so without checks
 * it could be pointed at internal services (SSRF). This module is the first
 * line of defence:
 *   1. Only http/https URLs, no embedded credentials.
 *   2. localhost / .local / .internal hostnames are rejected.
 *   3. The hostname is resolved and EVERY resolved IP must be a public
 *      address. Private, loopback, link-local (incl. the cloud metadata
 *      address 169.254.169.254), CGNAT, multicast and reserved ranges are
 *      rejected for IPv4 and IPv6 (incl. IPv4-mapped IPv6).
 *
 * Note: DNS rebinding (TOCTOU between resolution and connection) needs the
 * fetch layer to connect to the validated IP; that is handled when the
 * scanner core is built. Redirect hops must be re-validated the same way.
 */

class SsrfError extends Error {
  constructor(message) {
    super(message);
    this.name = 'SsrfError';
    this.statusCode = 400;
  }
}

// --- IPv4 range checks -------------------------------------------------------

function ipv4ToInt(ip) {
  return ip.split('.').reduce((acc, part) => (acc << 8) + Number(part), 0) >>> 0;
}

const IPV4_BLOCKED = [
  ['0.0.0.0', 8], // "this" network / unspecified
  ['10.0.0.0', 8], // private
  ['100.64.0.0', 10], // CGNAT shared address space
  ['127.0.0.0', 8], // loopback
  ['169.254.0.0', 16], // link-local (incl. cloud metadata 169.254.169.254)
  ['172.16.0.0', 12], // private
  ['192.0.0.0', 24], // IETF special registry
  ['192.0.2.0', 24], // TEST-NET-1 (documentation)
  ['192.88.99.0', 24], // deprecated 6to4 relay
  ['192.168.0.0', 16], // private
  ['198.18.0.0', 15], // benchmarking
  ['198.51.100.0', 24], // TEST-NET-2 (documentation)
  ['203.0.113.0', 24], // TEST-NET-3 (documentation)
  ['224.0.0.0', 4], // multicast
  ['240.0.0.0', 4], // reserved (incl. 255.255.255.255 broadcast)
];

function isBlockedIpv4(ip) {
  const value = ipv4ToInt(ip);
  return IPV4_BLOCKED.some(([base, prefix]) => {
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    return (value & mask) === (ipv4ToInt(base) & mask);
  });
}

// --- IPv6 range checks -------------------------------------------------------

function expandIpv6(ip) {
  let addr = ip.toLowerCase().split('%')[0]; // drop zone id
  // IPv4-mapped / embedded IPv4 tail, e.g. ::ffff:192.168.0.1
  const v4Tail = addr.match(/(\d+\.\d+\.\d+\.\d+)$/);
  let tailGroups = [];
  if (v4Tail) {
    const v4 = ipv4ToInt(v4Tail[1]);
    tailGroups = [(v4 >>> 16) & 0xffff, v4 & 0xffff];
    addr = addr.slice(0, addr.length - v4Tail[1].length).replace(/:$/, '');
  }
  const [left, right] = addr.split('::');
  const leftGroups = left ? left.split(':').filter(Boolean) : [];
  const rightGroups = right ? right.split(':').filter(Boolean) : [];
  const missing = 8 - tailGroups.length - leftGroups.length - rightGroups.length;
  const groups = [
    ...leftGroups,
    ...Array(Math.max(missing, 0)).fill('0'),
    ...rightGroups,
  ].map((g) => parseInt(g || '0', 16));
  return [...groups, ...tailGroups].slice(0, 8);
}

function isBlockedIpv6(ip) {
  const g = expandIpv6(ip);
  const [a, b] = g;
  if (g.every((x) => x === 0)) return true; // :: unspecified
  if (g.slice(0, 7).every((x) => x === 0) && g[7] === 1) return true; // ::1 loopback
  // IPv4-mapped ::ffff:a.b.c.d -> apply the IPv4 rules to the embedded address
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) {
    return isBlockedIpv4(`${g[6] >> 8}.${g[6] & 0xff}.${g[7] >> 8}.${g[7] & 0xff}`);
  }
  if ((a & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((a & 0xfe00) === 0xfc00) return true; // fc00::/7 unique local
  if ((a & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  if (a === 0x2001 && b === 0x0db8) return true; // 2001:db8::/32 documentation
  if (a === 0x0100 && (b & 0xffc0) === 0) return true; // 100::/64 discard-only
  return false;
}

function isBlockedIp(ip) {
  const kind = net.isIP(ip);
  if (kind === 4) return isBlockedIpv4(ip);
  if (kind === 6) return isBlockedIpv6(ip);
  return true; // not an IP at all -> block
}

// --- URL validation ----------------------------------------------------------

function parseAndValidateUrl(input) {
  if (typeof input !== 'string' || input.trim() === '') {
    throw new SsrfError('A URL is required.');
  }
  let url;
  try {
    url = new URL(input.trim());
  } catch {
    throw new SsrfError('Invalid URL.');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new SsrfError('Only http:// and https:// URLs can be scanned.');
  }
  if (url.username || url.password) {
    throw new SsrfError('URLs with embedded credentials are not allowed.');
  }
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal')
  ) {
    throw new SsrfError('Local/internal hostnames cannot be scanned.');
  }
  if (net.isIP(host) && isBlockedIp(host)) {
    throw new SsrfError('Private or reserved IP addresses cannot be scanned.');
  }
  return url;
}

/**
 * Validate a URL and confirm every IP it resolves to is public.
 * Returns { url, addresses } for the fetch layer to use.
 */
async function assertPublicUrl(input, lookup = dns.lookup) {
  const url = parseAndValidateUrl(input);
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(host)) {
    return { url, addresses: [host] }; // already range-checked above
  }
  let records;
  try {
    records = await lookup(host, { all: true, verbatim: true });
  } catch {
    throw new SsrfError('Could not resolve the hostname.');
  }
  if (!records || records.length === 0) {
    throw new SsrfError('Could not resolve the hostname.');
  }
  for (const { address } of records) {
    if (isBlockedIp(address)) {
      throw new SsrfError('The hostname resolves to a private or reserved IP address.');
    }
  }
  return { url, addresses: records.map((r) => r.address) };
}

module.exports = {
  SsrfError,
  isBlockedIp,
  isBlockedIpv4,
  isBlockedIpv6,
  parseAndValidateUrl,
  assertPublicUrl,
};
