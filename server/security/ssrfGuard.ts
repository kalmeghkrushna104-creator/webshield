import dns from 'node:dns/promises';
import net from 'node:net';

export interface ValidatedTarget {
  normalizedUrl: string;
  hostname: string;
  protocol: 'http:' | 'https:';
  port: number;
  resolvedIps: string[];
  primaryIp: string;
}

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata',
  'metadata.google.internal',
  'metadata.aws.internal',
  '169.254.169.254',
]);

const BLOCKED_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.localdomain',
  '.home.arpa',
  '.lan',
  '.corp',
  '.intranet',
];

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let result = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const num = Number(part);
    if (num < 0 || num > 255) return null;
    result = (result << 8) | num;
  }
  return result >>> 0;
}

function inCidr4(ipInt: number, baseStr: string, prefixLen: number): boolean {
  const baseInt = ipv4ToInt(baseStr);
  if (baseInt === null) return false;
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

export function isPublicIp(rawIp: string): boolean {
  const ip = rawIp.split('%')[0].trim().toLowerCase();
  const version = net.isIP(ip);
  if (version === 0) return false;

  if (version === 4) {
    const ipInt = ipv4ToInt(ip);
    if (ipInt === null) return false;
    const blockedRanges: Array<[string, number]> = [
      ['0.0.0.0', 8],       // Current network
      ['10.0.0.0', 8],      // RFC1918 Private
      ['100.64.0.0', 10],   // CGNAT RFC6598
      ['127.0.0.0', 8],     // Loopback
      ['169.254.0.0', 16],  // Link-local / Cloud metadata
      ['172.16.0.0', 12],   // RFC1918 Private
      ['192.0.0.0', 24],    // IETF Protocol Assignments
      ['192.0.2.0', 24],    // TEST-NET-1
      ['192.88.99.0', 24],  // 6to4 Relay Anycast
      ['192.168.0.0', 16],  // RFC1918 Private
      ['198.18.0.0', 15],   // Benchmarking
      ['198.51.100.0', 24], // TEST-NET-2
      ['203.0.113.0', 24],  // TEST-NET-3
      ['224.0.0.0', 4],     // Multicast
      ['240.0.0.0', 4],     // Reserved / Broadcast
    ];
    for (const [base, prefix] of blockedRanges) {
      if (inCidr4(ipInt, base, prefix)) return false;
    }
    return true;
  }

  // IPv6 validation
  if (ip === '::' || ip === '::1') return false;

  // Handle IPv4-mapped IPv6 (e.g., ::ffff:127.0.0.1 or ::ffff:7f00:1)
  if (ip.startsWith('::ffff:')) {
    const mapped = ip.slice(7);
    if (net.isIP(mapped) === 4) {
      return isPublicIp(mapped);
    }
    // Hex form like ::ffff:7f00:0001
    const hexParts = mapped.split(':');
    if (hexParts.length === 2) {
      const hi = parseInt(hexParts[0], 16);
      const lo = parseInt(hexParts[1], 16);
      if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
        const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
        return isPublicIp(ipv4);
      }
    }
    return false;
  }

  // Block ULA (fc00::/7), Link-Local (fe80::/10), Multicast (ff00::/8), Documentation (2001:db8::/32)
  const firstSegmentHex = ip.split(':')[0] || '0';
  const firstWord = parseInt(firstSegmentHex, 16);
  if (Number.isNaN(firstWord)) return false;

  if ((firstWord & 0xfe00) === 0xfc00) return false; // fc00::/7 ULA
  if ((firstWord & 0xffc0) === 0xfe80) return false; // fe80::/10 link-local
  if ((firstWord & 0xff00) === 0xff00) return false; // ff00::/8 multicast
  if (ip.startsWith('2001:db8:')) return false;      // documentation
  if (ip.startsWith('fec0:')) return false;          // deprecated site-local

  return true;
}

export function normalizeTargetUrl(rawInput: string): URL {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error('Please enter a website URL.');
  }
  const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    throw new Error('Invalid URL format. Example: https://example.com');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only HTTP and HTTPS protocols are permitted.');
  }

  if (parsed.username || parsed.password) {
    throw new Error('Embedded credentials in URLs are not allowed.');
  }

  if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
    throw new Error('Only standard web ports (80 and 443) are permitted for URL targets.');
  }

  return parsed;
}

export async function validateAndResolveTarget(rawInput: string): Promise<ValidatedTarget> {
  const parsed = normalizeTargetUrl(rawInput);
  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');

  if (!hostname) {
    throw new Error('Target hostname is missing.');
  }

  if (BLOCKED_HOSTNAMES.has(hostname)) {
    throw new Error(`Target "${hostname}" is blocked by SSRF policy (local or metadata host).`);
  }

  for (const suffix of BLOCKED_SUFFIXES) {
    if (hostname.endsWith(suffix)) {
      throw new Error(`Target "${hostname}" is blocked by SSRF policy (internal domain).`);
    }
  }

  // If literal IP address
  if (net.isIP(hostname) !== 0) {
    if (!isPublicIp(hostname)) {
      throw new Error(`Target IP "${hostname}" is a private, loopback, or reserved address.`);
    }
    return {
      normalizedUrl: parsed.toString(),
      hostname,
      protocol: parsed.protocol as 'http:' | 'https:',
      port: parsed.port ? Number(parsed.port) : parsed.protocol === 'https:' ? 443 : 80,
      resolvedIps: [hostname],
      primaryIp: hostname,
    };
  }

  // Require at least one dot for public domain names
  if (!hostname.includes('.')) {
    throw new Error('Single-label internal hostnames are not permitted.');
  }

  // Resolve DNS records and verify ALL returned IPs are public
  let records: Array<{ address: string; family: number }>;
  try {
    records = await dns.lookup(hostname, { all: true, verbatim: true });
  } catch {
    throw new Error(`DNS resolution failed for "${hostname}". Verify the domain exists.`);
  }

  if (!records || records.length === 0) {
    throw new Error(`No DNS address records found for "${hostname}".`);
  }

  const resolvedIps: string[] = [];
  for (const rec of records) {
    if (!isPublicIp(rec.address)) {
      throw new Error(
        `SSRF protection blocked "${hostname}": resolved to non-public IP (${rec.address}).`
      );
    }
    resolvedIps.push(rec.address);
  }

  // Prefer IPv4 when available for compatibility, fallback to first resolved IP
  const ipv4 = resolvedIps.find((ip) => net.isIP(ip) === 4);

  return {
    normalizedUrl: parsed.toString(),
    hostname,
    protocol: parsed.protocol as 'http:' | 'https:',
    port: parsed.port ? Number(parsed.port) : parsed.protocol === 'https:' ? 443 : 80,
    resolvedIps,
    primaryIp: ipv4 || resolvedIps[0],
  };
}

export interface SafeFetchResult {
  finalUrl: string;
  statusCode: number;
  headers: Headers;
  setCookieHeaders: string[];
  redirectChain: Array<{ url: string; status: number; location: string }>;
  resolvedTarget: ValidatedTarget;
}

export async function safeFetchWithRedirectValidation(
  rawUrl: string,
  timeoutMs = 7000,
  maxRedirects = 5
): Promise<SafeFetchResult> {
  let currentUrl = rawUrl;
  const redirectChain: Array<{ url: string; status: number; location: string }> = [];
  let lastValidated: ValidatedTarget | null = null;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const validated = await validateAndResolveTarget(currentUrl);
    lastValidated = validated;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    let response: Response;
    try {
      response = await fetch(validated.normalizedUrl, {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': 'WebShield-Security-Assessor/1.0 (+Non-Destructive-Audit)',
          Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        },
      });
    } finally {
      clearTimeout(timer);
    }

    // Cancel body download immediately since we only inspect headers & status
    try {
      await response.body?.cancel();
    } catch {
      // ignore body cancel error
    }

    const isRedirect = response.status >= 300 && response.status < 400;
    const location = response.headers.get('location');

    if (isRedirect && location) {
      let nextUrl: string;
      try {
        nextUrl = new URL(location, validated.normalizedUrl).toString();
      } catch {
        throw new Error(`Unsafe or malformed redirect Location header: ${location}`);
      }
      // Validate next hop immediately against SSRF policy
      await validateAndResolveTarget(nextUrl);

      redirectChain.push({
        url: validated.normalizedUrl,
        status: response.status,
        location: nextUrl,
      });

      if (hop === maxRedirects) {
        throw new Error(`Exceeded maximum redirect hops (${maxRedirects}).`);
      }

      currentUrl = nextUrl;
      continue;
    }

    const rawSetCookies =
      typeof response.headers.getSetCookie === 'function'
        ? response.headers.getSetCookie()
        : response.headers.get('set-cookie')
          ? [response.headers.get('set-cookie') as string]
          : [];

    return {
      finalUrl: validated.normalizedUrl,
      statusCode: response.status,
      headers: response.headers,
      setCookieHeaders: rawSetCookies,
      redirectChain,
      resolvedTarget: lastValidated,
    };
  }

  throw new Error('Unexpected redirect resolution termination.');
}
