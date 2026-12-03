import tls from 'node:tls';
import dns from 'node:dns/promises';
import net from 'node:net';
import {
  isPublicIp,
  safeFetchWithRedirectValidation,
  type ValidatedTarget,
} from './ssrfGuard.ts';
import type { FindingInput } from './scoring.ts';

export interface SelectedChecks {
  https_tls: boolean;
  security_headers: boolean;
  cookies: boolean;
  info_disclosure: boolean;
  dns_info: boolean;
  port_assessment: boolean;
}

export interface ModuleStatus {
  status: 'passed' | 'warning' | 'failed' | 'unavailable' | 'skipped';
  summary: string;
  details: Record<string, unknown>;
}

export interface AssessmentExecutionResult {
  findings: FindingInput[];
  checkResults: Record<string, ModuleStatus>;
  finalUrl: string;
  resolvedIp: string;
}

const RESTRICTED_COMMON_PORTS: Array<{
  port: number;
  service: string;
  riskIfOpen: 'High' | 'Medium' | 'Low' | 'Info';
  note: string;
}> = [
  { port: 21, service: 'FTP', riskIfOpen: 'High', note: 'Cleartext file transfer protocol exposed publicly.' },
  { port: 22, service: 'SSH', riskIfOpen: 'Low', note: 'Remote shell port reachable from public internet.' },
  { port: 25, service: 'SMTP', riskIfOpen: 'Low', note: 'Mail transfer port exposed.' },
  { port: 53, service: 'DNS', riskIfOpen: 'Info', note: 'DNS service port open.' },
  { port: 80, service: 'HTTP', riskIfOpen: 'Info', note: 'Standard unencrypted web port.' },
  { port: 443, service: 'HTTPS', riskIfOpen: 'Info', note: 'Standard encrypted web port.' },
  { port: 3306, service: 'MySQL', riskIfOpen: 'High', note: 'Database port should not be publicly accessible.' },
  { port: 5432, service: 'PostgreSQL', riskIfOpen: 'High', note: 'Database port should not be publicly accessible.' },
  { port: 8080, service: 'HTTP-Alt', riskIfOpen: 'Medium', note: 'Alternate web/proxy port exposed.' },
  { port: 8443, service: 'HTTPS-Alt', riskIfOpen: 'Low', note: 'Alternate HTTPS admin port exposed.' },
];

async function inspectTlsCertificate(
  hostname: string,
  ip: string
): Promise<{
  available: boolean;
  authorized: boolean;
  authorizationError: string | null;
  protocol: string | null;
  cipher: string | null;
  subject: Record<string, string>;
  issuer: Record<string, string>;
  validFrom: string | null;
  validTo: string | null;
  daysRemaining: number | null;
  serialNumber: string | null;
  error?: string;
}> {
  if (!isPublicIp(ip)) {
    throw new Error('SSRF guard blocked non-public IP in TLS inspection.');
  }

  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: ip,
        port: 443,
        servername: hostname,
        rejectUnauthorized: false,
        timeout: 4500,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(false);
          const protocol = socket.getProtocol();
          const cipherInfo = socket.getCipher();
          const authorized = socket.authorized;
          const authError = socket.authorizationError
            ? String(socket.authorizationError)
            : null;

          let daysRemaining: number | null = null;
          if (cert?.valid_to) {
            const expiryMs = Date.parse(cert.valid_to);
            if (!Number.isNaN(expiryMs)) {
              daysRemaining = Math.floor((expiryMs - Date.now()) / (1000 * 60 * 60 * 24));
            }
          }

          socket.end();
          resolve({
            available: true,
            authorized,
            authorizationError: authError,
            protocol,
            cipher: cipherInfo?.name || null,
            subject: (cert?.subject as Record<string, string>) || {},
            issuer: (cert?.issuer as Record<string, string>) || {},
            validFrom: cert?.valid_from || null,
            validTo: cert?.valid_to || null,
            daysRemaining,
            serialNumber: cert?.serialNumber || null,
          });
        } catch (err) {
          socket.destroy();
          resolve({
            available: false,
            authorized: false,
            authorizationError: null,
            protocol: null,
            cipher: null,
            subject: {},
            issuer: {},
            validFrom: null,
            validTo: null,
            daysRemaining: null,
            serialNumber: null,
            error: err instanceof Error ? err.message : 'TLS inspection error',
          });
        }
      }
    );

    socket.on('timeout', () => {
      socket.destroy();
      resolve({
        available: false,
        authorized: false,
        authorizationError: null,
        protocol: null,
        cipher: null,
        subject: {},
        issuer: {},
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        serialNumber: null,
        error: 'TLS connection timed out on port 443.',
      });
    });

    socket.on('error', (err) => {
      socket.destroy();
      resolve({
        available: false,
        authorized: false,
        authorizationError: null,
        protocol: null,
        cipher: null,
        subject: {},
        issuer: {},
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        serialNumber: null,
        error: err.message,
      });
    });
  });
}

async function checkHttpAvailability(hostname: string): Promise<{
  reachable: boolean;
  redirectsToHttps: boolean;
  statusCode: number | null;
  location: string | null;
  error?: string;
}> {
  try {
    const res = await safeFetchWithRedirectValidation(`http://${hostname}/`, 4500, 0);
    // Note: maxRedirects 0 would throw on redirect; use manual single fetch via 1 redirect check
    return {
      reachable: true,
      redirectsToHttps: res.finalUrl.startsWith('https://'),
      statusCode: res.statusCode,
      location: res.finalUrl,
    };
  } catch (err) {
    // Let's probe without following redirects cleanly if it threw on maxRedirects=0
    if (err instanceof Error && err.message.includes('Exceeded maximum redirect')) {
      try {
        const resFollow = await safeFetchWithRedirectValidation(`http://${hostname}/`, 4500, 3);
        const firstHop = resFollow.redirectChain[0];
        return {
          reachable: true,
          redirectsToHttps:
            Boolean(firstHop?.location.startsWith('https://')) ||
            resFollow.finalUrl.startsWith('https://'),
          statusCode: firstHop?.status || resFollow.statusCode,
          location: firstHop?.location || resFollow.finalUrl,
        };
      } catch (innerErr) {
        return {
          reachable: false,
          redirectsToHttps: false,
          statusCode: null,
          location: null,
          error: innerErr instanceof Error ? innerErr.message : 'HTTP probe failed',
        };
      }
    }
    return {
      reachable: false,
      redirectsToHttps: false,
      statusCode: null,
      location: null,
      error: err instanceof Error ? err.message : 'HTTP unavailable',
    };
  }
}

async function probeSinglePort(ip: string, port: number, timeoutMs = 1100): Promise<'open' | 'closed' | 'timeout'> {
  if (!isPublicIp(ip)) {
    throw new Error('SSRF guard prevented non-public port check.');
  }
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;

    const finish = (state: 'open' | 'closed' | 'timeout') => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(state);
    };

    socket.setTimeout(timeoutMs);
    socket.on('connect', () => finish('open'));
    socket.on('timeout', () => finish('timeout'));
    socket.on('error', () => finish('closed'));

    socket.connect(port, ip);
  });
}

export async function executeSecurityAssessment(
  target: ValidatedTarget,
  checks: SelectedChecks
): Promise<AssessmentExecutionResult> {
  const findings: FindingInput[] = [];
  const checkResults: Record<string, ModuleStatus> = {};

  let fetchedResponse: Awaited<ReturnType<typeof safeFetchWithRedirectValidation>> | null = null;
  let fetchError: string | null = null;

  // Perform single primary HTTP/HTTPS fetch if any HTTP-based check is selected
  if (checks.security_headers || checks.cookies || checks.info_disclosure || checks.https_tls) {
    try {
      fetchedResponse = await safeFetchWithRedirectValidation(target.normalizedUrl, 7000, 5);
    } catch (err) {
      fetchError = err instanceof Error ? err.message : 'Unable to reach target web server.';
    }
  }

  const finalUrl = fetchedResponse?.finalUrl || target.normalizedUrl;
  const resolvedIp = fetchedResponse?.resolvedTarget.primaryIp || target.primaryIp;
  const isHttpsFinal = finalUrl.startsWith('https://');

  // A. HTTPS / TLS Analysis
  if (checks.https_tls) {
    try {
      const [tlsInfo, httpInfo] = await Promise.all([
        inspectTlsCertificate(target.hostname, resolvedIp),
        checkHttpAvailability(target.hostname),
      ]);

      if (!tlsInfo.available) {
        findings.push({
          category: 'HTTPS / TLS',
          title: 'HTTPS Service Unavailable on Port 443',
          severity: 'Critical',
          status: 'Open',
          description:
            'The target domain did not complete a TLS handshake on port 443, leaving traffic exposed to interception.',
          evidence: tlsInfo.error || 'TLS handshake failed on port 443.',
          recommendation:
            'Enable HTTPS on port 443 with a valid TLS certificate (e.g., Let’s Encrypt or commercial CA) and redirect all HTTP traffic to HTTPS.',
        });
        checkResults.https_tls = {
          status: 'failed',
          summary: 'HTTPS unavailable on port 443.',
          details: { tls: tlsInfo, http: httpInfo },
        };
      } else {
        let tlsStatus: 'passed' | 'warning' | 'failed' = 'passed';

        if (!tlsInfo.authorized) {
          tlsStatus = 'failed';
          findings.push({
            category: 'HTTPS / TLS',
            title: 'Invalid or Untrusted TLS Certificate',
            severity: 'Critical',
            status: 'Open',
            description:
              'The TLS certificate could not be verified against trusted root authorities or has expired/mismatched hostname.',
            evidence: `Authorization error: ${tlsInfo.authorizationError || 'Unknown certificate validation failure'} | ValidTo: ${tlsInfo.validTo || 'N/A'}`,
            recommendation:
              'Install a valid certificate signed by a trusted Certificate Authority matching the target domain and intermediate chain.',
          });
        } else if (tlsInfo.daysRemaining !== null && tlsInfo.daysRemaining <= 0) {
          tlsStatus = 'failed';
          findings.push({
            category: 'HTTPS / TLS',
            title: 'Expired TLS Certificate',
            severity: 'Critical',
            status: 'Open',
            description: 'The server TLS certificate has expired.',
            evidence: `Expired on ${tlsInfo.validTo} (${tlsInfo.daysRemaining} days remaining).`,
            recommendation: 'Renew and deploy a valid TLS certificate immediately and configure automated renewal.',
          });
        } else if (tlsInfo.daysRemaining !== null && tlsInfo.daysRemaining <= 30) {
          tlsStatus = 'warning';
          findings.push({
            category: 'HTTPS / TLS',
            title: 'TLS Certificate Expiring Soon',
            severity: 'Medium',
            status: 'Open',
            description: 'The TLS certificate will expire within 30 days.',
            evidence: `Valid until ${tlsInfo.validTo} (${tlsInfo.daysRemaining} days remaining).`,
            recommendation: 'Renew the TLS certificate before expiration and automate certificate lifecycle management.',
          });
        }

        if (tlsInfo.protocol && (tlsInfo.protocol === 'TLSv1' || tlsInfo.protocol === 'TLSv1.1')) {
          tlsStatus = 'failed';
          findings.push({
            category: 'HTTPS / TLS',
            title: `Deprecated TLS Protocol Negotiated (${tlsInfo.protocol})`,
            severity: 'High',
            status: 'Open',
            description: 'The server negotiated an obsolete TLS protocol version vulnerable to known cryptographic weaknesses.',
            evidence: `Negotiated protocol: ${tlsInfo.protocol} | Cipher: ${tlsInfo.cipher || 'N/A'}`,
            recommendation: 'Disable TLS 1.0 and TLS 1.1 on the web server/load balancer and enforce TLS 1.2 and TLS 1.3.',
          });
        }

        if (httpInfo.reachable && !httpInfo.redirectsToHttps) {
          if (tlsStatus === 'passed') tlsStatus = 'warning';
          findings.push({
            category: 'HTTPS / TLS',
            title: 'HTTP Does Not Redirect to HTTPS',
            severity: 'Medium',
            status: 'Open',
            description:
              'Port 80 (HTTP) responded without redirecting visitors to an encrypted HTTPS URL.',
            evidence: `HTTP status: ${httpInfo.statusCode} | Resolved location: ${httpInfo.location || 'None'}`,
            recommendation: 'Configure a permanent 301 or 308 redirect from http:// to https:// across all paths.',
          });
        }

        checkResults.https_tls = {
          status: tlsStatus,
          summary: tlsInfo.authorized
            ? `Valid ${tlsInfo.protocol || 'TLS'} certificate (${tlsInfo.daysRemaining ?? '?'} days remaining).`
            : `Certificate validation issue: ${tlsInfo.authorizationError || 'Untrusted'}.`,
          details: { tls: tlsInfo, http: httpInfo },
        };
      }
    } catch (err) {
      checkResults.https_tls = {
        status: 'unavailable',
        summary: err instanceof Error ? err.message : 'TLS check unavailable.',
        details: {},
      };
    }
  } else {
    checkResults.https_tls = { status: 'skipped', summary: 'Not selected for this assessment.', details: {} };
  }

  // B. Security Header Analysis
  if (checks.security_headers) {
    if (!fetchedResponse) {
      checkResults.security_headers = {
        status: 'unavailable',
        summary: fetchError || 'Target HTTP endpoint unreachable.',
        details: {},
      };
    } else {
      const h = fetchedResponse.headers;
      const csp = h.get('content-security-policy');
      const hsts = h.get('strict-transport-security');
      const xfo = h.get('x-frame-options');
      const xcto = h.get('x-content-type-options');
      const referrer = h.get('referrer-policy');
      const permissions = h.get('permissions-policy');

      const headerReport = {
        'Content-Security-Policy': csp || null,
        'Strict-Transport-Security': hsts || null,
        'X-Frame-Options': xfo || null,
        'X-Content-Type-Options': xcto || null,
        'Referrer-Policy': referrer || null,
        'Permissions-Policy': permissions || null,
      };

      let missingCount = 0;

      if (!csp) {
        missingCount++;
        findings.push({
          category: 'Security Headers',
          title: 'Missing Content-Security-Policy (CSP) Header',
          severity: 'High',
          status: 'Open',
          description:
            'No Content-Security-Policy header was detected. CSP mitigates cross-site scripting (XSS) and unauthorized script execution.',
          evidence: `HTTP ${fetchedResponse.statusCode} response from ${finalUrl} lacked Content-Security-Policy.`,
          recommendation:
            "Define a restrictive Content-Security-Policy header (e.g., default-src 'self'; object-src 'none'; frame-ancestors 'self').",
        });
      }

      if (isHttpsFinal && !hsts) {
        missingCount++;
        findings.push({
          category: 'Security Headers',
          title: 'Missing Strict-Transport-Security (HSTS) Header',
          severity: 'High',
          status: 'Open',
          description:
            'HSTS instructs browsers to only connect via HTTPS, preventing protocol downgrade and SSL-stripping attacks.',
          evidence: `HTTPS response from ${finalUrl} did not include Strict-Transport-Security.`,
          recommendation:
            'Add Strict-Transport-Security: max-age=31536000; includeSubDomains to HTTPS responses.',
        });
      }

      const hasFrameAncestors = Boolean(csp && /frame-ancestors/i.test(csp));
      if (!xfo && !hasFrameAncestors) {
        missingCount++;
        findings.push({
          category: 'Security Headers',
          title: 'Missing Clickjacking Protection (X-Frame-Options)',
          severity: 'Medium',
          status: 'Open',
          description:
            'Neither X-Frame-Options nor CSP frame-ancestors was present, leaving pages potentially embeddable in third-party iframes.',
          evidence: 'X-Frame-Options header missing and no frame-ancestors directive in CSP.',
          recommendation: "Set X-Frame-Options: DENY (or SAMEORIGIN) and include frame-ancestors 'self' in CSP.",
        });
      }

      if (!xcto || xcto.toLowerCase().trim() !== 'nosniff') {
        missingCount++;
        findings.push({
          category: 'Security Headers',
          title: 'Missing or Misconfigured X-Content-Type-Options Header',
          severity: 'Medium',
          status: 'Open',
          description:
            'Without X-Content-Type-Options: nosniff, browsers may MIME-sniff responses away from declared Content-Type.',
          evidence: `Observed X-Content-Type-Options: ${xcto || 'Not present'}`,
          recommendation: 'Return X-Content-Type-Options: nosniff on all HTTP responses.',
        });
      }

      if (!referrer) {
        missingCount++;
        findings.push({
          category: 'Security Headers',
          title: 'Missing Referrer-Policy Header',
          severity: 'Low',
          status: 'Open',
          description:
            'No Referrer-Policy header was returned, which can leak full URL paths or query parameters to third-party origins.',
          evidence: 'Referrer-Policy header absent in response.',
          recommendation: 'Configure Referrer-Policy: strict-origin-when-cross-origin.',
        });
      }

      if (!permissions) {
        missingCount++;
        findings.push({
          category: 'Security Headers',
          title: 'Missing Permissions-Policy Header',
          severity: 'Low',
          status: 'Open',
          description:
            'Permissions-Policy restricts browser access to sensitive APIs (camera, microphone, geolocation) by embedded scripts.',
          evidence: 'Permissions-Policy header absent in response.',
          recommendation: 'Add a Permissions-Policy header disabling unused browser features (e.g., geolocation=(), camera=()).',
        });
      }

      checkResults.security_headers = {
        status: missingCount === 0 ? 'passed' : missingCount <= 2 ? 'warning' : 'failed',
        summary:
          missingCount === 0
            ? 'All 6 core HTTP security headers are configured.'
            : `${missingCount} of 6 recommended security headers missing or misconfigured.`,
        details: {
          statusCode: fetchedResponse.statusCode,
          finalUrl,
          headers: headerReport,
        },
      };
    }
  } else {
    checkResults.security_headers = { status: 'skipped', summary: 'Not selected for this assessment.', details: {} };
  }

  // C. Cookie Security Analysis
  if (checks.cookies) {
    if (!fetchedResponse) {
      checkResults.cookies = {
        status: 'unavailable',
        summary: fetchError || 'Target HTTP endpoint unreachable.',
        details: {},
      };
    } else {
      const rawCookies = fetchedResponse.setCookieHeaders;
      const parsedCookies = rawCookies.map((raw) => {
        const segments = raw.split(';').map((s) => s.trim());
        const [nameVal] = segments;
        const eqIdx = nameVal.indexOf('=');
        const name = eqIdx > 0 ? nameVal.slice(0, eqIdx).trim() : nameVal;
        const attrsLower = segments.slice(1).map((a) => a.toLowerCase());
        const hasSecure = attrsLower.includes('secure');
        const hasHttpOnly = attrsLower.includes('httponly');
        const sameSiteAttr = attrsLower.find((a) => a.startsWith('samesite='));
        const sameSite = sameSiteAttr ? sameSiteAttr.split('=')[1] : null;
        return { name, hasSecure, hasHttpOnly, sameSite };
      });

      if (parsedCookies.length === 0) {
        checkResults.cookies = {
          status: 'passed',
          summary: 'No Set-Cookie headers were returned on the initial GET request.',
          details: { cookies: [] },
        };
      } else {
        let issues = 0;
        for (const c of parsedCookies) {
          const missing: string[] = [];
          if (!c.hasSecure) missing.push('Secure');
          if (!c.hasHttpOnly) missing.push('HttpOnly');
          if (!c.sameSite) missing.push('SameSite');

          if (missing.length > 0) {
            issues++;
            const isSensitiveName = /sess|token|auth|sid|jwt|csrf|id/i.test(c.name);
            const severity = !c.hasSecure && isHttpsFinal ? 'High' : isSensitiveName ? 'High' : 'Medium';
            findings.push({
              category: 'Cookie Security',
              title: `Cookie "${c.name}" Missing Security Attributes (${missing.join(', ')})`,
              severity,
              status: 'Open',
              description:
                'Cookies missing Secure, HttpOnly, or SameSite attributes increase exposure to network interception, XSS theft, or CSRF.',
              evidence: `Cookie: ${c.name} | Secure=${c.hasSecure} | HttpOnly=${c.hasHttpOnly} | SameSite=${c.sameSite || 'missing'}`,
              recommendation:
                'Set Secure, HttpOnly, and SameSite=Lax (or Strict/None with Secure) on all session and authentication cookies.',
            });
          }
        }

        checkResults.cookies = {
          status: issues === 0 ? 'passed' : 'warning',
          summary:
            issues === 0
              ? `Analyzed ${parsedCookies.length} cookie(s); all security flags present.`
              : `${issues} of ${parsedCookies.length} cookie(s) missing recommended security attributes.`,
          details: { cookies: parsedCookies },
        };
      }
    }
  } else {
    checkResults.cookies = { status: 'skipped', summary: 'Not selected for this assessment.', details: {} };
  }

  // D. Information Disclosure
  if (checks.info_disclosure) {
    if (!fetchedResponse) {
      checkResults.info_disclosure = {
        status: 'unavailable',
        summary: fetchError || 'Target HTTP endpoint unreachable.',
        details: {},
      };
    } else {
      const h = fetchedResponse.headers;
      const exposed: Array<{ header: string; value: string }> = [];
      for (const headerName of ['server', 'x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version', 'x-generator', 'via']) {
        const val = h.get(headerName);
        if (val) exposed.push({ header: headerName, value: val });
      }

      let disclosureIssues = 0;
      for (const item of exposed) {
        const hasVersionNumber = /\d+\.\d+/.test(item.value);
        if (item.header === 'x-powered-by' || item.header.startsWith('x-aspnet') || hasVersionNumber) {
          disclosureIssues++;
          findings.push({
            category: 'Information Disclosure',
            title: `Technology Header Exposed (${item.header})`,
            severity: item.header === 'x-powered-by' || item.header.startsWith('x-aspnet') ? 'Medium' : 'Low',
            status: 'Open',
            description:
              'Response headers expose underlying server software or framework versions, aiding reconnaissance for targeted vulnerabilities.',
            evidence: `${item.header}: ${item.value}`,
            recommendation: `Suppress or strip the "${item.header}" header in your web server, reverse proxy, or application middleware.`,
          });
        }
      }

      checkResults.info_disclosure = {
        status: disclosureIssues === 0 ? 'passed' : 'warning',
        summary:
          exposed.length === 0
            ? 'No server or framework fingerprinting headers detected.'
            : `${exposed.length} technology header(s) observed (${disclosureIssues} exposing version/runtime details).`,
        details: { exposedHeaders: exposed },
      };
    }
  } else {
    checkResults.info_disclosure = { status: 'skipped', summary: 'Not selected for this assessment.', details: {} };
  }

  // E. DNS / Domain Information
  if (checks.dns_info) {
    try {
      const [aRecords, aaaaRecords, mxRecords, txtRecords, nsRecords, cnameRecords, dmarcRecords] =
        await Promise.all([
          dns.resolve4(target.hostname).catch(() => []),
          dns.resolve6(target.hostname).catch(() => []),
          dns.resolveMx(target.hostname).catch(() => []),
          dns.resolveTxt(target.hostname).catch(() => []),
          dns.resolveNs(target.hostname).catch(() => []),
          dns.resolveCname(target.hostname).catch(() => []),
          dns.resolveTxt(`_dmarc.${target.hostname}`).catch(() => []),
        ]);

      const flatTxt = txtRecords.map((r) => r.join(''));
      const flatDmarc = dmarcRecords.map((r) => r.join(''));
      const hasSpf = flatTxt.some((t) => t.toLowerCase().includes('v=spf1'));
      const hasDmarc = flatDmarc.some((t) => t.toLowerCase().includes('v=dmarc1'));

      if (mxRecords.length > 0 && (!hasSpf || !hasDmarc)) {
        findings.push({
          category: 'DNS / Domain',
          title: 'Incomplete Email Authentication DNS Records (SPF / DMARC)',
          severity: 'Low',
          status: 'Open',
          description:
            'The domain publishes MX mail records without complete SPF and DMARC policies, increasing domain spoofing risk.',
          evidence: `MX count: ${mxRecords.length} | SPF present: ${hasSpf} | DMARC present: ${hasDmarc}`,
          recommendation:
            'Publish valid SPF (v=spf1) and DMARC (v=DMARC1) TXT records to protect domain email reputation.',
        });
      }

      checkResults.dns_info = {
        status: 'passed',
        summary: `Resolved ${aRecords.length} IPv4, ${aaaaRecords.length} IPv6, ${mxRecords.length} MX, and ${nsRecords.length} NS records.`,
        details: {
          hostname: target.hostname,
          publicIps: target.resolvedIps,
          a: aRecords,
          aaaa: aaaaRecords,
          mx: mxRecords,
          txt: flatTxt.slice(0, 10),
          ns: nsRecords,
          cname: cnameRecords,
          hasSpf,
          hasDmarc,
        },
      };
    } catch (err) {
      checkResults.dns_info = {
        status: 'unavailable',
        summary: err instanceof Error ? err.message : 'DNS lookup failed.',
        details: {},
      };
    }
  } else {
    checkResults.dns_info = { status: 'skipped', summary: 'Not selected for this assessment.', details: {} };
  }

  // F. Optional Restricted Authorized Port Assessment (Disabled by Default)
  if (checks.port_assessment) {
    try {
      if (!isPublicIp(resolvedIp)) {
        throw new Error('Port assessment rejected non-public IP address.');
      }

      const portResults: Array<{ port: number; service: string; state: string; note: string }> = [];
      for (const entry of RESTRICTED_COMMON_PORTS) {
        const state = await probeSinglePort(resolvedIp, entry.port, 1100);
        portResults.push({
          port: entry.port,
          service: entry.service,
          state,
          note: entry.note,
        });

        if (state === 'open' && (entry.riskIfOpen === 'High' || entry.riskIfOpen === 'Medium' || entry.riskIfOpen === 'Low')) {
          findings.push({
            category: 'Authorized Ports',
            title: `Publicly Reachable ${entry.service} Port (${entry.port}/TCP)`,
            severity: entry.riskIfOpen,
            status: 'Open',
            description: entry.note,
            evidence: `Authorized TCP connect succeeded to ${resolvedIp}:${entry.port}.`,
            recommendation: `Restrict port ${entry.port} (${entry.service}) using firewall allowlists or private VPN access if not strictly required publicly.`,
          });
        }

        // Gentle pacing to avoid aggressive scanning
        await new Promise((r) => setTimeout(r, 80));
      }

      const openPorts = portResults.filter((p) => p.state === 'open');
      checkResults.port_assessment = {
        status: openPorts.some((p) => [21, 3306, 5432].includes(p.port)) ? 'failed' : 'passed',
        summary: `Checked ${portResults.length} predefined common ports; ${openPorts.length} open (${openPorts.map((p) => p.port).join(', ') || 'none'}).`,
        details: { targetIp: resolvedIp, ports: portResults },
      };
    } catch (err) {
      checkResults.port_assessment = {
        status: 'unavailable',
        summary: err instanceof Error ? err.message : 'Port assessment unavailable.',
        details: {},
      };
    }
  } else {
    checkResults.port_assessment = {
      status: 'skipped',
      summary: 'Disabled by default (requires explicit opt-in).',
      details: {},
    };
  }

  return {
    findings,
    checkResults,
    finalUrl,
    resolvedIp,
  };
}
