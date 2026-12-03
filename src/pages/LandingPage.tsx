import { useState } from 'react';
import { Link } from 'react-router-dom';
import { ShieldCheck, ArrowRight, Lock, FileCheck2, Network, ServerCog } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { WebShieldLogo } from '../components/WebShieldLogo';

const HERO_IMAGE = '/src/assets/images/hero_security_architecture_1796305058949.jpg';

const CAPABILITIES = [
  {
    index: '01.',
    title: 'HTTPS & TLS Certificate Inspection',
    summary:
      'Verifies TLS handshake reachability on port 443, certificate chain validity, expiration horizon, negotiated protocol version, and HTTP-to-HTTPS redirect enforcement.',
  },
  {
    index: '02.',
    title: 'HTTP Security Header Auditing',
    summary:
      'Evaluates Content-Security-Policy, Strict-Transport-Security, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy across live responses.',
  },
  {
    index: '03.',
    title: 'Cookie Attribute & Exposure Checks',
    summary:
      'Parses Set-Cookie directives for Secure, HttpOnly, and SameSite flags while detecting exposed Server and X-Powered-By version headers.',
  },
  {
    index: '04.',
    title: 'DNS & Restricted Port Verification',
    summary:
      'Resolves public IPv4, IPv6, MX, TXT, NS, SPF, and DMARC records, plus an opt-in, rate-limited TCP check against 10 predefined common ports.',
  },
];

const SCORING_ROWS = [
  { severity: 'Critical', deduction: '-25 points', examples: 'HTTPS unavailable, expired or untrusted TLS certificate' },
  { severity: 'High', deduction: '-15 points', examples: 'Missing CSP/HSTS, deprecated TLS 1.0/1.1, exposed database port' },
  { severity: 'Medium', deduction: '-8 points', examples: 'Missing X-Frame-Options/nosniff, HTTP without HTTPS redirect, X-Powered-By leak' },
  { severity: 'Low', deduction: '-3 points', examples: 'Missing Referrer-Policy or Permissions-Policy, incomplete SPF/DMARC' },
];

export function LandingPage() {
  const { isAuthenticated } = useAuth();
  const [imgFailed, setImgFailed] = useState(false);

  return (
    <div className="min-h-screen bg-[#060B16] text-slate-100 flex flex-col">
      {/* Three-Zone Top Bar */}
      <header className="border-b border-slate-800/80 bg-[#060B16]/95 backdrop-blur-md sticky top-0 z-40">
        <div className="max-w-7xl mx-auto px-6 py-4 flex items-center justify-between gap-8">
          <Link to="/" className="whitespace-nowrap shrink-0">
            <WebShieldLogo size="md" />
          </Link>

          <nav className="hidden md:flex items-center gap-7 text-sm font-medium text-slate-300">
            <a
              href="#capabilities"
              className="hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              Capabilities
            </a>
            <a
              href="#methodology"
              className="hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              Methodology
            </a>
            <a
              href="#scoring"
              className="hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              Scoring
            </a>
            <a
              href="#architecture"
              className="hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              Architecture
            </a>
          </nav>

          <div className="flex items-center shrink-0">
            <Link
              to={isAuthenticated ? '/app/overview' : '/login'}
              className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm transition-colors whitespace-nowrap shrink-0"
            >
              {isAuthenticated ? 'Open Console' : 'Sign In'}
            </Link>
          </div>
        </div>
      </header>

      <main className="flex-1">
        {/* Hero Section */}
        <section className="max-w-7xl mx-auto px-6 pt-12 pb-14 lg:pt-16 lg:pb-20">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 items-stretch">
            <div className="lg:col-span-6 flex flex-col justify-center">
              <p className="text-xs font-medium text-cyan-400 tracking-wide mb-4">
                WebShield · Assess. Identify. Improve.
              </p>
              <h1
                className="font-display font-bold text-white tracking-tight leading-[1.1] mb-5"
                style={{ fontSize: 'clamp(2.25rem, 4vw, 3.5rem)', textWrap: 'balance' }}
              >
                Non-destructive security posture assessment for modern web apps
              </h1>
              <p className="text-base sm:text-lg text-slate-300 leading-relaxed max-w-xl mb-8">
                Audit authorized domains for TLS configuration, HTTP security headers, cookie hardening,
                information disclosure, and DNS posture. Receive transparent scoring and downloadable
                PDF reports backed by SQLite persistence.
              </p>

              <div className="flex flex-wrap items-center gap-4">
                <Link
                  to={isAuthenticated ? '/app/assess' : '/register'}
                  className="inline-flex items-center gap-2 px-6 py-3 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm transition-colors whitespace-nowrap"
                >
                  <span>{isAuthenticated ? 'Run New Assessment' : 'Start Security Assessment'}</span>
                  <ArrowRight className="h-4 w-4" aria-hidden="true" />
                </Link>
                <a
                  href="#methodology"
                  className="px-5 py-3 rounded-lg border border-slate-700 hover:border-slate-500 text-slate-200 hover:text-white text-sm font-medium transition-colors whitespace-nowrap"
                >
                  Review Safeguards
                </a>
              </div>
            </div>

            <div className="lg:col-span-6 flex">
              <div className="relative w-full min-h-[280px] lg:h-full rounded-xl overflow-hidden border border-slate-800 bg-[#0B1426]">
                {!imgFailed ? (
                  <img
                    src={HERO_IMAGE}
                    alt="Precision obsidian and brushed titanium security architecture prism"
                    referrerPolicy="no-referrer"
                    onError={() => setImgFailed(true)}
                    className="w-full h-full object-cover"
                  />
                ) : (
                  <div className="w-full h-full flex flex-col items-center justify-center p-10 bg-gradient-to-br from-[#0B162C] via-[#0F1E3A] to-[#060B16]">
                    <ShieldCheck className="h-20 w-20 text-cyan-400 mb-4" aria-hidden="true" />
                    <p className="font-display text-lg font-semibold text-slate-200">
                      WebShield Security Assessment Engine
                    </p>
                  </div>
                )}
                <div
                  className="absolute inset-0 bg-gradient-to-t from-[#060B16]/85 via-[#060B16]/25 to-transparent"
                  aria-hidden="true"
                />
                <div className="absolute bottom-5 left-5 right-5 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-200">
                  <span>Passive HTTP/TLS Telemetry</span>
                  <span aria-hidden="true">·</span>
                  <span>SSRF DNS &amp; Redirect Guards</span>
                  <span aria-hidden="true">·</span>
                  <span>ReportLab / PDF Export</span>
                </div>
              </div>
            </div>
          </div>

          {/* 4-Column Structural Strip */}
          <div className="mt-12 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="rounded-xl border border-slate-800/90 bg-[#0B1324] p-5">
              <Lock className="h-5 w-5 text-cyan-400 mb-3" aria-hidden="true" />
              <p className="font-display font-semibold text-white text-sm">Authorized Targets Only</p>
              <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                Blocks localhost, RFC 1918 private networks, metadata IPs, and unsafe redirects before any probe.
              </p>
            </div>
            <div className="rounded-xl border border-slate-800/90 bg-[#0B1324] p-5">
              <Network className="h-5 w-5 text-cyan-400 mb-3" aria-hidden="true" />
              <p className="font-display font-semibold text-white text-sm">6 Verification Modules</p>
              <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                TLS certificates, HTTP headers, cookie flags, header leaks, DNS records, and opt-in common ports.
              </p>
            </div>
            <div className="rounded-xl border border-slate-800/90 bg-[#0B1324] p-5">
              <FileCheck2 className="h-5 w-5 text-cyan-400 mb-3" aria-hidden="true" />
              <p className="font-display font-semibold text-white text-sm">Academic PDF Reports</p>
              <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                Generates downloadable executive and technical PDF summaries from stored database findings.
              </p>
            </div>
            <div className="rounded-xl border border-slate-800/90 bg-[#0B1324] p-5">
              <ServerCog className="h-5 w-5 text-cyan-400 mb-3" aria-hidden="true" />
              <p className="font-display font-semibold text-white text-sm">Historical Comparison</p>
              <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                Tracks score progression across scans and compares resolved vs newly introduced findings.
              </p>
            </div>
          </div>
        </section>

        {/* Capabilities Section */}
        <section id="capabilities" className="border-t border-slate-800/80 bg-[#080F1E] py-16">
          <div className="max-w-7xl mx-auto px-6">
            <div className="max-w-2xl mb-10">
              <h2 className="font-display text-2xl sm:text-3xl font-bold text-white tracking-tight">
                Controlled Configuration Assessment Modules
              </h2>
              <p className="text-sm sm:text-base text-slate-400 mt-2 leading-relaxed">
                Every check runs against live target responses without brute-force attempts, fuzzing payloads,
                or invasive exploitation.
              </p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              {CAPABILITIES.map((cap) => (
                <div
                  key={cap.index}
                  className="rounded-xl border border-slate-800 bg-[#0B1324] p-6"
                >
                  <p className="font-mono text-xs font-medium text-cyan-400 mb-2">{cap.index}</p>
                  <h3 className="font-display text-lg font-semibold text-white mb-2">{cap.title}</h3>
                  <p className="text-sm text-slate-300 leading-relaxed">{cap.summary}</p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* Non-Destructive Methodology & SSRF Safeguards */}
        <section id="methodology" className="border-t border-slate-800/80 py-16">
          <div className="max-w-7xl mx-auto px-6 grid grid-cols-1 lg:grid-cols-12 gap-10 items-start">
            <div className="lg:col-span-5">
              <h2 className="font-display text-2xl sm:text-3xl font-bold text-white tracking-tight">
                Non-Destructive by Design
              </h2>
              <p className="text-sm sm:text-base text-slate-300 mt-3 leading-relaxed">
                WebShield enforces strict target validation before sending a single packet. Users must
                confirm ownership or written authorization for every domain assessed.
              </p>
            </div>

            <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-[#0B1324] divide-y divide-slate-800/80">
              <div className="p-5">
                <p className="font-semibold text-white text-sm">DNS Resolution &amp; Private Network Blocking</p>
                <p className="text-xs sm:text-sm text-slate-400 mt-1">
                  All A and AAAA records are resolved server-side and verified against RFC 1918, loopback,
                  link-local metadata (169.254.169.254), and CGNAT ranges prior to connection.
                </p>
              </div>
              <div className="p-5">
                <p className="font-semibold text-white text-sm">Manual Redirect Hop Revalidation</p>
                <p className="text-xs sm:text-sm text-slate-400 mt-1">
                  HTTP redirects are inspected hop-by-hop and re-validated through the DNS and IP filter
                  to prevent redirect-based server-side request forgery.
                </p>
              </div>
              <div className="p-5">
                <p className="font-semibold text-white text-sm">Opt-In Restricted Port Verification</p>
                <p className="text-xs sm:text-sm text-slate-400 mt-1">
                  Disabled by default. When explicitly enabled, probes only 10 predefined common ports with
                  short 1.1s TCP timeouts and sequential pacing.
                </p>
              </div>
            </div>
          </div>
        </section>

        {/* Scoring Methodology */}
        <section id="scoring" className="border-t border-slate-800/80 bg-[#080F1E] py-16">
          <div className="max-w-7xl mx-auto px-6">
            <div className="max-w-3xl mb-8">
              <h2 className="font-display text-2xl sm:text-3xl font-bold text-white tracking-tight">
                Proposed WebShield Risk Scoring Method
              </h2>
              <p className="text-sm sm:text-base text-slate-300 mt-2 leading-relaxed">
                Each assessment starts at <span className="font-mono text-cyan-400">100</span> points and
                applies transparent severity deductions (floored at 0). Risk tiers: 90–100 Low Risk,
                70–89 Moderate Risk, 40–69 High Risk, 0–39 Critical Risk. Note: This is a proposed
                WebShield academic scoring heuristic, not an industry-standard CVSS or compliance certification.
              </p>
            </div>

            <div className="overflow-x-auto rounded-xl border border-slate-800 bg-[#0B1324]">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-800 text-xs text-slate-400 bg-[#0E182D]">
                  <tr>
                    <th className="py-3.5 px-5 font-medium">Severity Tier</th>
                    <th className="py-3.5 px-5 font-medium">Score Deduction</th>
                    <th className="py-3.5 px-5 font-medium">Representative Findings</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {SCORING_ROWS.map((row) => (
                    <tr key={row.severity} className="hover:bg-slate-800/30">
                      <td className="py-3.5 px-5 font-semibold text-white">{row.severity}</td>
                      <td className="py-3.5 px-5 font-mono tabular-nums text-cyan-300">
                        {row.deduction}
                      </td>
                      <td className="py-3.5 px-5 text-slate-300">{row.examples}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>

        {/* Architecture */}
        <section id="architecture" className="border-t border-slate-800/80 py-16">
          <div className="max-w-7xl mx-auto px-6 flex flex-col md:flex-row items-start md:items-center justify-between gap-8">
            <div className="max-w-2xl">
              <h2 className="font-display text-2xl font-bold text-white tracking-tight">
                Full-Stack Architecture &amp; Django REST Integration
              </h2>
              <p className="text-sm sm:text-base text-slate-400 mt-2 leading-relaxed">
                Built with React, Tailwind CSS, Recharts, and Axios on the frontend, paired with
                relational SQLite storage, modular security engines, and PDF report generation.
              </p>
            </div>
            <Link
              to={isAuthenticated ? '/app/overview' : '/register'}
              className="inline-flex items-center gap-2 px-5 py-3 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm transition-colors whitespace-nowrap shrink-0"
            >
              <span>{isAuthenticated ? 'Go to Dashboard' : 'Create Assessor Account'}</span>
              <ArrowRight className="h-4 w-4" aria-hidden="true" />
            </Link>
          </div>
        </section>
      </main>

      <footer className="border-t border-slate-800/80 bg-[#050912] py-8">
        <div className="max-w-7xl mx-auto px-6 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-slate-400">
          <div className="flex items-center gap-3">
            <WebShieldLogo size="sm" />
            <span aria-hidden="true">·</span>
            <span>MCA Major Project — Web Application Security Risk Assessment System</span>
          </div>
          <div className="flex items-center gap-6">
            <Link to="/login" className="hover:text-white transition-colors">
              Sign In
            </Link>
            <Link to="/register" className="hover:text-white transition-colors">
              Register
            </Link>
          </div>
        </div>
      </footer>
    </div>
  );
}
