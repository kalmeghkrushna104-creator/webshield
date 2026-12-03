import React, { useEffect, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { ShieldCheck, Play, AlertTriangle, CheckCircle2, Loader2 } from 'lucide-react';
import { api, extractErrorMessage } from '../lib/api';
import { AppLayout } from '../components/AppLayout';
import { useToast } from '../context/ToastContext';
import type { Assessment, Website } from '../types';

const SCAN_STAGES = [
  'Validating URL & resolving public DNS records (SSRF Guard)',
  'Inspecting HTTPS availability & TLS certificate chain',
  'Auditing HTTP security headers & cookie flags',
  'Evaluating response header information disclosure',
  'Calculating WebShield risk score & generating PDF record',
];

function isBlockedLocalInput(raw: string): string | null {
  try {
    const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(raw.trim())
      ? raw.trim()
      : `https://${raw.trim()}`;
    const parsed = new URL(withScheme);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return 'Only http:// and https:// URLs are supported.';
    }
    const host = parsed.hostname.toLowerCase();
    if (
      host === 'localhost' ||
      host.endsWith('.localhost') ||
      host.endsWith('.local') ||
      host.endsWith('.internal') ||
      host === '127.0.0.1' ||
      host === '::1' ||
      host === '169.254.169.254' ||
      host.startsWith('10.') ||
      host.startsWith('192.168.') ||
      /^172\.(1[6-9]|2\d|3[0-1])\./.test(host)
    ) {
      return 'Localhost, private IP ranges, and internal network addresses are blocked.';
    }
    if (!host.includes('.')) {
      return 'Please enter a valid public domain name (e.g. https://example.com).';
    }
    return null;
  } catch {
    return 'Please enter a valid URL (e.g. https://example.com).';
  }
}

export function NewAssessmentPage() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const { notify } = useToast();

  const [url, setUrl] = useState(searchParams.get('url') || '');
  const [label, setLabel] = useState('');
  const [authorizedConfirmed, setAuthorizedConfirmed] = useState(false);
  const [savedWebsites, setSavedWebsites] = useState<Website[]>([]);

  const [checks, setChecks] = useState({
    https_tls: true,
    security_headers: true,
    cookies: true,
    info_disclosure: true,
    dns_info: true,
    port_assessment: false, // Disabled by default per project specification
  });

  const [running, setRunning] = useState(false);
  const [activeStage, setActiveStage] = useState(0);
  const [error, setError] = useState('');

  useEffect(() => {
    api
      .get<{ websites: Website[] }>('/websites')
      .then((res) => setSavedWebsites(res.data.websites))
      .catch(() => {
        // Non-blocking
      });
  }, []);

  useEffect(() => {
    if (!running) return;
    setActiveStage(0);
    const interval = setInterval(() => {
      setActiveStage((prev) => (prev < SCAN_STAGES.length - 1 ? prev + 1 : prev));
    }, 900);
    return () => clearInterval(interval);
  }, [running]);

  const handleToggle = (key: keyof typeof checks) => {
    setChecks((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');

    const clientCheck = isBlockedLocalInput(url);
    if (clientCheck) {
      setError(clientCheck);
      return;
    }

    if (!authorizedConfirmed) {
      setError('You must confirm ownership or explicit written authorization before scanning.');
      return;
    }

    if (!Object.values(checks).some(Boolean)) {
      setError('Select at least one security check module.');
      return;
    }

    setRunning(true);
    try {
      const res = await api.post<{ assessment: Assessment }>('/assessments', {
        url: url.trim(),
        label: label.trim(),
        authorized_confirmed: authorizedConfirmed,
        checks,
      });
      notify('success', `Assessment completed for ${res.data.assessment.hostname || url}.`);
      navigate(`/app/assessments/${res.data.assessment.id}`);
    } catch (err) {
      setError(extractErrorMessage(err, 'Assessment could not be completed.'));
    } finally {
      setRunning(false);
    }
  };

  return (
    <AppLayout
      title="New Website Assessment"
      subtitle="Run controlled, non-destructive configuration checks against an authorized public website."
    >
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <form
          onSubmit={handleSubmit}
          className="lg:col-span-8 rounded-xl border border-slate-800 bg-[#0B1324] p-6 space-y-6"
        >
          {error && (
            <div
              role="alert"
              className="rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm text-red-200"
            >
              {error}
            </div>
          )}

          {savedWebsites.length > 0 && (
            <div>
              <label htmlFor="saved-site-select" className="block text-xs font-medium text-slate-400 mb-1.5">
                Quick-Fill from Registered Websites
              </label>
              <select
                id="saved-site-select"
                value=""
                onChange={(e) => {
                  const chosen = savedWebsites.find((w) => String(w.id) === e.target.value);
                  if (chosen) {
                    setUrl(chosen.url);
                    setLabel(chosen.label);
                  }
                }}
                className="w-full rounded-lg border border-slate-700 bg-[#060B16] px-3.5 py-2.5 text-sm text-slate-200 focus:outline-none focus:border-cyan-400"
              >
                <option value="">Select a saved website...</option>
                {savedWebsites.map((w) => (
                  <option key={w.id} value={w.id}>
                    {w.label} ({w.url})
                  </option>
                ))}
              </select>
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <div className="sm:col-span-2">
              <label htmlFor="target-url" className="block text-sm font-medium text-slate-200 mb-1.5">
                Target Website URL
              </label>
              <input
                id="target-url"
                type="text"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://example.com"
                className="w-full rounded-lg border border-slate-700 bg-[#060B16] px-3.5 py-2.5 text-sm text-white font-mono placeholder-slate-500 focus:outline-none focus:border-cyan-400"
                disabled={running}
                required
              />
            </div>
            <div>
              <label htmlFor="target-label" className="block text-sm font-medium text-slate-200 mb-1.5">
                Workspace Label
              </label>
              <input
                id="target-label"
                type="text"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="Production Portal"
                className="w-full rounded-lg border border-slate-700 bg-[#060B16] px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-cyan-400"
                disabled={running}
              />
            </div>
          </div>

          {/* Check Modules */}
          <div>
            <h2 className="text-sm font-semibold text-white mb-3">Security Assessment Modules</h2>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {[
                {
                  key: 'https_tls' as const,
                  title: 'HTTPS / TLS Analysis',
                  desc: 'Certificate validity, expiry horizon, protocol version, and HTTP redirect.',
                },
                {
                  key: 'security_headers' as const,
                  title: 'Security Header Analysis',
                  desc: 'CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer & Permissions.',
                },
                {
                  key: 'cookies' as const,
                  title: 'Cookie Security Analysis',
                  desc: 'Checks Secure, HttpOnly, and SameSite attributes on Set-Cookie headers.',
                },
                {
                  key: 'info_disclosure' as const,
                  title: 'Information Disclosure',
                  desc: 'Detects exposed Server, X-Powered-By, and runtime version headers.',
                },
                {
                  key: 'dns_info' as const,
                  title: 'DNS / Domain Information',
                  desc: 'Public IPv4/IPv6 addresses, MX, NS, TXT, SPF, and DMARC posture.',
                },
              ].map((mod) => (
                <label
                  key={mod.key}
                  className={`flex items-start gap-3 rounded-lg border p-3.5 cursor-pointer transition-colors ${
                    checks[mod.key]
                      ? 'border-cyan-500/40 bg-cyan-500/5'
                      : 'border-slate-800 bg-[#060B16] opacity-75'
                  }`}
                >
                  <input
                    type="checkbox"
                    checked={checks[mod.key]}
                    onChange={() => handleToggle(mod.key)}
                    disabled={running}
                    className="mt-1 h-4 w-4 accent-cyan-500 rounded"
                  />
                  <div>
                    <p className="text-sm font-medium text-white">{mod.title}</p>
                    <p className="text-xs text-slate-400 mt-0.5 leading-relaxed">{mod.desc}</p>
                  </div>
                </label>
              ))}

              {/* Restricted Authorized Port Assessment (Disabled by default) */}
              <label
                className={`flex items-start gap-3 rounded-lg border p-3.5 cursor-pointer transition-colors ${
                  checks.port_assessment
                    ? 'border-amber-500/40 bg-amber-500/5'
                    : 'border-slate-800 bg-[#060B16]'
                }`}
              >
                <input
                  type="checkbox"
                  checked={checks.port_assessment}
                  onChange={() => handleToggle('port_assessment')}
                  disabled={running}
                  className="mt-1 h-4 w-4 accent-amber-500 rounded"
                />
                <div>
                  <p className="text-sm font-medium text-white">
                    Authorized Port Assessment <span className="text-xs text-amber-400">(Opt-In)</span>
                  </p>
                  <p className="text-xs text-slate-400 mt-0.5 leading-relaxed">
                    Disabled by default. Restricted TCP connect check on 10 predefined common ports with
                    1.1s timeout and rate limiting.
                  </p>
                </div>
              </label>
            </div>
          </div>

          {/* Authorization Confirmation */}
          <div className="rounded-lg border border-slate-700/80 bg-[#060B16] p-4">
            <label className="flex items-start gap-3 cursor-pointer">
              <input
                type="checkbox"
                checked={authorizedConfirmed}
                onChange={(e) => setAuthorizedConfirmed(e.target.checked)}
                disabled={running}
                className="mt-0.5 h-4 w-4 accent-cyan-500 rounded"
                required
              />
              <span className="text-xs sm:text-sm text-slate-200 leading-relaxed">
                I confirm that I own this website or hold explicit authorization to execute non-destructive
                security configuration checks against it.
              </span>
            </label>
          </div>

          <div className="flex items-center justify-end gap-3">
            <button
              type="submit"
              disabled={running}
              className="inline-flex items-center gap-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 font-semibold px-6 py-2.5 text-sm transition-colors"
            >
              {running ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                  <span>Running Security Checks...</span>
                </>
              ) : (
                <>
                  <Play className="h-4 w-4" aria-hidden="true" />
                  <span>Start Assessment</span>
                </>
              )}
            </button>
          </div>
        </form>

        {/* Live Execution Progress & Safeguards Panel */}
        <div className="lg:col-span-4 space-y-4">
          {running ? (
            <div className="rounded-xl border border-cyan-500/40 bg-[#0B1324] p-5">
              <div className="flex items-center gap-2.5 mb-4">
                <span className="h-2.5 w-2.5 rounded-full bg-cyan-400 animate-pulse" aria-hidden="true" />
                <h3 className="font-display text-sm font-semibold text-white">
                  Assessment in Progress
                </h3>
              </div>
              <div className="space-y-3">
                {SCAN_STAGES.map((stage, idx) => {
                  const done = idx < activeStage;
                  const active = idx === activeStage;
                  return (
                    <div key={stage} className="flex items-start gap-2.5 text-xs">
                      {done ? (
                        <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0 mt-0.5" aria-hidden="true" />
                      ) : active ? (
                        <Loader2 className="h-4 w-4 text-cyan-400 animate-spin shrink-0 mt-0.5" aria-hidden="true" />
                      ) : (
                        <span className="h-4 w-4 rounded-full border border-slate-700 shrink-0 mt-0.5" />
                      )}
                      <span className={done ? 'text-slate-300' : active ? 'text-white font-medium' : 'text-slate-500'}>
                        {stage}
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>
          ) : (
            <div className="rounded-xl border border-slate-800 bg-[#0B1324] p-5 space-y-3">
              <div className="flex items-center gap-2 text-cyan-400">
                <ShieldCheck className="h-5 w-5" aria-hidden="true" />
                <h3 className="font-display text-sm font-semibold text-white">SSRF &amp; Safety Controls</h3>
              </div>
              <p className="text-xs text-slate-400 leading-relaxed">
                WebShield enforces DNS resolution verification before connecting and re-validates every HTTP
                redirect hop. Loopback addresses, RFC 1918 subnets, cloud metadata endpoints, and unsafe
                schemes are strictly rejected.
              </p>
              <div className="pt-2 border-t border-slate-800 flex items-start gap-2 text-xs text-slate-400">
                <AlertTriangle className="h-4 w-4 text-amber-400 shrink-0 mt-0.5" aria-hidden="true" />
                <span>
                  No brute force, payload injection, or destructive exploitation is performed.
                </span>
              </div>
            </div>
          )}
        </div>
      </div>
    </AppLayout>
  );
}
