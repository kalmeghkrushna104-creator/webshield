import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ChevronDown, ChevronRight, Download, ArrowLeft, CheckCircle2, Info } from 'lucide-react';
import { api, extractErrorMessage } from '../lib/api';
import { AppLayout } from '../components/AppLayout';
import { ModuleStatusIndicator, RiskLevelText, SeverityIndicator } from '../components/RiskIndicators';
import { useToast } from '../context/ToastContext';
import type { Assessment, ModuleCheckResult, SecurityFinding } from '../types';

function CircularScoreGauge({ score, riskLevel }: { score: number; riskLevel: string }) {
  const radius = 54;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (Math.max(0, Math.min(100, score)) / 100) * circumference;

  const strokeColor =
    score >= 90 ? '#10B981' : score >= 70 ? '#EAB308' : score >= 40 ? '#F97316' : '#EF4444';

  return (
    <div className="flex flex-col items-center">
      <div className="relative h-36 w-36 flex items-center justify-center">
        <svg className="h-36 w-36 -rotate-90" viewBox="0 0 128 128" aria-label={`Security Score ${score} out of 100`}>
          <circle
            cx="64"
            cy="64"
            r={radius}
            fill="none"
            stroke="#1E293B"
            strokeWidth="10"
          />
          <circle
            cx="64"
            cy="64"
            r={radius}
            fill="none"
            stroke={strokeColor}
            strokeWidth="10"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            className="transition-all duration-500"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="font-mono text-3xl font-bold text-white tabular-nums">{score}</span>
          <span className="text-xs text-slate-400">/ 100</span>
        </div>
      </div>
      <div className="mt-2">
        <RiskLevelText level={riskLevel} />
      </div>
    </div>
  );
}

const MODULE_LABELS: Record<string, string> = {
  https_tls: 'HTTPS / TLS Configuration',
  security_headers: 'Security Header Analysis',
  cookies: 'Cookie Security Analysis',
  info_disclosure: 'Information Disclosure',
  dns_info: 'DNS / Domain Information',
  port_assessment: 'Authorized Port Assessment',
};

export function AssessmentResultPage() {
  const { id } = useParams<{ id: string }>();
  const { notify } = useToast();

  const [assessment, setAssessment] = useState<Assessment | null>(null);
  const [findings, setFindings] = useState<SecurityFinding[]>([]);
  const [expandedIds, setExpandedIds] = useState<Record<number, boolean>>({});
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [downloading, setDownloading] = useState(false);

  useEffect(() => {
    let active = true;
    setLoading(true);
    api
      .get<{ assessment: Assessment; findings: SecurityFinding[] }>(`/assessments/${id}`)
      .then((res) => {
        if (!active) return;
        setAssessment(res.data.assessment);
        setFindings(res.data.findings);
        if (res.data.findings.length > 0) {
          setExpandedIds({ [res.data.findings[0].id]: true });
        }
      })
      .catch((err) => {
        if (active) setError(extractErrorMessage(err, 'Unable to load assessment details.'));
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [id]);

  const toggleExpand = (findingId: number) => {
    setExpandedIds((prev) => ({ ...prev, [findingId]: !prev[findingId] }));
  };

  const handleDownloadPdf = async () => {
    if (!assessment) return;
    setDownloading(true);
    try {
      const res = await api.get(`/reports/${assessment.id}/pdf`, { responseType: 'blob' });
      const url = URL.createObjectURL(res.data);
      const a = document.createElement('a');
      a.href = url;
      a.download = `WebShield_Report_${assessment.hostname || assessment.id}_${assessment.id}.pdf`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      notify('success', 'PDF report downloaded.');
    } catch (err) {
      notify('error', extractErrorMessage(err, 'Failed to download PDF report.'));
    } finally {
      setDownloading(false);
    }
  };

  let parsedModules: Record<string, ModuleCheckResult> = {};
  if (assessment) {
    try {
      parsedModules =
        typeof assessment.check_results === 'string'
          ? JSON.parse(assessment.check_results)
          : assessment.check_results || {};
    } catch {
      parsedModules = {};
    }
  }

  const filteredFindings = findings.filter(
    (f) => severityFilter === 'ALL' || f.severity === severityFilter
  );

  return (
    <AppLayout
      title={assessment ? `Assessment #${assessment.id}` : 'Assessment Results'}
      subtitle={assessment ? `${assessment.target_url} · Resolved IP ${assessment.resolved_ip || 'N/A'}` : undefined}
      actions={
        <div className="flex items-center gap-3">
          <Link
            to="/app/history"
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-slate-700 hover:border-slate-500 text-xs font-medium text-slate-200 transition-colors whitespace-nowrap"
          >
            <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
            <span>History</span>
          </Link>
          {assessment && (
            <button
              type="button"
              onClick={handleDownloadPdf}
              disabled={downloading}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 font-semibold text-xs sm:text-sm transition-colors whitespace-nowrap"
            >
              <Download className="h-4 w-4" aria-hidden="true" />
              <span>{downloading ? 'Preparing PDF...' : 'Download PDF Report'}</span>
            </button>
          )}
        </div>
      }
    >
      {error && (
        <div role="alert" className="rounded-lg border border-red-500/40 bg-red-500/10 p-4 text-sm text-red-200">
          {error}
        </div>
      )}

      {loading ? (
        <div className="space-y-6">
          <div className="h-48 rounded-xl border border-slate-800 bg-[#0B1324] animate-pulse" />
          <div className="h-64 rounded-xl border border-slate-800 bg-[#0B1324] animate-pulse" />
        </div>
      ) : assessment ? (
        <div className="space-y-6">
          {/* Top Score & Summary Panel */}
          <div className="rounded-xl border border-slate-800 bg-[#0B1324] p-6 grid grid-cols-1 md:grid-cols-12 gap-6 items-center">
            <div className="md:col-span-3 flex justify-center">
              <CircularScoreGauge score={assessment.security_score} riskLevel={assessment.risk_level} />
            </div>

            <div className="md:col-span-9 space-y-4">
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-400">
                <span>Report Ref: <strong className="font-mono text-slate-200">{assessment.report_reference || `WS-${assessment.id}`}</strong></span>
                <span aria-hidden="true">·</span>
                <span>Assessed: <strong className="font-mono text-slate-200">{new Date(assessment.created_at).toLocaleString()}</strong></span>
                <span aria-hidden="true">·</span>
                <span>Duration: <strong className="font-mono text-slate-200 tabular-nums">{assessment.duration_ms} ms</strong></span>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
                <div className="rounded-lg border border-slate-800 bg-[#060B16] p-3">
                  <p className="text-xs text-slate-400">Total Findings</p>
                  <p className="font-mono text-lg font-bold text-white tabular-nums mt-0.5">
                    {assessment.total_findings}
                  </p>
                </div>
                <div className="rounded-lg border border-red-500/20 bg-red-500/5 p-3">
                  <p className="text-xs text-red-300">Critical (-25)</p>
                  <p className="font-mono text-lg font-bold text-red-400 tabular-nums mt-0.5">
                    {assessment.critical_count}
                  </p>
                </div>
                <div className="rounded-lg border border-orange-500/20 bg-orange-500/5 p-3">
                  <p className="text-xs text-orange-300">High (-15)</p>
                  <p className="font-mono text-lg font-bold text-orange-400 tabular-nums mt-0.5">
                    {assessment.high_count}
                  </p>
                </div>
                <div className="rounded-lg border border-amber-500/20 bg-amber-500/5 p-3">
                  <p className="text-xs text-amber-300">Medium (-8)</p>
                  <p className="font-mono text-lg font-bold text-amber-400 tabular-nums mt-0.5">
                    {assessment.medium_count}
                  </p>
                </div>
                <div className="rounded-lg border border-sky-500/20 bg-sky-500/5 p-3">
                  <p className="text-xs text-sky-300">Low (-3)</p>
                  <p className="font-mono text-lg font-bold text-sky-400 tabular-nums mt-0.5">
                    {assessment.low_count}
                  </p>
                </div>
              </div>

              <div className="flex items-start gap-2 text-xs text-slate-400 bg-[#060B16] border border-slate-800/80 rounded-lg px-3.5 py-2.5">
                <Info className="h-4 w-4 text-cyan-400 shrink-0 mt-0.5" aria-hidden="true" />
                <span>{assessment.scoring_note}</span>
              </div>
            </div>
          </div>

          {/* Individual Security Check Results */}
          <div>
            <h2 className="font-display text-base font-semibold text-white mb-3">
              Individual Security Check Modules
            </h2>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              {Object.entries(parsedModules).map(([key, mod]) => (
                <div key={key} className="rounded-xl border border-slate-800 bg-[#0B1324] p-4 flex flex-col justify-between gap-3">
                  <div>
                    <div className="flex items-center justify-between gap-2 mb-2">
                      <h3 className="text-sm font-semibold text-white">{MODULE_LABELS[key] || key}</h3>
                      <ModuleStatusIndicator status={mod.status} />
                    </div>
                    <p className="text-xs text-slate-300 leading-relaxed">{mod.summary}</p>
                  </div>

                  {/* Concise Module Evidence Snippets */}
                  {key === 'https_tls' && Boolean((mod.details as { tls?: { available?: boolean; issuer?: { O?: string; CN?: string }; protocol?: string; validTo?: string } })?.tls?.available) && (
                    <div className="pt-2 border-t border-slate-800/80 text-xs font-mono text-slate-400 space-y-0.5">
                      <div>
                        Protocol: {(mod.details as { tls: { protocol?: string } }).tls.protocol || 'N/A'}
                      </div>
                      <div className="truncate">
                        Issuer: {(mod.details as { tls: { issuer?: { O?: string; CN?: string } } }).tls.issuer?.O || (mod.details as { tls: { issuer?: { CN?: string } } }).tls.issuer?.CN || 'N/A'}
                      </div>
                    </div>
                  )}

                  {key === 'dns_info' && Boolean((mod.details as { publicIps?: string[] })?.publicIps?.length) && (
                    <div className="pt-2 border-t border-slate-800/80 text-xs font-mono text-slate-400 truncate">
                      IPs: {(mod.details as { publicIps: string[] }).publicIps.join(', ')}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>

          {/* Detailed Inspectable Telemetry (Headers, DNS, Ports) */}
          {parsedModules.security_headers?.details &&
            (parsedModules.security_headers.details as { headers?: Record<string, string | null> }).headers && (
              <div className="rounded-xl border border-slate-800 bg-[#0B1324] overflow-hidden">
                <div className="px-5 py-3.5 border-b border-slate-800">
                  <h2 className="font-display text-sm font-semibold text-white">
                    Observed HTTP Security Headers
                  </h2>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-800 bg-[#0E182D] text-slate-400">
                      <tr>
                        <th className="py-2.5 px-5 font-medium">Header</th>
                        <th className="py-2.5 px-5 font-medium">Observed Value</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/80 font-mono">
                      {Object.entries(
                        (parsedModules.security_headers.details as { headers: Record<string, string | null> }).headers
                      ).map(([hdr, val]) => (
                        <tr key={hdr}>
                          <td className="py-2.5 px-5 text-slate-200 whitespace-nowrap">{hdr}</td>
                          <td className="py-2.5 px-5 text-slate-400 break-all">
                            {val ? val : <span className="text-red-400">Not present</span>}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

          {parsedModules.port_assessment?.status !== 'skipped' &&
            Array.isArray((parsedModules.port_assessment?.details as { ports?: unknown[] })?.ports) && (
              <div className="rounded-xl border border-slate-800 bg-[#0B1324] overflow-hidden">
                <div className="px-5 py-3.5 border-b border-slate-800">
                  <h2 className="font-display text-sm font-semibold text-white">
                    Authorized Common Ports Verification
                  </h2>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-800 bg-[#0E182D] text-slate-400">
                      <tr>
                        <th className="py-2.5 px-5 font-medium">Port / Service</th>
                        <th className="py-2.5 px-5 font-medium">State</th>
                        <th className="py-2.5 px-5 font-medium">Notes</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/80">
                      {(
                        parsedModules.port_assessment.details as {
                          ports: Array<{ port: number; service: string; state: string; note: string }>;
                        }
                      ).ports.map((p) => (
                        <tr key={p.port}>
                          <td className="py-2.5 px-5 font-mono text-slate-200">
                            {p.port}/TCP · {p.service}
                          </td>
                          <td className="py-2.5 px-5 font-mono">
                            <span className={p.state === 'open' ? 'text-amber-400 font-semibold' : 'text-slate-400'}>
                              {p.state}
                            </span>
                          </td>
                          <td className="py-2.5 px-5 text-slate-400">{p.note}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

          {/* Detailed Expandable Findings */}
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="font-display text-base font-semibold text-white">
                Detailed Security Findings ({filteredFindings.length})
              </h2>
              <div className="flex items-center gap-1 p-1 rounded-lg bg-[#0B1324] border border-slate-800">
                {['ALL', 'Critical', 'High', 'Medium', 'Low'].map((sev) => (
                  <button
                    key={sev}
                    type="button"
                    onClick={() => setSeverityFilter(sev)}
                    className={`px-3 py-1 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                      severityFilter === sev
                        ? 'bg-cyan-500/20 text-cyan-300'
                        : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    {sev === 'ALL' ? 'All' : sev}
                  </button>
                ))}
              </div>
            </div>

            {filteredFindings.length === 0 ? (
              <div className="rounded-xl border border-slate-800 bg-[#0B1324] p-8 text-center">
                <CheckCircle2 className="h-8 w-8 text-emerald-400 mx-auto mb-2" aria-hidden="true" />
                <p className="text-sm font-medium text-white">
                  {findings.length === 0
                    ? 'No security findings detected across the selected checks.'
                    : 'No findings match the selected severity filter.'}
                </p>
              </div>
            ) : (
              <div className="space-y-3">
                {filteredFindings.map((finding) => {
                  const isOpen = Boolean(expandedIds[finding.id]);
                  return (
                    <div
                      key={finding.id}
                      className="rounded-xl border border-slate-800 bg-[#0B1324] overflow-hidden"
                    >
                      <button
                        type="button"
                        onClick={() => toggleExpand(finding.id)}
                        className="w-full px-5 py-4 flex items-center justify-between gap-4 text-left hover:bg-slate-800/30 transition-colors"
                      >
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2.5 text-xs text-slate-400 mb-1">
                            <SeverityIndicator severity={finding.severity} />
                            <span aria-hidden="true">·</span>
                            <span>{finding.category}</span>
                            <span aria-hidden="true">·</span>
                            <span className="font-mono tabular-nums text-slate-400">
                              -{finding.deduction_points} pts
                            </span>
                          </div>
                          <p className="font-display text-sm sm:text-base font-semibold text-white">
                            {finding.title}
                          </p>
                        </div>
                        {isOpen ? (
                          <ChevronDown className="h-4 w-4 text-slate-400 shrink-0" aria-hidden="true" />
                        ) : (
                          <ChevronRight className="h-4 w-4 text-slate-400 shrink-0" aria-hidden="true" />
                        )}
                      </button>

                      {isOpen && (
                        <div className="px-5 pb-5 pt-2 border-t border-slate-800/80 space-y-3.5 text-sm">
                          <div>
                            <p className="text-xs font-medium text-slate-400 mb-1">Risk Description</p>
                            <p className="text-slate-200 leading-relaxed">{finding.description}</p>
                          </div>
                          <div>
                            <p className="text-xs font-medium text-slate-400 mb-1">Observed Evidence</p>
                            <pre className="rounded-lg bg-[#060B16] border border-slate-800 p-3 text-xs font-mono text-cyan-200 whitespace-pre-wrap break-all">
                              {finding.evidence || 'No additional evidence recorded.'}
                            </pre>
                          </div>
                          <div>
                            <p className="text-xs font-medium text-slate-400 mb-1">Recommended Fix</p>
                            <p className="text-emerald-300 leading-relaxed">{finding.recommendation}</p>
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      ) : null}
    </AppLayout>
  );
}
