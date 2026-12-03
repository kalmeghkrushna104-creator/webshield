import { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  BarChart,
  Bar,
  Cell,
} from 'recharts';
import { ShieldPlus, ArrowUpRight, ShieldCheck, Download } from 'lucide-react';
import { api, extractErrorMessage } from '../lib/api';
import { AppLayout } from '../components/AppLayout';
import { RiskLevelText } from '../components/RiskIndicators';
import { useToast } from '../context/ToastContext';
import type { DashboardStatsResponse } from '../types';

const SEVERITY_COLORS: Record<string, string> = {
  Critical: '#EF4444',
  High: '#F97316',
  Medium: '#EAB308',
  Low: '#38BDF8',
};

export function DashboardOverviewPage() {
  const navigate = useNavigate();
  const { notify } = useToast();
  const [data, setData] = useState<DashboardStatsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;
    setLoading(true);
    api
      .get<DashboardStatsResponse>('/dashboard/stats')
      .then((res) => {
        if (active) setData(res.data);
      })
      .catch((err) => {
        if (active) setError(extractErrorMessage(err, 'Unable to load dashboard metrics.'));
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const handleDownloadPdf = async (assessmentId: number, hostname?: string) => {
    try {
      const res = await api.get(`/reports/${assessmentId}/pdf`, { responseType: 'blob' });
      const url = URL.createObjectURL(res.data);
      const a = document.createElement('a');
      a.href = url;
      a.download = `WebShield_Report_${hostname || assessmentId}_${assessmentId}.pdf`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      notify('success', 'PDF security report downloaded.');
    } catch (err) {
      notify('error', extractErrorMessage(err, 'Failed to download PDF report.'));
    }
  };

  const summary = data?.summary;

  return (
    <AppLayout
      title="Security Overview"
      subtitle="Live posture summary calculated from your stored security assessments."
      actions={
        <Link
          to="/app/assess"
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm transition-colors whitespace-nowrap shrink-0"
        >
          <ShieldPlus className="h-4 w-4" aria-hidden="true" />
          <span>Quick Assessment</span>
        </Link>
      }
    >
      {error && (
        <div role="alert" className="mb-6 rounded-lg border border-red-500/40 bg-red-500/10 p-4 text-sm text-red-200">
          {error}
        </div>
      )}

      {loading ? (
        <div className="space-y-6">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            {[1, 2, 3, 4].map((i) => (
              <div key={i} className="h-24 rounded-xl border border-slate-800 bg-[#0B1324] animate-pulse" />
            ))}
          </div>
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="h-72 rounded-xl border border-slate-800 bg-[#0B1324] animate-pulse" />
            <div className="h-72 rounded-xl border border-slate-800 bg-[#0B1324] animate-pulse" />
          </div>
        </div>
      ) : !summary || summary.totalAssessments === 0 ? (
        <div className="rounded-xl border border-slate-800 bg-[#0B1324] p-10 sm:p-14 text-center max-w-2xl mx-auto my-8">
          <div className="inline-flex items-center justify-center h-14 w-14 rounded-xl bg-cyan-500/10 border border-cyan-500/25 text-cyan-400 mb-5">
            <ShieldCheck className="h-7 w-7" aria-hidden="true" />
          </div>
          <h2 className="font-display text-xl font-bold text-white mb-2">
            No security assessments recorded yet
          </h2>
          <p className="text-sm text-slate-400 max-w-md mx-auto mb-6 leading-relaxed">
            Submit an authorized website URL to execute live TLS, HTTP security header, cookie attribute,
            information disclosure, and DNS checks. Results and score trends will populate here automatically.
          </p>
          <Link
            to="/app/assess"
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm transition-colors"
          >
            <ShieldPlus className="h-4 w-4" aria-hidden="true" />
            <span>Start First Assessment</span>
          </Link>
        </div>
      ) : (
        <div className="space-y-6">
          {/* Primary Metric Grid */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="rounded-xl border border-slate-800 bg-[#0B1324] p-5">
              <p className="text-xs text-slate-400">Total Assessments</p>
              <p className="font-mono text-2xl font-bold text-white tabular-nums mt-1.5">
                {summary.totalAssessments}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-[#0B1324] p-5">
              <p className="text-xs text-slate-400">Monitored Websites</p>
              <p className="font-mono text-2xl font-bold text-white tabular-nums mt-1.5">
                {summary.totalWebsites}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-[#0B1324] p-5">
              <p className="text-xs text-slate-400">Average WebShield Score</p>
              <p className="font-mono text-2xl font-bold text-cyan-400 tabular-nums mt-1.5">
                {summary.averageScore} / 100
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-[#0B1324] p-5">
              <p className="text-xs text-slate-400">Website Risk Breakdown</p>
              <div className="mt-2 grid grid-cols-2 gap-x-3 gap-y-1 text-xs tabular-nums">
                <span className="text-emerald-400">Low: {summary.lowRiskWebsites}</span>
                <span className="text-amber-400">Moderate: {summary.moderateRiskWebsites}</span>
                <span className="text-orange-400">High: {summary.highRiskWebsites}</span>
                <span className="text-red-400">Critical: {summary.criticalRiskWebsites}</span>
              </div>
            </div>
          </div>

          {/* Charts */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-[#0B1324] p-5">
              <div className="flex items-center justify-between mb-4">
                <div>
                  <h2 className="font-display text-base font-semibold text-white">
                    Security Score Trend
                  </h2>
                  <p className="text-xs text-slate-400">Chronological score across recent assessments</p>
                </div>
              </div>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={data.scoreTrend} margin={{ top: 10, right: 12, left: -16, bottom: 0 }}>
                    <defs>
                      <linearGradient id="wsScoreGrad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#06B6D4" stopOpacity={0.35} />
                        <stop offset="95%" stopColor="#06B6D4" stopOpacity={0} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid stroke="#1E293B" strokeDasharray="3 3" vertical={false} />
                    <XAxis
                      dataKey="label"
                      stroke="#64748B"
                      fontSize={11}
                      tickLine={false}
                      axisLine={false}
                    />
                    <YAxis
                      domain={[0, 100]}
                      stroke="#64748B"
                      fontSize={11}
                      tickLine={false}
                      axisLine={false}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0F172A',
                        borderColor: '#334155',
                        borderRadius: '8px',
                        fontSize: '12px',
                        color: '#F1F5F9',
                      }}
                    />
                    <Area
                      type="monotone"
                      dataKey="score"
                      stroke="#06B6D4"
                      strokeWidth={2}
                      fill="url(#wsScoreGrad)"
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-[#0B1324] p-5">
              <div className="mb-4">
                <h2 className="font-display text-base font-semibold text-white">
                  Findings by Severity
                </h2>
                <p className="text-xs text-slate-400">Open configuration findings across completed scans</p>
              </div>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={data.severityDistribution}
                    margin={{ top: 10, right: 12, left: -16, bottom: 0 }}
                  >
                    <CartesianGrid stroke="#1E293B" strokeDasharray="3 3" vertical={false} />
                    <XAxis
                      dataKey="severity"
                      stroke="#64748B"
                      fontSize={11}
                      tickLine={false}
                      axisLine={false}
                    />
                    <YAxis
                      allowDecimals={false}
                      stroke="#64748B"
                      fontSize={11}
                      tickLine={false}
                      axisLine={false}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0F172A',
                        borderColor: '#334155',
                        borderRadius: '8px',
                        fontSize: '12px',
                        color: '#F1F5F9',
                      }}
                    />
                    <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                      {data.severityDistribution.map((entry) => (
                        <Cell
                          key={entry.severity}
                          fill={SEVERITY_COLORS[entry.severity] || '#38BDF8'}
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Recent Assessments Table */}
          <div className="rounded-xl border border-slate-800 bg-[#0B1324] overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
              <h2 className="font-display text-base font-semibold text-white">Recent Assessments</h2>
              <Link
                to="/app/history"
                className="text-xs font-medium text-cyan-400 hover:text-cyan-300 transition-colors"
              >
                View full history
              </Link>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-800 text-xs text-slate-400 bg-[#0E182D]">
                  <tr>
                    <th className="py-3 px-5 font-medium">Website</th>
                    <th className="py-3 px-4 font-medium">Date</th>
                    <th className="py-3 px-4 font-medium text-right">Score</th>
                    <th className="py-3 px-4 font-medium">Risk Level</th>
                    <th className="py-3 px-4 font-medium text-right">Findings</th>
                    <th className="py-3 px-5 font-medium text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {data.recentAssessments.map((item) => (
                    <tr key={item.id} className="hover:bg-slate-800/30 transition-colors">
                      <td className="py-3 px-5">
                        <div className="font-medium text-white truncate max-w-[240px]">
                          {item.hostname || item.target_url}
                        </div>
                        <div className="text-xs text-slate-400 font-mono truncate max-w-[240px]">
                          {item.target_url}
                        </div>
                      </td>
                      <td className="py-3 px-4 text-xs text-slate-300 font-mono tabular-nums whitespace-nowrap">
                        {new Date(item.created_at).toLocaleString()}
                      </td>
                      <td className="py-3 px-4 text-right font-mono font-semibold text-white tabular-nums">
                        {item.security_score}
                      </td>
                      <td className="py-3 px-4">
                        <RiskLevelText level={item.risk_level} />
                      </td>
                      <td className="py-3 px-4 text-right font-mono text-slate-200 tabular-nums">
                        {item.total_findings}
                      </td>
                      <td className="py-3 px-5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-3">
                          <button
                            type="button"
                            onClick={() => navigate(`/app/assessments/${item.id}`)}
                            className="inline-flex items-center gap-1 text-xs font-medium text-cyan-400 hover:text-cyan-300"
                          >
                            <span>Details</span>
                            <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            onClick={() => handleDownloadPdf(item.id, item.hostname)}
                            className="inline-flex items-center gap-1 text-xs font-medium text-slate-300 hover:text-white"
                            title="Download PDF Report"
                          >
                            <Download className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>PDF</span>
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </AppLayout>
  );
}
