import { useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Search, Download, ArrowUpRight, GitCompare, History as HistoryIcon, X } from 'lucide-react';
import { api, extractErrorMessage } from '../lib/api';
import { AppLayout } from '../components/AppLayout';
import { RiskLevelText, SeverityIndicator } from '../components/RiskIndicators';
import { useToast } from '../context/ToastContext';
import type { Assessment, SecurityFinding } from '../types';

interface ComparisonResult {
  baseline: Assessment;
  comparison: Assessment;
  scoreDelta: number;
  resolvedFindings: SecurityFinding[];
  newFindings: SecurityFinding[];
  persistentFindings: SecurityFinding[];
}

export function AssessmentHistoryPage() {
  const navigate = useNavigate();
  const { notify } = useToast();

  const [assessments, setAssessments] = useState<Assessment[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const [search, setSearch] = useState('');
  const [riskFilter, setRiskFilter] = useState('ALL');
  const [sortBy, setSortBy] = useState<'date_desc' | 'date_asc' | 'score_desc' | 'score_asc' | 'findings_desc'>('date_desc');

  // Comparison selection
  const [selectedIds, setSelectedIds] = useState<number[]>([]);
  const [comparing, setComparing] = useState(false);
  const [comparisonData, setComparisonData] = useState<ComparisonResult | null>(null);

  useEffect(() => {
    setLoading(true);
    api
      .get<{ assessments: Assessment[] }>('/assessments')
      .then((res) => setAssessments(res.data.assessments))
      .catch((err) => setError(extractErrorMessage(err, 'Failed to load assessment history.')))
      .finally(() => setLoading(false));
  }, []);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = assessments.filter((a) => {
      const matchesSearch =
        !q ||
        (a.hostname || '').toLowerCase().includes(q) ||
        a.target_url.toLowerCase().includes(q);
      const matchesRisk = riskFilter === 'ALL' || a.risk_level === riskFilter;
      return matchesSearch && matchesRisk;
    });

    list.sort((a, b) => {
      if (sortBy === 'date_desc') return Date.parse(b.created_at) - Date.parse(a.created_at);
      if (sortBy === 'date_asc') return Date.parse(a.created_at) - Date.parse(b.created_at);
      if (sortBy === 'score_desc') return b.security_score - a.security_score;
      if (sortBy === 'score_asc') return a.security_score - b.security_score;
      return b.total_findings - a.total_findings;
    });

    return list;
  }, [assessments, search, riskFilter, sortBy]);

  const toggleCompareSelect = (id: number) => {
    setSelectedIds((prev) => {
      if (prev.includes(id)) return prev.filter((item) => item !== id);
      if (prev.length >= 2) return [prev[1], id];
      return [...prev, id];
    });
  };

  const runComparison = async () => {
    if (selectedIds.length !== 2) return;
    setComparing(true);
    try {
      const first = assessments.find((a) => a.id === selectedIds[0]);
      const second = assessments.find((a) => a.id === selectedIds[1]);
      if (!first || !second || first.website_id !== second.website_id) {
        notify('error', 'Select two assessments of the exact same website to compare.');
        setComparing(false);
        return;
      }

      // Order older -> newer as baseline -> comparison
      const [older, newer] =
        Date.parse(first.created_at) <= Date.parse(second.created_at)
          ? [first.id, second.id]
          : [second.id, first.id];

      const res = await api.get<ComparisonResult>(`/assessments/compare?first=${older}&second=${newer}`);
      setComparisonData(res.data);
    } catch (err) {
      notify('error', extractErrorMessage(err, 'Comparison failed.'));
    } finally {
      setComparing(false);
    }
  };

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

  return (
    <AppLayout
      title="Assessment History"
      subtitle="Filter past security assessments, download reports, and compare two scans of the same website."
      actions={
        selectedIds.length === 2 ? (
          <button
            type="button"
            onClick={runComparison}
            disabled={comparing}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm transition-colors whitespace-nowrap"
          >
            <GitCompare className="h-4 w-4" aria-hidden="true" />
            <span>{comparing ? 'Comparing...' : 'Compare Selected (2)'}</span>
          </button>
        ) : undefined
      }
    >
      {error && (
        <div role="alert" className="mb-5 rounded-lg border border-red-500/40 bg-red-500/10 p-4 text-sm text-red-200">
          {error}
        </div>
      )}

      {/* Comparison Result Panel */}
      {comparisonData && (
        <div className="mb-6 rounded-xl border border-cyan-500/40 bg-[#0B1324] p-6 space-y-5">
          <div className="flex items-start justify-between gap-4">
            <div>
              <h2 className="font-display text-lg font-bold text-white">
                Assessment Comparison · {comparisonData.baseline.hostname}
              </h2>
              <p className="text-xs text-slate-400 mt-1">
                Baseline #{comparisonData.baseline.id} ({new Date(comparisonData.baseline.created_at).toLocaleDateString()})
                {' → '}
                Latest #{comparisonData.comparison.id} ({new Date(comparisonData.comparison.created_at).toLocaleDateString()})
              </p>
            </div>
            <button
              type="button"
              onClick={() => setComparisonData(null)}
              aria-label="Close comparison"
              className="text-slate-400 hover:text-white p-1"
            >
              <X className="h-5 w-5" />
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
            <div className="rounded-lg border border-slate-800 bg-[#060B16] p-3.5">
              <p className="text-xs text-slate-400">Baseline Score</p>
              <p className="font-mono text-xl font-bold text-white tabular-nums mt-0.5">
                {comparisonData.baseline.security_score}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#060B16] p-3.5">
              <p className="text-xs text-slate-400">Compared Score</p>
              <p className="font-mono text-xl font-bold text-white tabular-nums mt-0.5">
                {comparisonData.comparison.security_score}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#060B16] p-3.5">
              <p className="text-xs text-slate-400">Score Delta</p>
              <p
                className={`font-mono text-xl font-bold tabular-nums mt-0.5 ${
                  comparisonData.scoreDelta > 0
                    ? 'text-emerald-400'
                    : comparisonData.scoreDelta < 0
                      ? 'text-red-400'
                      : 'text-slate-300'
                }`}
              >
                {comparisonData.scoreDelta > 0 ? `+${comparisonData.scoreDelta}` : comparisonData.scoreDelta}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#060B16] p-3.5">
              <p className="text-xs text-slate-400">Finding Changes</p>
              <p className="text-xs font-mono mt-1.5 space-x-2">
                <span className="text-emerald-400">-{comparisonData.resolvedFindings.length} fixed</span>
                <span className="text-red-400">+{comparisonData.newFindings.length} new</span>
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
            <div className="rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-4">
              <p className="font-semibold text-emerald-300 mb-2">
                Resolved Findings ({comparisonData.resolvedFindings.length})
              </p>
              {comparisonData.resolvedFindings.length === 0 ? (
                <p className="text-slate-400">None resolved between these scans.</p>
              ) : (
                <ul className="space-y-1.5 text-slate-200">
                  {comparisonData.resolvedFindings.map((f, i) => (
                    <li key={i}>· {f.title}</li>
                  ))}
                </ul>
              )}
            </div>

            <div className="rounded-lg border border-red-500/20 bg-red-500/5 p-4">
              <p className="font-semibold text-red-300 mb-2">
                Newly Introduced ({comparisonData.newFindings.length})
              </p>
              {comparisonData.newFindings.length === 0 ? (
                <p className="text-slate-400">No new findings introduced.</p>
              ) : (
                <ul className="space-y-1.5 text-slate-200">
                  {comparisonData.newFindings.map((f, i) => (
                    <li key={i} className="flex items-center gap-2">
                      <SeverityIndicator severity={f.severity} />
                      <span className="truncate">{f.title}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="rounded-lg border border-slate-800 bg-[#060B16] p-4">
              <p className="font-semibold text-slate-200 mb-2">
                Persistent Findings ({comparisonData.persistentFindings.length})
              </p>
              {comparisonData.persistentFindings.length === 0 ? (
                <p className="text-slate-400">No persistent findings.</p>
              ) : (
                <ul className="space-y-1.5 text-slate-300">
                  {comparisonData.persistentFindings.map((f, i) => (
                    <li key={i}>· {f.title}</li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Filter & Sort Controls */}
      <div className="mb-5 flex flex-col sm:flex-row gap-3 items-stretch sm:items-center justify-between">
        <div className="relative flex-1 max-w-md">
          <Search className="h-4 w-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" aria-hidden="true" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by hostname or URL..."
            className="w-full rounded-lg border border-slate-800 bg-[#0B1324] pl-10 pr-4 py-2 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-cyan-400"
          />
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <select
            aria-label="Filter by risk level"
            value={riskFilter}
            onChange={(e) => setRiskFilter(e.target.value)}
            className="rounded-lg border border-slate-800 bg-[#0B1324] px-3 py-2 text-xs font-medium text-slate-200 focus:outline-none focus:border-cyan-400"
          >
            <option value="ALL">All Risk Levels</option>
            <option value="Low Risk">Low Risk</option>
            <option value="Moderate Risk">Moderate Risk</option>
            <option value="High Risk">High Risk</option>
            <option value="Critical Risk">Critical Risk</option>
          </select>

          <select
            aria-label="Sort assessments"
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as typeof sortBy)}
            className="rounded-lg border border-slate-800 bg-[#0B1324] px-3 py-2 text-xs font-medium text-slate-200 focus:outline-none focus:border-cyan-400"
          >
            <option value="date_desc">Newest First</option>
            <option value="date_asc">Oldest First</option>
            <option value="score_desc">Highest Score</option>
            <option value="score_asc">Lowest Score</option>
            <option value="findings_desc">Most Findings</option>
          </select>
        </div>
      </div>

      {loading ? (
        <div className="h-64 rounded-xl border border-slate-800 bg-[#0B1324] animate-pulse" />
      ) : filtered.length === 0 ? (
        <div className="rounded-xl border border-slate-800 bg-[#0B1324] p-12 text-center">
          <HistoryIcon className="h-9 w-9 text-slate-500 mx-auto mb-3" aria-hidden="true" />
          <p className="text-sm font-medium text-white">No matching assessments found</p>
          <p className="text-xs text-slate-400 mt-1">
            Adjust your filter criteria or run a new website security assessment.
          </p>
        </div>
      ) : (
        <div className="rounded-xl border border-slate-800 bg-[#0B1324] overflow-hidden">
          <div className="px-5 py-3 border-b border-slate-800 text-xs text-slate-400 flex items-center justify-between">
            <span>Select any 2 assessments of the same website to compare remediation progress.</span>
            <span className="font-mono">{filtered.length} record(s)</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-800 text-xs text-slate-400 bg-[#0E182D]">
                <tr>
                  <th className="py-3 px-4 w-10">Compare</th>
                  <th className="py-3 px-4 font-medium">Website</th>
                  <th className="py-3 px-4 font-medium">Date</th>
                  <th className="py-3 px-4 font-medium text-right">Score</th>
                  <th className="py-3 px-4 font-medium">Risk Level</th>
                  <th className="py-3 px-4 font-medium text-right">Findings</th>
                  <th className="py-3 px-5 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {filtered.map((item) => {
                  const checked = selectedIds.includes(item.id);
                  return (
                    <tr key={item.id} className="hover:bg-slate-800/30 transition-colors">
                      <td className="py-3 px-4">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleCompareSelect(item.id)}
                          aria-label={`Select assessment ${item.id} for comparison`}
                          className="h-4 w-4 accent-cyan-500 rounded"
                        />
                      </td>
                      <td className="py-3 px-4">
                        <div className="font-medium text-white truncate max-w-[220px]">
                          {item.hostname || item.target_url}
                        </div>
                        <div className="text-xs font-mono text-slate-400 truncate max-w-[220px]">
                          {item.target_url}
                        </div>
                      </td>
                      <td className="py-3 px-4 text-xs font-mono text-slate-300 tabular-nums whitespace-nowrap">
                        {new Date(item.created_at).toLocaleString()}
                      </td>
                      <td className="py-3 px-4 text-right font-mono font-bold text-white tabular-nums">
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
                            <span>View</span>
                            <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            onClick={() => handleDownloadPdf(item.id, item.hostname)}
                            className="inline-flex items-center gap-1 text-xs font-medium text-slate-300 hover:text-white"
                          >
                            <Download className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>PDF</span>
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </AppLayout>
  );
}
