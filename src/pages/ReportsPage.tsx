import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { FileText, Download, ArrowUpRight } from 'lucide-react';
import { api, extractErrorMessage } from '../lib/api';
import { AppLayout } from '../components/AppLayout';
import { RiskLevelText } from '../components/RiskIndicators';
import { useToast } from '../context/ToastContext';
import type { AssessmentReportItem } from '../types';

export function ReportsPage() {
  const { notify } = useToast();
  const [reports, setReports] = useState<AssessmentReportItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [downloadingId, setDownloadingId] = useState<number | null>(null);

  useEffect(() => {
    setLoading(true);
    api
      .get<{ reports: AssessmentReportItem[] }>('/reports')
      .then((res) => setReports(res.data.reports))
      .catch((err) => setError(extractErrorMessage(err, 'Unable to load reports.')))
      .finally(() => setLoading(false));
  }, []);

  const handleDownload = async (report: AssessmentReportItem) => {
    setDownloadingId(report.assessment_id);
    try {
      const res = await api.get(`/reports/${report.assessment_id}/pdf`, { responseType: 'blob' });
      const url = URL.createObjectURL(res.data);
      const a = document.createElement('a');
      a.href = url;
      a.download = `WebShield_Report_${report.hostname}_${report.assessment_id}.pdf`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      notify('success', `Downloaded ${report.report_reference}.pdf`);
    } catch (err) {
      notify('error', extractErrorMessage(err, 'Failed to download PDF report.'));
    } finally {
      setDownloadingId(null);
    }
  };

  return (
    <AppLayout
      title="Security Assessment Reports"
      subtitle="Download formal PDF security assessment reports generated from stored findings."
    >
      {error && (
        <div role="alert" className="mb-5 rounded-lg border border-red-500/40 bg-red-500/10 p-4 text-sm text-red-200">
          {error}
        </div>
      )}

      {loading ? (
        <div className="h-56 rounded-xl border border-slate-800 bg-[#0B1324] animate-pulse" />
      ) : reports.length === 0 ? (
        <div className="rounded-xl border border-slate-800 bg-[#0B1324] p-12 text-center max-w-xl mx-auto my-8">
          <FileText className="h-10 w-10 text-cyan-400 mx-auto mb-3" aria-hidden="true" />
          <h2 className="font-display text-lg font-bold text-white mb-1.5">No PDF reports available</h2>
          <p className="text-sm text-slate-400 mb-5">
            Run a security assessment to automatically register an exportable PDF report.
          </p>
          <Link
            to="/app/assess"
            className="inline-block px-5 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm transition-colors"
          >
            Start New Assessment
          </Link>
        </div>
      ) : (
        <div className="rounded-xl border border-slate-800 bg-[#0B1324] overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-800 text-xs text-slate-400 bg-[#0E182D]">
                <tr>
                  <th className="py-3 px-5 font-medium">Report Reference</th>
                  <th className="py-3 px-4 font-medium">Website</th>
                  <th className="py-3 px-4 font-medium">Generated Date</th>
                  <th className="py-3 px-4 font-medium text-right">Score</th>
                  <th className="py-3 px-4 font-medium">Risk Level</th>
                  <th className="py-3 px-5 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {reports.map((r) => (
                  <tr key={r.id} className="hover:bg-slate-800/30 transition-colors">
                    <td className="py-3 px-5 font-mono text-xs text-cyan-300 whitespace-nowrap">
                      {r.report_reference}
                    </td>
                    <td className="py-3 px-4">
                      <div className="font-medium text-white truncate max-w-[220px]">{r.hostname}</div>
                      <div className="text-xs font-mono text-slate-400 truncate max-w-[220px]">
                        {r.target_url}
                      </div>
                    </td>
                    <td className="py-3 px-4 text-xs font-mono text-slate-300 tabular-nums whitespace-nowrap">
                      {new Date(r.generated_at).toLocaleString()}
                    </td>
                    <td className="py-3 px-4 text-right font-mono font-bold text-white tabular-nums">
                      {r.security_score}
                    </td>
                    <td className="py-3 px-4">
                      <RiskLevelText level={r.risk_level} />
                    </td>
                    <td className="py-3 px-5 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-3">
                        <Link
                          to={`/app/assessments/${r.assessment_id}`}
                          className="inline-flex items-center gap-1 text-xs font-medium text-slate-300 hover:text-white"
                        >
                          <span>Inspect</span>
                          <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
                        </Link>
                        <button
                          type="button"
                          onClick={() => handleDownload(r)}
                          disabled={downloadingId === r.assessment_id}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/30 text-cyan-300 text-xs font-semibold transition-colors disabled:opacity-60"
                        >
                          <Download className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>{downloadingId === r.assessment_id ? 'Generating...' : 'Download PDF'}</span>
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </AppLayout>
  );
}
