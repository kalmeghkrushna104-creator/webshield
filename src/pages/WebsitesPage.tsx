import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Globe, Plus, Trash2, Play, X } from 'lucide-react';
import { api, extractErrorMessage } from '../lib/api';
import { AppLayout } from '../components/AppLayout';
import { RiskLevelText } from '../components/RiskIndicators';
import { useToast } from '../context/ToastContext';
import type { Website } from '../types';

export function WebsitesPage() {
  const navigate = useNavigate();
  const { notify } = useToast();

  const [websites, setWebsites] = useState<Website[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const [showAddForm, setShowAddForm] = useState(false);
  const [newUrl, setNewUrl] = useState('');
  const [newLabel, setNewLabel] = useState('');
  const [authorizedConfirmed, setAuthorizedConfirmed] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [confirmDeleteId, setConfirmDeleteId] = useState<number | null>(null);

  const loadWebsites = () => {
    setLoading(true);
    api
      .get<{ websites: Website[] }>('/websites')
      .then((res) => setWebsites(res.data.websites))
      .catch((err) => setError(extractErrorMessage(err, 'Failed to load websites.')))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    loadWebsites();
  }, []);

  const handleAddWebsite = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (!authorizedConfirmed) {
      setError('Confirm ownership or explicit authorization before registering this website.');
      return;
    }
    setSubmitting(true);
    try {
      await api.post('/websites', {
        url: newUrl.trim(),
        label: newLabel.trim(),
        authorized_confirmed: authorizedConfirmed,
      });
      notify('success', 'Authorized website added.');
      setNewUrl('');
      setNewLabel('');
      setAuthorizedConfirmed(false);
      setShowAddForm(false);
      loadWebsites();
    } catch (err) {
      setError(extractErrorMessage(err, 'Unable to register website.'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleDelete = async (id: number) => {
    try {
      await api.delete(`/websites/${id}`);
      notify('info', 'Website removed from workspace.');
      setConfirmDeleteId(null);
      loadWebsites();
    } catch (err) {
      notify('error', extractErrorMessage(err, 'Failed to delete website.'));
    }
  };

  return (
    <AppLayout
      title="My Websites"
      subtitle="Manage authorized domains and launch follow-up security assessments."
      actions={
        <button
          type="button"
          onClick={() => setShowAddForm((v) => !v)}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm transition-colors whitespace-nowrap"
        >
          {showAddForm ? <X className="h-4 w-4" aria-hidden="true" /> : <Plus className="h-4 w-4" aria-hidden="true" />}
          <span>{showAddForm ? 'Close Form' : 'Add Website'}</span>
        </button>
      }
    >
      {error && (
        <div role="alert" className="mb-5 rounded-lg border border-red-500/40 bg-red-500/10 p-4 text-sm text-red-200">
          {error}
        </div>
      )}

      {showAddForm && (
        <form
          onSubmit={handleAddWebsite}
          className="mb-6 rounded-xl border border-cyan-500/30 bg-[#0B1324] p-5 space-y-4"
        >
          <h2 className="font-display text-base font-semibold text-white">Register Authorized Website</h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="site-url" className="block text-xs font-medium text-slate-300 mb-1.5">
                Website URL
              </label>
              <input
                id="site-url"
                type="text"
                value={newUrl}
                onChange={(e) => setNewUrl(e.target.value)}
                placeholder="https://example.com"
                className="w-full rounded-lg border border-slate-700 bg-[#060B16] px-3.5 py-2.5 text-sm font-mono text-white focus:outline-none focus:border-cyan-400"
                required
              />
            </div>
            <div>
              <label htmlFor="site-label" className="block text-xs font-medium text-slate-300 mb-1.5">
                Label (Optional)
              </label>
              <input
                id="site-label"
                type="text"
                value={newLabel}
                onChange={(e) => setNewLabel(e.target.value)}
                placeholder="University Portal"
                className="w-full rounded-lg border border-slate-700 bg-[#060B16] px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-cyan-400"
              />
            </div>
          </div>

          <label className="flex items-start gap-2.5 text-xs text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={authorizedConfirmed}
              onChange={(e) => setAuthorizedConfirmed(e.target.checked)}
              className="mt-0.5 h-4 w-4 accent-cyan-500 rounded"
              required
            />
            <span>I confirm I own or have explicit permission to test this domain.</span>
          </label>

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={submitting}
              className="px-5 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 font-semibold text-sm transition-colors"
            >
              {submitting ? 'Validating DNS & Saving...' : 'Save Website'}
            </button>
          </div>
        </form>
      )}

      {loading ? (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {[1, 2, 3].map((i) => (
            <div key={i} className="h-44 rounded-xl border border-slate-800 bg-[#0B1324] animate-pulse" />
          ))}
        </div>
      ) : websites.length === 0 ? (
        <div className="rounded-xl border border-slate-800 bg-[#0B1324] p-12 text-center max-w-xl mx-auto my-8">
          <Globe className="h-10 w-10 text-cyan-400 mx-auto mb-3" aria-hidden="true" />
          <h2 className="font-display text-lg font-bold text-white mb-1.5">No websites registered</h2>
          <p className="text-sm text-slate-400 mb-5">
            Add an authorized domain here or run a new assessment directly.
          </p>
          <button
            type="button"
            onClick={() => navigate('/app/assess')}
            className="px-5 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm transition-colors"
          >
            Run New Assessment
          </button>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {websites.map((site) => (
            <div
              key={site.id}
              className="rounded-xl border border-slate-800 bg-[#0B1324] p-5 flex flex-col justify-between gap-4"
            >
              <div>
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <h3 className="font-display text-base font-semibold text-white truncate">
                      {site.label || site.hostname}
                    </h3>
                    <p className="text-xs font-mono text-slate-400 truncate mt-0.5">{site.url}</p>
                  </div>
                  {site.latest_score !== null && site.latest_score !== undefined && (
                    <span className="font-mono text-lg font-bold text-cyan-400 tabular-nums shrink-0">
                      {site.latest_score}
                    </span>
                  )}
                </div>

                <div className="mt-4 pt-3 border-t border-slate-800/80 flex items-center justify-between text-xs text-slate-400">
                  <span>{site.assessment_count || 0} assessment(s)</span>
                  {site.latest_risk_level ? (
                    <RiskLevelText level={site.latest_risk_level} />
                  ) : (
                    <span>Not yet assessed</span>
                  )}
                </div>
              </div>

              <div className="flex items-center justify-between gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => navigate(`/app/assess?url=${encodeURIComponent(site.url)}`)}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/30 text-cyan-300 text-xs font-semibold transition-colors"
                >
                  <Play className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Assess Now</span>
                </button>

                {confirmDeleteId === site.id ? (
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => handleDelete(site.id)}
                      className="px-2.5 py-1.5 rounded bg-red-500 hover:bg-red-400 text-white text-xs font-semibold"
                    >
                      Confirm
                    </button>
                    <button
                      type="button"
                      onClick={() => setConfirmDeleteId(null)}
                      className="px-2 py-1.5 text-xs text-slate-400 hover:text-white"
                    >
                      Cancel
                    </button>
                  </div>
                ) : (
                  <button
                    type="button"
                    onClick={() => setConfirmDeleteId(site.id)}
                    aria-label={`Delete ${site.hostname}`}
                    className="p-2 rounded-lg text-slate-400 hover:text-red-400 hover:bg-red-500/10 transition-colors"
                  >
                    <Trash2 className="h-4 w-4" aria-hidden="true" />
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </AppLayout>
  );
}
