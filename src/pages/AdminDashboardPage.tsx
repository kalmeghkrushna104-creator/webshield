import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ShieldCheck, Users, Activity, ClipboardList } from 'lucide-react';
import { api, extractErrorMessage } from '../lib/api';
import { AppLayout } from '../components/AppLayout';
import { RiskLevelText } from '../components/RiskIndicators';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import type { ActivityLogItem, User } from '../types';

interface AdminUserRow extends User {
  website_count: number;
  assessment_count: number;
}

interface AdminOverview {
  stats: {
    totalUsers: number;
    activeUsers: number;
    totalWebsites: number;
    totalAssessments: number;
    averageScore: number;
  };
  riskBreakdown: Array<{ risk_level: string; count: number }>;
  recentAssessments: Array<{
    id: number;
    target_url: string;
    security_score: number;
    risk_level: string;
    total_findings: number;
    created_at: string;
    username: string;
    hostname: string;
  }>;
}

export function AdminDashboardPage() {
  const { user: currentUser } = useAuth();
  const { notify } = useToast();

  const [tab, setTab] = useState<'overview' | 'users' | 'logs'>('overview');
  const [overview, setOverview] = useState<AdminOverview | null>(null);
  const [users, setUsers] = useState<AdminUserRow[]>([]);
  const [logs, setLogs] = useState<ActivityLogItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadAdminData = async () => {
    setLoading(true);
    setError('');
    try {
      const [ovRes, usersRes, logsRes] = await Promise.all([
        api.get<AdminOverview>('/admin/overview'),
        api.get<{ users: AdminUserRow[] }>('/admin/users'),
        api.get<{ logs: ActivityLogItem[] }>('/admin/logs'),
      ]);
      setOverview(ovRes.data);
      setUsers(usersRes.data.users);
      setLogs(logsRes.data.logs);
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to load administrator telemetry.'));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAdminData();
  }, []);

  const handleToggleActive = async (targetUser: AdminUserRow) => {
    try {
      const nextActive = !Boolean(targetUser.is_active);
      await api.patch(`/admin/users/${targetUser.id}`, { is_active: nextActive });
      notify('success', `${targetUser.username} ${nextActive ? 'activated' : 'deactivated'}.`);
      loadAdminData();
    } catch (err) {
      notify('error', extractErrorMessage(err, 'Unable to update user status.'));
    }
  };

  const handleToggleRole = async (targetUser: AdminUserRow) => {
    try {
      const nextRole = targetUser.role === 'admin' ? 'user' : 'admin';
      await api.patch(`/admin/users/${targetUser.id}`, { role: nextRole });
      notify('success', `${targetUser.username} role set to ${nextRole}.`);
      loadAdminData();
    } catch (err) {
      notify('error', extractErrorMessage(err, 'Unable to update user role.'));
    }
  };

  return (
    <AppLayout
      title="Administrator Console"
      subtitle="System-wide user management, assessment statistics, and security activity logs."
      actions={
        <div className="flex items-center gap-1 p-1 rounded-lg bg-[#0B1324] border border-slate-800">
          {[
            { id: 'overview' as const, label: 'Statistics', icon: Activity },
            { id: 'users' as const, label: 'Users', icon: Users },
            { id: 'logs' as const, label: 'Activity Logs', icon: ClipboardList },
          ].map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                  tab === item.id
                    ? 'bg-cyan-500/20 text-cyan-300'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </div>
      }
    >
      {error && (
        <div role="alert" className="mb-5 rounded-lg border border-red-500/40 bg-red-500/10 p-4 text-sm text-red-200">
          {error}
        </div>
      )}

      {loading ? (
        <div className="h-64 rounded-xl border border-slate-800 bg-[#0B1324] animate-pulse" />
      ) : (
        <div className="space-y-6">
          {/* Global Stats Strip */}
          {overview && (
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              <div className="rounded-xl border border-slate-800 bg-[#0B1324] p-5">
                <p className="text-xs text-slate-400">Total Users</p>
                <p className="font-mono text-2xl font-bold text-white tabular-nums mt-1">
                  {overview.stats.totalUsers}
                </p>
                <p className="text-xs text-slate-400 mt-1">{overview.stats.activeUsers} active</p>
              </div>
              <div className="rounded-xl border border-slate-800 bg-[#0B1324] p-5">
                <p className="text-xs text-slate-400">Total Websites</p>
                <p className="font-mono text-2xl font-bold text-white tabular-nums mt-1">
                  {overview.stats.totalWebsites}
                </p>
              </div>
              <div className="rounded-xl border border-slate-800 bg-[#0B1324] p-5">
                <p className="text-xs text-slate-400">Total Assessments</p>
                <p className="font-mono text-2xl font-bold text-white tabular-nums mt-1">
                  {overview.stats.totalAssessments}
                </p>
              </div>
              <div className="rounded-xl border border-slate-800 bg-[#0B1324] p-5">
                <p className="text-xs text-slate-400">Platform Average Score</p>
                <p className="font-mono text-2xl font-bold text-cyan-400 tabular-nums mt-1">
                  {overview.stats.averageScore} / 100
                </p>
              </div>
            </div>
          )}

          {tab === 'overview' && overview && (
            <div className="space-y-6">
              <div className="rounded-xl border border-slate-800 bg-[#0B1324] p-5">
                <h2 className="font-display text-base font-semibold text-white mb-3">
                  Assessment Risk Distribution
                </h2>
                {overview.riskBreakdown.length === 0 ? (
                  <p className="text-sm text-slate-400">No assessments have been executed across the platform yet.</p>
                ) : (
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                    {overview.riskBreakdown.map((item) => (
                      <div key={item.risk_level} className="rounded-lg border border-slate-800 bg-[#060B16] p-3.5">
                        <RiskLevelText level={item.risk_level} />
                        <p className="font-mono text-xl font-bold text-white tabular-nums mt-2">
                          {item.count}
                        </p>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="rounded-xl border border-slate-800 bg-[#0B1324] overflow-hidden">
                <div className="px-5 py-4 border-b border-slate-800">
                  <h2 className="font-display text-base font-semibold text-white">
                    Recent Platform Assessments
                  </h2>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead className="border-b border-slate-800 text-xs text-slate-400 bg-[#0E182D]">
                      <tr>
                        <th className="py-3 px-5 font-medium">Assessor</th>
                        <th className="py-3 px-4 font-medium">Website</th>
                        <th className="py-3 px-4 font-medium">Date</th>
                        <th className="py-3 px-4 font-medium text-right">Score</th>
                        <th className="py-3 px-4 font-medium">Risk</th>
                        <th className="py-3 px-5 font-medium text-right">Inspect</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/80">
                      {overview.recentAssessments.length === 0 ? (
                        <tr>
                          <td colSpan={6} className="py-8 text-center text-slate-400 text-sm">
                            No platform assessments recorded yet.
                          </td>
                        </tr>
                      ) : (
                        overview.recentAssessments.map((a) => (
                          <tr key={a.id} className="hover:bg-slate-800/30">
                            <td className="py-3 px-5 font-mono text-xs text-slate-300">{a.username}</td>
                            <td className="py-3 px-4 text-white truncate max-w-[200px]">{a.hostname}</td>
                            <td className="py-3 px-4 text-xs font-mono text-slate-400 tabular-nums">
                              {new Date(a.created_at).toLocaleString()}
                            </td>
                            <td className="py-3 px-4 text-right font-mono font-bold text-white tabular-nums">
                              {a.security_score}
                            </td>
                            <td className="py-3 px-4">
                              <RiskLevelText level={a.risk_level} />
                            </td>
                            <td className="py-3 px-5 text-right">
                              <Link
                                to={`/app/assessments/${a.id}`}
                                className="text-xs font-medium text-cyan-400 hover:text-cyan-300"
                              >
                                View Report
                              </Link>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {tab === 'users' && (
            <div className="rounded-xl border border-slate-800 bg-[#0B1324] overflow-hidden">
              <div className="px-5 py-4 border-b border-slate-800">
                <h2 className="font-display text-base font-semibold text-white">User Management</h2>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-slate-800 text-xs text-slate-400 bg-[#0E182D]">
                    <tr>
                      <th className="py-3 px-5 font-medium">User</th>
                      <th className="py-3 px-4 font-medium">Role</th>
                      <th className="py-3 px-4 font-medium">Status</th>
                      <th className="py-3 px-4 font-medium text-right">Websites</th>
                      <th className="py-3 px-4 font-medium text-right">Assessments</th>
                      <th className="py-3 px-5 font-medium text-right">Manage</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80">
                    {users.map((u) => {
                      const isSelf = u.id === currentUser?.id;
                      const active = Boolean(u.is_active);
                      return (
                        <tr key={u.id} className="hover:bg-slate-800/30">
                          <td className="py-3 px-5">
                            <div className="font-medium text-white">{u.username}</div>
                            <div className="text-xs text-slate-400">{u.email}</div>
                          </td>
                          <td className="py-3 px-4 text-xs font-mono text-slate-200">
                            {u.role === 'admin' ? 'Administrator' : 'User'}
                          </td>
                          <td className="py-3 px-4 text-xs">
                            <span className={active ? 'text-emerald-400 font-medium' : 'text-red-400 font-medium'}>
                              {active ? 'Active' : 'Disabled'}
                            </span>
                          </td>
                          <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-300">
                            {u.website_count}
                          </td>
                          <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-300">
                            {u.assessment_count}
                          </td>
                          <td className="py-3 px-5 text-right whitespace-nowrap">
                            {isSelf ? (
                              <span className="text-xs text-slate-500">Current session</span>
                            ) : (
                              <div className="inline-flex items-center gap-3">
                                <button
                                  type="button"
                                  onClick={() => handleToggleRole(u)}
                                  className="text-xs font-medium text-cyan-400 hover:text-cyan-300"
                                >
                                  {u.role === 'admin' ? 'Set User' : 'Make Admin'}
                                </button>
                                <button
                                  type="button"
                                  onClick={() => handleToggleActive(u)}
                                  className={`text-xs font-medium ${
                                    active ? 'text-red-400 hover:text-red-300' : 'text-emerald-400 hover:text-emerald-300'
                                  }`}
                                >
                                  {active ? 'Disable' : 'Activate'}
                                </button>
                              </div>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {tab === 'logs' && (
            <div className="rounded-xl border border-slate-800 bg-[#0B1324] overflow-hidden">
              <div className="px-5 py-4 border-b border-slate-800 flex items-center gap-2">
                <ShieldCheck className="h-4 w-4 text-cyan-400" aria-hidden="true" />
                <h2 className="font-display text-base font-semibold text-white">System Activity Audit Log</h2>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-slate-400 bg-[#0E182D]">
                    <tr>
                      <th className="py-3 px-5 font-medium">Timestamp</th>
                      <th className="py-3 px-4 font-medium">Actor</th>
                      <th className="py-3 px-4 font-medium">Action</th>
                      <th className="py-3 px-4 font-medium">Target</th>
                      <th className="py-3 px-5 font-medium">Details</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80 font-mono">
                    {logs.map((log) => (
                      <tr key={log.id} className="hover:bg-slate-800/30">
                        <td className="py-2.5 px-5 text-slate-400 tabular-nums whitespace-nowrap">
                          {new Date(log.created_at).toLocaleString()}
                        </td>
                        <td className="py-2.5 px-4 text-slate-200">{log.username || 'system'}</td>
                        <td className="py-2.5 px-4 text-cyan-300">{log.action}</td>
                        <td className="py-2.5 px-4 text-slate-200 truncate max-w-[180px]">{log.target || '-'}</td>
                        <td className="py-2.5 px-5 text-slate-400 font-sans">{log.details}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </AppLayout>
  );
}
