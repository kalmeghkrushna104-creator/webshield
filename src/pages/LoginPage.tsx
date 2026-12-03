import React, { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Eye, EyeOff, Lock, ShieldAlert, ArrowRight } from 'lucide-react';
import { api, extractErrorMessage } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { WebShieldLogo } from '../components/WebShieldLogo';
import type { User } from '../types';

export function LoginPage() {
  const { loginWithToken, isAuthenticated } = useAuth();
  const { notify } = useToast();
  const navigate = useNavigate();

  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  // First-run admin claim state
  const [bootstrapLoading, setBootstrapLoading] = useState(true);
  const [hasAdmin, setHasAdmin] = useState(true);
  const [requiresPasscode, setRequiresPasscode] = useState(false);
  const [showAdminSetup, setShowAdminSetup] = useState(false);

  const [adminForm, setAdminForm] = useState({
    username: '',
    email: '',
    full_name: '',
    organization: '',
    password: '',
    passcode: '',
  });

  useEffect(() => {
    if (isAuthenticated) {
      navigate('/app/overview', { replace: true });
    }
  }, [isAuthenticated, navigate]);

  useEffect(() => {
    let active = true;
    api
      .get<{ hasAdmin: boolean; requiresPasscode: boolean }>('/auth/bootstrap-status')
      .then((res) => {
        if (!active) return;
        setHasAdmin(res.data.hasAdmin);
        setRequiresPasscode(res.data.requiresPasscode);
      })
      .catch(() => {
        // Keep default if offline
      })
      .finally(() => {
        if (active) setBootstrapLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (!identifier.trim() || !password) {
      setError('Please enter your username/email and password.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await api.post<{ token: string; user: User }>('/auth/login', {
        identifier: identifier.trim(),
        password,
      });
      loginWithToken(res.data.token, res.data.user);
      notify('success', `Welcome back, ${res.data.user.full_name || res.data.user.username}.`);
      navigate('/app/overview', { replace: true });
    } catch (err) {
      setError(extractErrorMessage(err, 'Unable to sign in. Please check your credentials.'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleClaimAdmin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      const res = await api.post<{ token: string; user: User }>('/auth/claim-admin', adminForm);
      loginWithToken(res.data.token, res.data.user);
      notify('success', 'Administrator account initialized and signed in.');
      navigate('/app/admin', { replace: true });
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to initialize administrator account.'));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#060B16] text-slate-100 flex flex-col">
      <header className="border-b border-slate-800/80 px-6 py-4">
        <div className="max-w-7xl mx-auto flex items-center justify-between">
          <Link to="/">
            <WebShieldLogo size="md" />
          </Link>
          <Link
            to="/register"
            className="text-sm font-medium text-cyan-400 hover:text-cyan-300 transition-colors whitespace-nowrap"
          >
            Create an account
          </Link>
        </div>
      </header>

      <main className="flex-1 flex items-center justify-center px-5 py-12">
        <div className="w-full max-w-md rounded-xl border border-slate-800 bg-[#0B1324] p-7 sm:p-8">
          <div className="mb-6">
            <h1 className="font-display text-2xl font-bold text-white">
              {showAdminSetup ? 'Initialize Administrator Account' : 'Sign in to WebShield'}
            </h1>
            <p className="text-sm text-slate-400 mt-1.5">
              {showAdminSetup
                ? 'One-time setup to claim the system administrator role for this WebShield instance.'
                : 'Access your authorized websites, security assessments, and PDF reports.'}
            </p>
          </div>

          {!bootstrapLoading && !hasAdmin && (
            <div className="mb-6 rounded-lg border border-cyan-500/30 bg-cyan-500/10 p-3.5 flex items-center justify-between gap-3">
              <div className="flex items-start gap-2.5 text-xs text-cyan-100">
                <ShieldAlert className="h-4 w-4 text-cyan-400 shrink-0 mt-0.5" aria-hidden="true" />
                <span>No administrator configured yet.</span>
              </div>
              <button
                type="button"
                onClick={() => {
                  setError('');
                  setShowAdminSetup((v) => !v);
                }}
                className="text-xs font-semibold text-cyan-300 hover:text-white underline whitespace-nowrap shrink-0"
              >
                {showAdminSetup ? 'Back to Sign In' : 'Claim Admin Setup'}
              </button>
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="mb-5 rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm text-red-200"
            >
              {error}
            </div>
          )}

          {!showAdminSetup ? (
            <form onSubmit={handleLogin} className="space-y-4">
              <div>
                <label htmlFor="login-identifier" className="block text-sm font-medium text-slate-200 mb-1.5">
                  Username or Email
                </label>
                <input
                  id="login-identifier"
                  type="text"
                  autoComplete="username"
                  value={identifier}
                  onChange={(e) => setIdentifier(e.target.value)}
                  placeholder="assessor@organization.edu"
                  className="w-full rounded-lg border border-slate-700 bg-[#060B16] px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-cyan-400"
                  required
                />
              </div>

              <div>
                <label htmlFor="login-password" className="block text-sm font-medium text-slate-200 mb-1.5">
                  Password
                </label>
                <div className="relative">
                  <input
                    id="login-password"
                    type={showPassword ? 'text' : 'password'}
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Enter your password"
                    className="w-full rounded-lg border border-slate-700 bg-[#060B16] px-3.5 py-2.5 pr-10 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-cyan-400"
                    required
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((s) => !s)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200"
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 font-semibold py-2.5 px-4 text-sm transition-colors"
              >
                <Lock className="h-4 w-4" aria-hidden="true" />
                <span>{submitting ? 'Signing in...' : 'Sign In'}</span>
              </button>
            </form>
          ) : (
            <form onSubmit={handleClaimAdmin} className="space-y-3.5">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">Admin Username</label>
                  <input
                    type="text"
                    value={adminForm.username}
                    onChange={(e) => setAdminForm({ ...adminForm, username: e.target.value })}
                    placeholder="admin"
                    className="w-full rounded-lg border border-slate-700 bg-[#060B16] px-3 py-2 text-sm text-white focus:outline-none focus:border-cyan-400"
                    required
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">Admin Email</label>
                  <input
                    type="email"
                    value={adminForm.email}
                    onChange={(e) => setAdminForm({ ...adminForm, email: e.target.value })}
                    placeholder="admin@webshield.local"
                    className="w-full rounded-lg border border-slate-700 bg-[#060B16] px-3 py-2 text-sm text-white focus:outline-none focus:border-cyan-400"
                    required
                  />
                </div>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Full Name</label>
                <input
                  type="text"
                  value={adminForm.full_name}
                  onChange={(e) => setAdminForm({ ...adminForm, full_name: e.target.value })}
                  placeholder="Lead Security Administrator"
                  className="w-full rounded-lg border border-slate-700 bg-[#060B16] px-3 py-2 text-sm text-white focus:outline-none focus:border-cyan-400"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">
                  Password (8+ chars, upper, lower, digit, symbol)
                </label>
                <input
                  type="password"
                  value={adminForm.password}
                  onChange={(e) => setAdminForm({ ...adminForm, password: e.target.value })}
                  className="w-full rounded-lg border border-slate-700 bg-[#060B16] px-3 py-2 text-sm text-white focus:outline-none focus:border-cyan-400"
                  required
                />
              </div>
              {requiresPasscode && (
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    Bootstrap Setup Passcode
                  </label>
                  <input
                    type="password"
                    value={adminForm.passcode}
                    onChange={(e) => setAdminForm({ ...adminForm, passcode: e.target.value })}
                    className="w-full rounded-lg border border-slate-700 bg-[#060B16] px-3 py-2 text-sm text-white focus:outline-none focus:border-cyan-400"
                    required
                  />
                </div>
              )}
              <button
                type="submit"
                disabled={submitting}
                className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 font-semibold py-2.5 px-4 text-sm transition-colors"
              >
                <span>{submitting ? 'Configuring Admin...' : 'Initialize Administrator'}</span>
                <ArrowRight className="h-4 w-4" aria-hidden="true" />
              </button>
            </form>
          )}

          <p className="mt-6 text-center text-xs text-slate-400">
            New to WebShield?{' '}
            <Link to="/register" className="text-cyan-400 hover:text-cyan-300 font-medium">
              Register an assessor account
            </Link>
          </p>
        </div>
      </main>
    </div>
  );
}
