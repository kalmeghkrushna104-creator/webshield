import React, { useState } from 'react';
import { Save, KeyRound } from 'lucide-react';
import { api, extractErrorMessage } from '../lib/api';
import { AppLayout } from '../components/AppLayout';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import type { User } from '../types';

export function SettingsPage() {
  const { user, updateUser } = useAuth();
  const { notify } = useToast();

  const [fullName, setFullName] = useState(user?.full_name || '');
  const [organization, setOrganization] = useState(user?.organization || '');
  const [savingProfile, setSavingProfile] = useState(false);

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [savingPassword, setSavingPassword] = useState(false);
  const [passwordError, setPasswordError] = useState('');

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingProfile(true);
    try {
      const res = await api.patch<{ user: User }>('/auth/profile', {
        full_name: fullName,
        organization,
      });
      updateUser(res.data.user);
      notify('success', 'Profile details updated.');
    } catch (err) {
      notify('error', extractErrorMessage(err, 'Failed to update profile.'));
    } finally {
      setSavingProfile(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setPasswordError('');

    if (newPassword !== confirmPassword) {
      setPasswordError('New passwords do not match.');
      return;
    }

    setSavingPassword(true);
    try {
      await api.post('/auth/change-password', {
        current_password: currentPassword,
        new_password: newPassword,
      });
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      notify('success', 'Password changed successfully.');
    } catch (err) {
      setPasswordError(extractErrorMessage(err, 'Unable to change password.'));
    } finally {
      setSavingPassword(false);
    }
  };

  return (
    <AppLayout
      title="Account Settings"
      subtitle="Manage your assessor profile information and password credentials."
    >
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Profile Details */}
        <form
          onSubmit={handleSaveProfile}
          className="rounded-xl border border-slate-800 bg-[#0B1324] p-6 space-y-4"
        >
          <div>
            <h2 className="font-display text-base font-semibold text-white">Profile Information</h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Account role: <strong className="text-slate-200">{user?.role === 'admin' ? 'Administrator' : 'Standard Assessor'}</strong>
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-400 mb-1.5">Username</label>
              <input
                type="text"
                value={user?.username || ''}
                disabled
                className="w-full rounded-lg border border-slate-800 bg-[#060B16]/70 px-3.5 py-2.5 text-sm text-slate-400 font-mono"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-400 mb-1.5">Email Address</label>
              <input
                type="email"
                value={user?.email || ''}
                disabled
                className="w-full rounded-lg border border-slate-800 bg-[#060B16]/70 px-3.5 py-2.5 text-sm text-slate-400"
              />
            </div>
          </div>

          <div>
            <label htmlFor="prof-fullname" className="block text-sm font-medium text-slate-200 mb-1.5">
              Full Name
            </label>
            <input
              id="prof-fullname"
              type="text"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-[#060B16] px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-cyan-400"
            />
          </div>

          <div>
            <label htmlFor="prof-org" className="block text-sm font-medium text-slate-200 mb-1.5">
              Organization / University
            </label>
            <input
              id="prof-org"
              type="text"
              value={organization}
              onChange={(e) => setOrganization(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-[#060B16] px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-cyan-400"
            />
          </div>

          <div className="pt-2">
            <button
              type="submit"
              disabled={savingProfile}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 font-semibold text-sm transition-colors"
            >
              <Save className="h-4 w-4" aria-hidden="true" />
              <span>{savingProfile ? 'Saving...' : 'Save Profile'}</span>
            </button>
          </div>
        </form>

        {/* Password Update */}
        <form
          onSubmit={handleChangePassword}
          className="rounded-xl border border-slate-800 bg-[#0B1324] p-6 space-y-4"
        >
          <div>
            <h2 className="font-display text-base font-semibold text-white">Change Password</h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Minimum 8 characters with uppercase, lowercase, digit, and special symbol.
            </p>
          </div>

          {passwordError && (
            <div role="alert" className="rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-xs text-red-200">
              {passwordError}
            </div>
          )}

          <div>
            <label htmlFor="cur-pwd" className="block text-sm font-medium text-slate-200 mb-1.5">
              Current Password
            </label>
            <input
              id="cur-pwd"
              type="password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-[#060B16] px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-cyan-400"
              required
            />
          </div>

          <div>
            <label htmlFor="new-pwd" className="block text-sm font-medium text-slate-200 mb-1.5">
              New Password
            </label>
            <input
              id="new-pwd"
              type="password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-[#060B16] px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-cyan-400"
              required
            />
          </div>

          <div>
            <label htmlFor="confirm-new-pwd" className="block text-sm font-medium text-slate-200 mb-1.5">
              Confirm New Password
            </label>
            <input
              id="confirm-new-pwd"
              type="password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-[#060B16] px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-cyan-400"
              required
            />
          </div>

          <div className="pt-2">
            <button
              type="submit"
              disabled={savingPassword}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg border border-slate-700 hover:border-cyan-400 text-white font-semibold text-sm transition-colors disabled:opacity-60"
            >
              <KeyRound className="h-4 w-4" aria-hidden="true" />
              <span>{savingPassword ? 'Updating...' : 'Update Password'}</span>
            </button>
          </div>
        </form>
      </div>
    </AppLayout>
  );
}
