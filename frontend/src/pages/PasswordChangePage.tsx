import React, { useState } from 'react';
import { Navigate, useNavigate } from 'react-router-dom';
import { AlertCircle, KeyRound, ShieldCheck } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { api } from '../services/api';

export const PasswordChangePage: React.FC = () => {
  const { user, refreshUser, updateToken } = useAuth();
  const navigate = useNavigate();
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  if (!user) return <Navigate to="/login" replace />;

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    setError(null);
    if (new TextEncoder().encode(newPassword).length > 72) {
      setError('Use a password of no more than 72 UTF-8 bytes.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setError('The new passwords do not match.');
      return;
    }

    setLoading(true);
    try {
      const response = await api.changePassword({ currentPassword, newPassword });
      updateToken(response.token);
      await refreshUser();
      navigate('/', { replace: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to change password.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <main className="login-shell flex min-h-screen items-center justify-center px-4 py-10">
      <section className="login-card w-full max-w-md rounded-2xl bg-white p-7 sm:p-9">
        <div className="mb-5 inline-flex rounded-xl bg-teal-50 p-3 text-teal-700">
          <ShieldCheck size={24} />
        </div>
        <h1 className="text-xl font-bold text-slate-900">Set a new password</h1>
        <p className="mt-2 text-sm leading-relaxed text-slate-600">
          {user.mustChangePassword
            ? 'Set a new password to continue to the portal.'
            : 'Confirm your current password, then choose a new password for your account.'}
        </p>

        {error && (
          <div className="mt-5 flex items-start gap-2 rounded-lg border border-red-200 bg-red-50 p-3 text-xs text-red-700">
            <AlertCircle size={16} className="mt-0.5 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="mt-6 space-y-4">
          <label className="block text-xs font-semibold text-slate-700">
            Current password
            <input
              type="password"
              autoComplete="current-password"
              required
              value={currentPassword}
              onChange={(event) => setCurrentPassword(event.target.value)}
              className="mt-1.5 w-full rounded-lg border border-slate-300 px-3 py-2.5 text-sm text-slate-900 focus:border-teal-500 focus:outline-none"
            />
          </label>
          <label className="block text-xs font-semibold text-slate-700">
            New password
            <span className="mt-1 block font-normal text-slate-500">Use at least 12 characters and no more than 72 UTF-8 bytes.</span>
            <input
              type="password"
              autoComplete="new-password"
              minLength={12}
              maxLength={72}
              required
              value={newPassword}
              onChange={(event) => setNewPassword(event.target.value)}
              className="mt-1.5 w-full rounded-lg border border-slate-300 px-3 py-2.5 text-sm text-slate-900 focus:border-teal-500 focus:outline-none"
            />
          </label>
          <label className="block text-xs font-semibold text-slate-700">
            Confirm new password
            <input
              type="password"
              autoComplete="new-password"
              minLength={12}
              maxLength={72}
              required
              value={confirmPassword}
              onChange={(event) => setConfirmPassword(event.target.value)}
              className="mt-1.5 w-full rounded-lg border border-slate-300 px-3 py-2.5 text-sm text-slate-900 focus:border-teal-500 focus:outline-none"
            />
          </label>
          <button
            type="submit"
            disabled={loading}
            className="flex w-full items-center justify-center gap-2 rounded-lg bg-blue-600 px-4 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-blue-700 disabled:opacity-50"
          >
            <KeyRound size={16} />
            {loading ? 'Updating password…' : 'Update password'}
          </button>
        </form>
      </section>
    </main>
  );
};
