import React, { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { AlertCircle, KeyRound } from 'lucide-react';
import { api } from '../services/api';

export const ResetPasswordPage: React.FC = () => {
  const [token] = useState(() => new URLSearchParams(window.location.hash.slice(1)).get('token') || '');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const navigate = useNavigate();

  useEffect(() => {
    if (window.location.hash) {
      window.history.replaceState(window.history.state, '', window.location.pathname);
    }
  }, []);

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    setError(null);
    if (!token) {
      setError('This reset link is invalid or expired. Request a new link or contact an administrator.');
      return;
    }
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
      const response = await api.resetPassword({ token, newPassword });
      navigate('/login', { replace: true, state: { message: response.message } });
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : 'Unable to reset the password.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <main className="login-shell flex min-h-screen items-center justify-center px-4 py-10">
      <section className="login-card w-full max-w-md rounded-2xl bg-white p-7 sm:p-9">
        <div className="mb-5 inline-flex rounded-xl bg-teal-50 p-3 text-teal-700">
          <KeyRound size={24} />
        </div>
        <h1 className="text-xl font-bold text-slate-900">Set a new password</h1>
        <p className="mt-2 text-sm leading-relaxed text-slate-600">
          Reset links can only be used once and expire after 30 minutes.
        </p>

        {error && (
          <div role="alert" className="mt-5 flex items-start gap-2 rounded-lg border border-red-200 bg-red-50 p-3 text-xs text-red-700">
            <AlertCircle size={16} className="mt-0.5 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {token ? (
          <form onSubmit={handleSubmit} className="mt-6 space-y-4">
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
              className="w-full rounded-lg bg-blue-600 px-4 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-blue-700 disabled:opacity-50"
            >
              {loading ? 'Resetting…' : 'Reset password'}
            </button>
          </form>
        ) : (
          <p className="mt-5 text-xs text-slate-600">
            The reset token is missing. <Link to="/forgot-password" className="font-semibold text-blue-700">Request another link</Link>.
          </p>
        )}
      </section>
    </main>
  );
};
