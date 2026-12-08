import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertCircle, ArrowLeft, KeyRound, Mail } from 'lucide-react';
import { api } from '../services/api';

export const ForgotPasswordPage: React.FC = () => {
  const [email, setEmail] = useState('');
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    setError(null);
    setMessage(null);
    setLoading(true);
    try {
      const response = await api.requestPasswordReset(email);
      setMessage(response.message);
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : 'Unable to request a password reset.');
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
        <h1 className="text-xl font-bold text-slate-900">Forgot your password?</h1>
        <p className="mt-2 text-sm leading-relaxed text-slate-600">
          Enter your account email. If email recovery is unavailable, contact an administrator for a one-time reset link.
        </p>

        {message && (
          <div role="status" className="mt-5 rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-800">
            {message}
          </div>
        )}
        {error && (
          <div role="alert" className="mt-5 flex items-start gap-2 rounded-lg border border-red-200 bg-red-50 p-3 text-xs text-red-700">
            <AlertCircle size={16} className="mt-0.5 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="mt-6 space-y-4">
          <label className="block text-xs font-semibold text-slate-700">
            Account email
            <span className="relative mt-1.5 block">
              <Mail size={15} className="absolute left-3 top-3 text-slate-400" />
              <input
                type="email"
                autoComplete="email"
                required
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                className="w-full rounded-lg border border-slate-300 py-2.5 pl-9 pr-3 text-sm text-slate-900 focus:border-teal-500 focus:outline-none"
              />
            </span>
          </label>
          <button
            type="submit"
            disabled={loading}
            className="w-full rounded-lg bg-blue-600 px-4 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-blue-700 disabled:opacity-50"
          >
            {loading ? 'Requesting…' : 'Send reset instructions'}
          </button>
        </form>

        <Link to="/login" className="mt-5 inline-flex items-center gap-1.5 text-xs font-semibold text-blue-700 hover:text-blue-800">
          <ArrowLeft size={14} />
          Back to sign in
        </Link>
      </section>
    </main>
  );
};
