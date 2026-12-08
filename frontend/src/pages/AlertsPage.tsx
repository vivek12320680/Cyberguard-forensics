import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertTriangle, RefreshCw } from 'lucide-react';
import { api } from '../services/api';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { displaySenderEmail, displaySenderName, displaySubject } from '../utils/analysisPresentation';

export const AlertsPage: React.FC = () => {
  const [analyses, setAnalyses] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadAlerts = async () => {
    setLoading(true);
    setError(null);
    try {
      const [critical, high] = await Promise.all([
        api.getAnalyses({ severity: 'CRITICAL', limit: 50 }),
        api.getAnalyses({ severity: 'HIGH', limit: 50 })
      ]);
      setAnalyses(
        [...(critical.analyses || []), ...(high.analyses || [])]
          .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime())
      );
    } catch (err: any) {
      setError(err.message || 'Unable to load security alerts.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAlerts();
  }, []);

  return (
    <div className="space-y-6">
      <header className="flex flex-col gap-3 border-b border-slate-200 pb-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="flex items-center gap-2 text-xl font-bold text-slate-900">
            <AlertTriangle size={21} className="text-amber-600" />
            Security Alerts
          </h2>
          <p className="mt-1 text-xs text-slate-500">
            High and critical findings from stored email analyses, scoped to your account when applicable.
          </p>
        </div>
        <button
          onClick={loadAlerts}
          disabled={loading}
          className="inline-flex items-center gap-2 self-start rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-50"
        >
          <RefreshCw size={13} className={loading ? 'animate-spin' : ''} />
          Refresh
        </button>
      </header>

      {error && <div role="alert" className="rounded-lg border border-red-200 bg-red-50 p-3 text-xs text-red-700">{error}</div>}

      <section className="forensic-card overflow-hidden bg-white">
        {loading ? (
          <p className="p-8 text-center text-xs text-slate-500">Loading alerts…</p>
        ) : analyses.length === 0 ? (
          <div className="p-10 text-center">
            <p className="text-sm font-semibold text-slate-800">No high or critical alerts</p>
            <p className="mt-1 text-xs text-slate-500">Alerts will appear when analyzed emails are classified as high or critical.</p>
          </div>
        ) : (
          <div className="divide-y divide-slate-100">
            {analyses.map((analysis) => (
              <Link
                key={analysis._id}
                to={`/analysis/${analysis._id}`}
                className="flex flex-col gap-2 px-5 py-4 hover:bg-slate-50 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="min-w-0">
                  <p className="truncate text-sm font-semibold text-slate-900">{displaySubject(analysis.metadata)}</p>
                  <p className="truncate text-xs text-slate-500">
                    From: {displaySenderName(analysis.metadata)} · {displaySenderEmail(analysis.metadata)}
                  </p>
                  <p className="mt-0.5 truncate text-xs text-slate-500">{analysis.metadata?.sender || 'Unknown sender'}</p>
                </div>
                <div className="flex shrink-0 items-center gap-3">
                  <SeverityBadge severity={analysis.threat_analysis?.severity} size="sm" />
                  <span className="font-mono text-xs font-bold text-slate-700">{analysis.threat_analysis?.threat_score ?? 0}/100</span>
                  <time className="text-[11px] text-slate-500">{new Date(analysis.createdAt).toLocaleDateString()}</time>
                </div>
              </Link>
            ))}
          </div>
        )}
      </section>
    </div>
  );
};
