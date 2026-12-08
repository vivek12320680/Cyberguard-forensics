import React, { useState, useEffect } from 'react';
import { api } from '../services/api';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { displaySenderEmail, displaySenderName, displaySubject } from '../utils/analysisPresentation';
import {
  FileText,
  FileDown,
  Lock,
  Clock,
  Search,
  CheckCircle2,
  ShieldCheck
} from 'lucide-react';

export const ReportsPage: React.FC = () => {
  const [analyses, setAnalyses] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);

  useEffect(() => {
    const fetchAnalyses = async () => {
      try {
        const res = await api.getAnalyses({ limit: 30 });
        setAnalyses(res.analyses);
      } catch (err) {
        console.error('Failed to load reports:', err);
      } finally {
        setLoading(false);
      }
    };
    fetchAnalyses();
  }, []);

  const filtered = analyses.filter((a) => {
    if (!search) return true;
    const term = search.toLowerCase();
    return (
      a.metadata.subject?.toLowerCase().includes(term) ||
      a.metadata.sender?.toLowerCase().includes(term) ||
      a.metadata.sha256?.toLowerCase().includes(term)
    );
  });

  const handleDownload = async (analysisId: string) => {
    setDownloadError(null);
    setDownloadingId(analysisId);
    try {
      await api.downloadReportPdf(analysisId);
    } catch (err) {
      setDownloadError(err instanceof Error ? err.message : 'Failed to download the report.');
    } finally {
      setDownloadingId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-slate-200">
        <div>
          <h2 className="text-xl font-bold text-slate-900 tracking-tight flex items-center gap-2">
            <FileText size={22} className="text-blue-600" />
            <span>Forensic Intelligence Reports Registry</span>
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Downloadable official forensic PDF documentation with ISO/IEC 27037 cryptographic verification proofs
          </p>
        </div>

        <div className="relative w-full sm:w-72">
          <Search size={14} className="absolute left-3 top-2.5 text-slate-400" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search report by Subject or Hash..."
            className="w-full pl-8 pr-3 py-1.5 border border-slate-300 rounded-lg text-xs text-slate-900 focus:outline-none focus:ring-1 focus:ring-blue-500 bg-white"
          />
        </div>
      </div>

      {downloadError && (
        <div role="alert" className="rounded-lg border border-red-200 bg-red-50 p-3 text-xs text-red-700">
          {downloadError}
        </div>
      )}

      <div className="forensic-card bg-white overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-slate-500 font-semibold uppercase tracking-wider text-[10px] border-b border-slate-200">
              <tr>
                <th className="py-3 px-4">Subject & Sender</th>
                <th className="py-3 px-4">Assessed Risk</th>
                <th className="py-3 px-4">Preserved SHA-256 Digest</th>
                <th className="py-3 px-4">Ingested Timestamp</th>
                <th className="py-3 px-4 text-right">Download PDF</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {loading ? (
                <tr>
                  <td colSpan={5} className="py-12 text-center text-slate-400">Loading reports…</td>
                </tr>
              ) : filtered.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-12 text-center text-slate-400">
                    No forensic reports found. Ingest emails to generate investigation dossiers.
                  </td>
                </tr>
              ) : (
                filtered.map((a) => (
                  <tr key={a._id} className="hover:bg-slate-50/70 transition-colors">
                    <td className="py-3 px-4 max-w-sm">
                      <p className="font-semibold text-slate-900 truncate">
                        {displaySubject(a.metadata)}
                      </p>
                      <p className="text-[11px] text-slate-500 truncate">
                        From name: {displaySenderName(a.metadata)} · Email: {displaySenderEmail(a.metadata)}
                      </p>
                      {a.metadata.input_type === 'body_only' && (
                        <span className="text-[10px] font-semibold text-amber-700">Body-only input (no headers)</span>
                      )}
                    </td>
                    <td className="py-3 px-4">
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={a.threat_analysis.severity} size="sm" />
                        <span className="font-mono text-xs font-bold text-slate-700">
                          {a.threat_analysis.threat_score}/100
                        </span>
                      </div>
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-600 text-[11px] max-w-xs truncate">
                      {a.metadata.sha256}
                    </td>
                    <td className="py-3 px-4 text-slate-500 text-[11px]">
                      {new Date(a.createdAt).toLocaleString()}
                    </td>
                    <td className="py-3 px-4 text-right">
                      <button
                        type="button"
                        onClick={() => handleDownload(a._id)}
                        disabled={downloadingId === a._id}
                        className="px-3 py-1.5 bg-blue-50 hover:bg-blue-600 text-blue-700 hover:text-white rounded-lg font-semibold text-xs transition-colors inline-flex items-center gap-1.5 shadow-2xs"
                      >
                        <FileDown size={14} />
                        <span>{downloadingId === a._id ? 'Downloading…' : 'Export PDF'}</span>
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
