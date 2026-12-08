import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { displaySenderEmail, displaySenderName, displaySubject } from '../utils/analysisPresentation';
import {
  Inbox,
  Search,
  Filter,
  ArrowRight,
  ShieldCheck,
  Calendar,
  Lock,
  Trash2
} from 'lucide-react';

export const AnalysesListPage: React.FC = () => {
  const { user } = useAuth();
  const isRegularUser = user?.role?.toLowerCase() === 'user';

  const [analyses, setAnalyses] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [search, setSearch] = useState('');

  const fetchList = async () => {
    setLoading(true);
    try {
      const res = await api.getAnalyses({
        severity: severityFilter !== 'ALL' ? severityFilter : undefined,
        search: search.trim() || undefined,
        limit: 50
      });
      setAnalyses(res.analyses);
    } catch (err) {
      console.error('Failed to load analyses:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchList();
  }, [severityFilter]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    fetchList();
  };

  const handleDelete = async (id: string, e: React.MouseEvent) => {
    e.preventDefault();
    e.stopPropagation();
    if (!window.confirm('Are you sure you want to delete this scan record?')) return;

    try {
      await api.deleteAnalysis(id);
      setAnalyses((prev) => prev.filter((item) => item._id !== id));
    } catch (err: any) {
      alert('Failed to delete scan: ' + err.message);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-slate-200">
        <div>
          <h2 className="text-xl font-bold text-slate-900 tracking-tight flex items-center gap-2">
            <Inbox size={22} className="text-blue-600" />
            <span>{isRegularUser ? 'My Scan History' : 'Ingested Analyses Repository'}</span>
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            {isRegularUser
              ? 'Your private scan history, cryptographic SHA-256 evidence digests, and threat verdicts'
              : 'Audit-grade repository of parsed email containers, cryptographic SHA-256 hashes, and forensic threat evaluations'}
          </p>
        </div>

        <Link
          to="/submit"
          className="px-3.5 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-colors shadow-xs"
        >
          <span>{isRegularUser ? 'Scan New Email' : 'Ingest New Email'}</span>
        </Link>
      </div>

      {/* Filter and Search Bar */}
      <div className="flex flex-col sm:flex-row items-center justify-between gap-3 bg-white p-3 rounded-lg border border-slate-200">
        <form onSubmit={handleSearchSubmit} className="relative w-full sm:w-80">
          <Search size={14} className="absolute left-3 top-2.5 text-slate-400" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by Subject, Sender, or Hash..."
            className="w-full pl-8 pr-3 py-1.5 border border-slate-300 rounded-lg text-xs text-slate-900 focus:outline-none focus:ring-1 focus:ring-blue-500"
          />
        </form>

        <div className="flex items-center gap-2 w-full sm:w-auto">
          <span className="text-xs text-slate-500 font-semibold whitespace-nowrap">Filter Severity:</span>
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="bg-slate-50 border border-slate-300 rounded-lg px-3 py-1.5 text-xs text-slate-800 font-medium focus:outline-none focus:ring-1 focus:ring-blue-500"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
            <option value="SAFE">Safe</option>
          </select>
        </div>
      </div>

      {/* Table */}
      <div className="forensic-card bg-white overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-slate-500 font-semibold uppercase tracking-wider text-[10px] border-b border-slate-200">
              <tr>
                <th className="py-3 px-4">Subject & Origin</th>
                <th className="py-3 px-4">Severity Tier</th>
                <th className="py-3 px-4">Threat Score</th>
                <th className="py-3 px-4">Preserved Hash (SHA-256)</th>
                <th className="py-3 px-4">Ingestion Date</th>
                <th className="py-3 px-4 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {analyses.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-12 text-center text-slate-400">
                    No matching records found.
                  </td>
                </tr>
              ) : (
                analyses.map((a) => (
                  <tr key={a._id} className="hover:bg-slate-50/70 transition-colors">
                    <td className="py-3.5 px-4 max-w-sm">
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
                    <td className="py-3.5 px-4">
                      <SeverityBadge severity={a.threat_analysis.severity} size="sm" />
                    </td>
                    <td className="py-3.5 px-4 font-mono font-bold">
                      <span className={
                        a.threat_analysis.threat_score >= 70 ? 'text-red-600' :
                        a.threat_analysis.threat_score >= 40 ? 'text-amber-600' :
                        a.threat_analysis.threat_score >= 20 ? 'text-yellow-700' :
                        a.threat_analysis.threat_score > 0 ? 'text-blue-600' :
                        'text-emerald-600'
                      }>
                        {a.threat_analysis.threat_score}/100
                      </span>
                    </td>
                    <td className="py-3.5 px-4 font-mono text-[11px] text-slate-600 max-w-xs truncate">
                      {a.metadata.sha256}
                    </td>
                    <td className="py-3.5 px-4 text-slate-500 text-[11px] whitespace-nowrap">
                      {new Date(a.createdAt).toLocaleString()}
                    </td>
                    <td className="py-3.5 px-4 text-right">
                      <div className="flex items-center justify-end gap-1.5">
                        <Link
                          to={`/analysis/${a._id}`}
                          className="px-2.5 py-1 bg-slate-100 hover:bg-blue-50 hover:text-blue-600 text-slate-700 font-semibold rounded text-[11px] transition-colors inline-flex items-center gap-1"
                        >
                          <span>Inspect</span>
                          <ArrowRight size={12} />
                        </Link>
                        <button
                          onClick={(e) => handleDelete(a._id, e)}
                          className="p-1 text-slate-400 hover:text-red-600 hover:bg-red-50 rounded transition-colors"
                          title="Delete scan record"
                        >
                          <Trash2 size={13} />
                        </button>
                      </div>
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
