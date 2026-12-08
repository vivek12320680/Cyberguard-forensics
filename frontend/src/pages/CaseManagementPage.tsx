import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../services/api';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { displaySenderEmail, displaySenderName, displaySubject } from '../utils/analysisPresentation';
import {
  Briefcase,
  Plus,
  Filter,
  CheckCircle2,
  Clock,
  ArrowRight,
  ShieldAlert,
  Search,
  X
} from 'lucide-react';

export const CaseManagementPage: React.FC = () => {
  const [cases, setCases] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [search, setSearch] = useState('');
  const [modalOpen, setModalOpen] = useState(false);

  // New Case form state
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [severity, setSeverity] = useState('MEDIUM');
  const [assignedAnalyst, setAssignedAnalyst] = useState('Special Agent');
  const [creating, setCreating] = useState(false);

  const fetchCases = async () => {
    setLoading(true);
    try {
      const res = await api.getCases({
        status: statusFilter !== 'ALL' ? statusFilter : undefined
      });
      setCases(res.cases);
    } catch (err) {
      console.error('Failed to load cases:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchCases();
  }, [statusFilter]);

  const handleCreateCase = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim()) return;
    setCreating(true);
    try {
      await api.createCase({
        title,
        description,
        severity,
        assignedAnalyst
      });
      setModalOpen(false);
      setTitle('');
      setDescription('');
      fetchCases();
    } catch (err: any) {
      alert('Error creating case: ' + err.message);
    } finally {
      setCreating(false);
    }
  };

  const filteredCases = cases.filter((c) => {
    if (!search) return true;
    const term = search.toLowerCase();
    return c.caseId.toLowerCase().includes(term) || c.title.toLowerCase().includes(term);
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-slate-200">
        <div>
          <h2 className="text-xl font-bold text-slate-900 tracking-tight flex items-center gap-2">
            <Briefcase size={22} className="text-blue-600" />
            <span>Forensic Incident & Case Management</span>
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Preserve chain of custody, correlate evidence artifacts, manage analyst notes, and track resolution timelines
          </p>
        </div>

        <button
          onClick={() => setModalOpen(true)}
          className="px-3.5 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-colors shadow-xs"
        >
          <Plus size={15} />
          <span>New Forensic Case</span>
        </button>
      </div>

      {/* Filter and Search Bar */}
      <div className="flex flex-col sm:flex-row items-center justify-between gap-3 bg-white p-3 rounded-lg border border-slate-200">
        <div className="relative w-full sm:w-72">
          <Search size={14} className="absolute left-3 top-2.5 text-slate-400" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by Case ID or title..."
            className="w-full pl-8 pr-3 py-1.5 border border-slate-300 rounded-lg text-xs text-slate-900 focus:outline-none focus:ring-1 focus:ring-blue-500"
          />
        </div>

        <div className="flex items-center gap-2 w-full sm:w-auto">
          <span className="text-xs text-slate-500 font-semibold whitespace-nowrap">Filter Status:</span>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="bg-slate-50 border border-slate-300 rounded-lg px-3 py-1.5 text-xs text-slate-800 font-medium focus:outline-none focus:ring-1 focus:ring-blue-500"
          >
            <option value="ALL">All Statuses</option>
            <option value="Open">Open</option>
            <option value="Investigating">Investigating</option>
            <option value="Awaiting Review">Awaiting Review</option>
            <option value="Resolved">Resolved</option>
            <option value="Closed">Closed</option>
          </select>
        </div>
      </div>

      {/* Cases Table */}
      <div className="forensic-card bg-white overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-slate-500 font-semibold uppercase tracking-wider text-[10px] border-b border-slate-200">
              <tr>
                <th className="py-3 px-4">Case Identifier</th>
                <th className="py-3 px-4">Investigation Title</th>
                <th className="py-3 px-4">Severity</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4">Assigned Analyst</th>
                <th className="py-3 px-4">Linked Evidence</th>
                <th className="py-3 px-4 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {filteredCases.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-12 text-center text-slate-400">
                    No cases match the query. Click "New Forensic Case" to open an investigation.
                  </td>
                </tr>
              ) : (
                filteredCases.map((c) => (
                  <tr key={c._id} className="hover:bg-slate-50/70 transition-colors">
                    <td className="py-3.5 px-4 font-mono font-bold text-blue-700">
                      {c.caseId}
                    </td>
                    <td className="py-3.5 px-4 font-semibold text-slate-900 max-w-sm truncate">
                      {c.title}
                    </td>
                    <td className="py-3.5 px-4">
                      <SeverityBadge severity={c.severity} size="sm" />
                    </td>
                    <td className="py-3.5 px-4 font-medium">
                      <span className={`px-2 py-0.5 rounded text-[11px] font-semibold border ${
                        c.status === 'Open'
                          ? 'bg-blue-50 text-blue-700 border-blue-200'
                          : c.status === 'Investigating'
                          ? 'bg-amber-50 text-amber-700 border-amber-200'
                          : c.status === 'Resolved'
                          ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                          : 'bg-slate-100 text-slate-600 border-slate-200'
                      }`}>
                        {c.status}
                      </span>
                    </td>
                    <td className="py-3.5 px-4 text-slate-600 font-medium">
                      {c.assignedAnalyst || 'Unassigned'}
                    </td>
                    <td className="py-3.5 px-4 text-slate-500 font-mono text-[11px]">
                      {c.associatedAnalyses?.length ? (
                        <div className="space-y-1">
                          {c.associatedAnalyses.slice(0, 1).map((analysis: any) => (
                            <Link
                              key={analysis._id}
                              to={`/analysis/${analysis._id}`}
                              className="block max-w-[20rem] hover:text-blue-700"
                            >
                              <span className="block truncate font-sans font-semibold text-slate-800">
                                {displaySubject(analysis.metadata)}
                              </span>
                              <span className="block truncate font-sans text-[10px] text-slate-500">
                                From: {displaySenderName(analysis.metadata)} · {displaySenderEmail(analysis.metadata)}
                              </span>
                              {analysis.metadata?.input_type === 'body_only' && (
                                <span className="block text-[10px] font-sans font-semibold text-amber-700">Body-only input</span>
                              )}
                              <span className="font-mono text-[10px] text-slate-600">
                                {analysis.threat_analysis?.threat_score}/100 · {analysis.threat_analysis?.severity} · SHA-256 {analysis.metadata?.sha256?.slice(0, 12)}
                              </span>
                            </Link>
                          ))}
                          {c.associatedAnalyses.length > 1 && <span>+{c.associatedAnalyses.length - 1} more</span>}
                        </div>
                      ) : (
                        'No linked analysis'
                      )}
                    </td>
                    <td className="py-3.5 px-4 text-right">
                      <Link
                        to={`/cases/${c._id}`}
                        className="px-3 py-1 bg-slate-100 hover:bg-blue-50 hover:text-blue-600 text-slate-700 font-semibold rounded text-[11px] transition-colors inline-flex items-center gap-1"
                      >
                        <span>Manage</span>
                        <ArrowRight size={12} />
                      </Link>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* New Case Modal */}
      {modalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 backdrop-blur-xs p-4">
          <div className="bg-white rounded-xl shadow-xl max-w-lg w-full border border-slate-200 overflow-hidden animate-in fade-in zoom-in-95 duration-150">
            <div className="p-5 border-b border-slate-200 flex items-center justify-between bg-slate-50">
              <h3 className="font-bold text-sm text-slate-900 flex items-center gap-2">
                <Briefcase size={16} className="text-blue-600" />
                Initialize New Forensic Incident Case
              </h3>
              <button
                onClick={() => setModalOpen(false)}
                className="text-slate-400 hover:text-slate-600 p-1"
              >
                <X size={16} />
              </button>
            </div>

            <form onSubmit={handleCreateCase} className="p-6 space-y-4">
              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">
                  Investigation Title
                </label>
                <input
                  type="text"
                  required
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder="e.g. Q4 Executive Wire Phishing Outbreak"
                  className="w-full px-3 py-2 border border-slate-300 rounded-lg text-xs text-slate-900 focus:outline-none focus:ring-1 focus:ring-blue-500"
                />
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">
                  Incident Description & Hypothesis
                </label>
                <textarea
                  rows={3}
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="Summarize threat indicators, initial infection vector, or targeted mailboxes..."
                  className="w-full px-3 py-2 border border-slate-300 rounded-lg text-xs text-slate-900 focus:outline-none focus:ring-1 focus:ring-blue-500"
                />
              </div>

              <div className="grid grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">
                    Threat Severity
                  </label>
                  <select
                    value={severity}
                    onChange={(e) => setSeverity(e.target.value)}
                    className="w-full px-3 py-2 border border-slate-300 rounded-lg text-xs text-slate-900 focus:outline-none focus:ring-1 focus:ring-blue-500"
                  >
                    <option value="LOW">LOW</option>
                    <option value="SAFE">SAFE</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="HIGH">HIGH</option>
                    <option value="CRITICAL">CRITICAL</option>
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">
                    Assignee
                  </label>
                  <input
                    type="text"
                    value={assignedAnalyst}
                    onChange={(e) => setAssignedAnalyst(e.target.value)}
                    className="w-full px-3 py-2 border border-slate-300 rounded-lg text-xs text-slate-900 focus:outline-none focus:ring-1 focus:ring-blue-500"
                  />
                </div>
              </div>

              <div className="pt-4 border-t border-slate-100 flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setModalOpen(false)}
                  className="px-4 py-2 border border-slate-300 rounded-lg text-xs font-medium text-slate-700 hover:bg-slate-50 transition-colors"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={creating || !title.trim()}
                  className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-lg text-xs font-semibold transition-colors disabled:opacity-50"
                >
                  {creating ? 'Opening Case...' : 'Open Case File'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
