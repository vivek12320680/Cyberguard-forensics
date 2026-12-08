import React, { useState, useEffect } from 'react';
import { useParams, Link } from 'react-router-dom';
import { api } from '../services/api';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { displaySenderEmail, displaySenderName, displaySubject } from '../utils/analysisPresentation';
import {
  Briefcase,
  Clock,
  MessageSquare,
  ShieldCheck,
  Lock,
  Plus,
  Send,
  ArrowLeft,
  ChevronRight,
  AlertCircle,
  FileText
} from 'lucide-react';

export const CaseDetailPage: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const [caseItem, setCaseItem] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [noteText, setNoteText] = useState('');
  const [submittingNote, setSubmittingNote] = useState(false);
  const [status, setStatus] = useState('');
  const [severity, setSeverity] = useState('');

  const fetchCase = async () => {
    if (!id) return;
    try {
      const res = await api.getCaseById(id);
      setCaseItem(res.case);
      setStatus(res.case.status);
      setSeverity(res.case.severity);
    } catch (err) {
      console.error('Failed to load case:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchCase();
  }, [id]);

  const handleStatusChange = async (newStatus: string) => {
    if (!id) return;
    setStatus(newStatus);
    try {
      await api.updateCase(id, { status: newStatus });
      fetchCase();
    } catch (err) {
      console.error('Error updating status:', err);
    }
  };

  const handleSeverityChange = async (newSeverity: string) => {
    if (!id) return;
    setSeverity(newSeverity);
    try {
      await api.updateCase(id, { severity: newSeverity });
      fetchCase();
    } catch (err) {
      console.error('Error updating severity:', err);
    }
  };

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!id || !noteText.trim() || submittingNote) return;
    setSubmittingNote(true);
    try {
      await api.addCaseNote(id, noteText);
      setNoteText('');
      fetchCase();
    } catch (err) {
      console.error('Error adding note:', err);
    } finally {
      setSubmittingNote(false);
    }
  };

  if (loading) {
    return <div className="py-20 text-center text-xs text-slate-500">Loading case record...</div>;
  }

  if (!caseItem) {
    return (
      <div className="forensic-card p-8 text-center space-y-4">
        <AlertCircle size={32} className="text-red-500 mx-auto" />
        <h3 className="text-base font-bold text-slate-900">Case Record Not Found</h3>
        <Link to="/cases" className="text-xs text-blue-600 font-semibold inline-flex items-center gap-1">
          <ArrowLeft size={14} /> Back to Case Management
        </Link>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header & Controls */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-2 border-b border-slate-200">
        <div>
          <div className="flex items-center gap-2 text-xs text-slate-500 mb-1">
            <Link to="/cases" className="hover:text-blue-600">Cases</Link>
            <ChevronRight size={12} />
            <span className="font-mono font-bold text-slate-700">{caseItem.caseId}</span>
          </div>
          <h2 className="text-xl font-bold text-slate-900 tracking-tight flex items-center gap-3">
            <span>{caseItem.title}</span>
            <SeverityBadge severity={severity} size="md" />
          </h2>
        </div>

        {/* Status & Severity Updaters */}
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-1.5 text-xs">
            <span className="text-slate-500 font-medium">Status:</span>
            <select
              value={status}
              onChange={(e) => handleStatusChange(e.target.value)}
              className="bg-white border border-slate-300 rounded-lg px-2.5 py-1.5 text-xs font-semibold text-slate-800 focus:outline-none focus:ring-1 focus:ring-blue-500"
            >
              <option value="Open">Open</option>
              <option value="Investigating">Investigating</option>
              <option value="Awaiting Review">Awaiting Review</option>
              <option value="Resolved">Resolved</option>
              <option value="Closed">Closed</option>
            </select>
          </div>

          <div className="flex items-center gap-1.5 text-xs">
            <span className="text-slate-500 font-medium">Severity:</span>
            <select
              value={severity}
              onChange={(e) => handleSeverityChange(e.target.value)}
              disabled={Boolean(caseItem.associatedAnalyses?.length)}
              className="bg-white border border-slate-300 rounded-lg px-2.5 py-1.5 text-xs font-semibold text-slate-800 focus:outline-none focus:ring-1 focus:ring-blue-500"
            >
              <option value="SAFE">SAFE</option>
              <option value="LOW">LOW</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="HIGH">HIGH</option>
              <option value="CRITICAL">CRITICAL</option>
            </select>
            {caseItem.associatedAnalyses?.length > 0 && (
              <span className="text-[10px] text-slate-500">Derived from linked email score</span>
            )}
          </div>
        </div>
      </div>

      {caseItem.associatedAnalyses?.length > 0 && (
        <section className="forensic-card p-5 bg-white space-y-3">
          <h3 className="text-sm font-bold text-slate-900">Linked analysis identity</h3>
          <div className="divide-y divide-slate-100">
            {caseItem.associatedAnalyses.map((analysis: any) => (
              <Link
                key={analysis._id}
                to={`/analysis/${analysis._id}`}
                className="flex flex-col gap-2 py-3 hover:bg-slate-50 sm:flex-row sm:items-center sm:justify-between"
              >
                <span className="min-w-0">
                  <span className="block truncate text-xs font-semibold text-slate-900">{displaySubject(analysis.metadata)}</span>
                  <span className="block truncate text-[11px] text-slate-500">
                    From: {displaySenderName(analysis.metadata)} · {displaySenderEmail(analysis.metadata)}
                  </span>
                  <span className="block truncate font-mono text-[10px] text-slate-600">
                    SHA-256: {analysis.metadata?.sha256 || 'Not recorded'}
                  </span>
                </span>
                <span className="flex shrink-0 items-center gap-2">
                  <SeverityBadge severity={analysis.threat_analysis?.severity || 'UNKNOWN'} size="sm" />
                  <span className="font-mono text-xs font-bold">{analysis.threat_analysis?.threat_score}/100</span>
                </span>
              </Link>
            ))}
          </div>
        </section>
      )}

      {/* Case Details Summary */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 forensic-card p-5 bg-white space-y-4">
          <h3 className="text-xs font-bold uppercase tracking-wider text-slate-500">
            Case Overview & Hypothesis
          </h3>
          <p className="text-xs text-slate-700 leading-relaxed">
            {caseItem.description || 'No detailed hypothesis provided.'}
          </p>

          <div className="grid grid-cols-2 sm:grid-cols-3 gap-4 pt-3 border-t border-slate-100 text-xs">
            <div>
              <span className="text-slate-400 block text-[10px] uppercase font-bold">Lead Analyst</span>
              <span className="font-semibold text-slate-900">{caseItem.assignedAnalyst || 'Unassigned'}</span>
            </div>
            <div>
              <span className="text-slate-400 block text-[10px] uppercase font-bold">Opened Date</span>
              <span className="text-slate-700">{new Date(caseItem.createdAt).toLocaleDateString()}</span>
            </div>
            <div>
              <span className="text-slate-400 block text-[10px] uppercase font-bold">Evidence Count</span>
              <span className="font-mono text-slate-900 font-bold">{caseItem.evidenceItems?.length || 0} Artifacts</span>
            </div>
          </div>
        </div>

        {/* Evidence Integrity Status Card */}
        <div className="forensic-card p-5 bg-white space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-500">
              Evidence Hash Status
            </h3>
            <span className={`rounded-full px-2 py-1 text-[10px] font-semibold ${
              caseItem.evidenceItems?.length && caseItem.evidenceItems.every((item: any) => item.verified)
                ? 'bg-emerald-100 text-emerald-800'
                : 'bg-amber-100 text-amber-800'
            }`}>
              {caseItem.evidenceItems?.length && caseItem.evidenceItems.every((item: any) => item.verified)
                ? 'HASH MATCH'
                : caseItem.evidenceItems?.length ? 'CHECK REQUIRED' : 'NO EVIDENCE'}
            </span>
          </div>
          <p className="text-xs text-slate-600 leading-relaxed">
            Attached email digests are compared with currently preserved bytes when case details load. Audit events are stored in MongoDB and are not cryptographically chained.
          </p>
          <div className="pt-2 border-t border-slate-100">
            <span className="text-[11px] text-slate-500 font-mono block">
              Case Digest Anchor:
            </span>
            <span className="font-mono text-[11px] text-slate-800 break-all select-all font-semibold">
              {caseItem.evidenceItems?.[0]?.sha256 || 'Initialized Case Record'}
            </span>
          </div>
        </div>
      </div>

      {/* Linked Analyses & Evidence Table */}
      <div className="forensic-card p-5 bg-white space-y-4">
        <h3 className="text-sm font-bold text-slate-900">Associated Email Telemetry & Evidence Artifacts</h3>
        <div className="border border-slate-200 rounded-lg overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-slate-500 uppercase tracking-wider text-[10px] border-b border-slate-200 font-semibold">
              <tr>
                <th className="py-2.5 px-3">Evidence Item</th>
                <th className="py-2.5 px-3">Type</th>
                <th className="py-2.5 px-3">SHA-256 Digest</th>
                <th className="py-2.5 px-3">Verification</th>
                <th className="py-2.5 px-3">Added At</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 font-mono">
              {(caseItem.evidenceItems || []).length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-6 text-center text-slate-400 font-sans">
                    No evidence items attached yet.
                  </td>
                </tr>
              ) : (
                caseItem.evidenceItems.map((ev: any, idx: number) => (
                  <tr key={idx} className="hover:bg-slate-50">
                    <td className="py-2.5 px-3 font-sans font-semibold text-slate-900">{ev.name}</td>
                    <td className="py-2.5 px-3 font-sans text-slate-600">{ev.type}</td>
                    <td className="py-2.5 px-3 text-slate-700 break-all">{ev.sha256}</td>
                    <td className="py-2.5 px-3 font-sans">
                      <span className={ev.verified
                        ? 'badge-safe text-[10px]'
                        : 'rounded-full border border-amber-200 bg-amber-50 px-2 py-1 text-[10px] font-semibold text-amber-800'}>
                        {ev.verified ? 'HASH MATCH' : 'NOT VERIFIED'}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-slate-500 text-[11px] font-sans">
                      {new Date(ev.addedAt).toLocaleTimeString()}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Split: Notes & Timeline */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Analyst Notes Log */}
        <div className="forensic-card p-5 bg-white space-y-4">
          <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
            <MessageSquare size={16} className="text-blue-600" />
            <span>Forensic Analyst Activity Notes</span>
          </h3>

          <div className="space-y-3 max-h-80 overflow-y-auto pr-1">
            {(caseItem.notes || []).length === 0 ? (
              <p className="text-xs text-slate-400 italic py-4 text-center">No notes appended yet.</p>
            ) : (
              caseItem.notes.map((n: any, idx: number) => (
                <div key={idx} className="bg-slate-50 p-3 rounded-lg border border-slate-200 text-xs space-y-1">
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="font-semibold text-slate-900">{n.author}</span>
                    <span className="text-slate-400 font-mono">
                      {new Date(n.createdAt).toLocaleString()}
                    </span>
                  </div>
                  <p className="text-slate-700 leading-relaxed">{n.text}</p>
                </div>
              ))
            )}
          </div>

          <form onSubmit={handleAddNote} className="pt-2 border-t border-slate-100 flex gap-2">
            <input
              type="text"
              value={noteText}
              onChange={(e) => setNoteText(e.target.value)}
              placeholder="Record forensic observation or triage update..."
              className="flex-1 bg-slate-50 border border-slate-300 rounded-lg px-3 py-2 text-xs text-slate-900 focus:outline-none focus:ring-1 focus:ring-blue-500"
            />
            <button
              type="submit"
              disabled={submittingNote || !noteText.trim()}
              className="px-3.5 py-2 bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-colors"
            >
              <Send size={13} />
              <span>Post</span>
            </button>
          </form>
        </div>

        {/* Chronological Event Timeline */}
        <div className="forensic-card p-5 bg-white space-y-4">
          <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
            <Clock size={16} className="text-teal-600" />
            <span>Incident Milestone Event Timeline</span>
          </h3>

          <div className="space-y-3 relative before:absolute before:inset-0 before:left-2 before:w-0.5 before:bg-slate-200 max-h-80 overflow-y-auto pr-1">
            {(caseItem.timeline || []).map((t: any, idx: number) => (
              <div key={idx} className="relative flex items-start gap-3 pl-6">
                <div className="absolute left-1 top-1.5 w-2.5 h-2.5 rounded-full bg-blue-600 border-2 border-white" />
                <div className="text-xs space-y-0.5">
                  <div className="flex items-center gap-2">
                    <span className="font-semibold text-slate-900">{t.type}</span>
                    <span className="text-[10px] text-slate-400 font-mono">
                      {new Date(t.timestamp).toLocaleTimeString()}
                    </span>
                  </div>
                  <p className="text-slate-600 text-[11px] leading-relaxed">{t.description}</p>
                  <span className="text-[10px] text-slate-400 font-mono">Actor: {t.user}</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
