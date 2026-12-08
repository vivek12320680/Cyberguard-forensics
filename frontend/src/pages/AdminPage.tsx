import React, { useState, useEffect } from 'react';
import { useSearchParams } from 'react-router-dom';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import {
  ShieldCheck,
  Server,
  Database,
  Users,
  Lock,
  Clock,
  Cpu,
  RefreshCw,
  KeyRound,
  CheckCircle2,
  AlertTriangle,
  UserCheck,
  Shield,
  Activity
} from 'lucide-react';

export const AdminPage: React.FC = () => {
  const { user } = useAuth();
  const isAdmin = user?.role?.toLowerCase() === 'admin';
  const [searchParams, setSearchParams] = useSearchParams();

  const [activeTab, setActiveTab] = useState<'audit' | 'users' | 'integrations' | 'health'>(
    isAdmin ? 'health' : 'audit'
  );
  const [auditLogs, setAuditLogs] = useState<any[]>([]);
  const [usersList, setUsersList] = useState<any[]>([]);
  const [systemHealth, setSystemHealth] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);
  const [resetLink, setResetLink] = useState<{ email: string; url: string; expiresAt: string } | null>(null);
  const [resettingUserId, setResettingUserId] = useState<string | null>(null);
  const [resetLinkCopied, setResetLinkCopied] = useState(false);

  const fetchAuditLogs = async () => {
    const res = await api.getAuditLogs({ limit: 50 });
    setAuditLogs(res.logs || []);
  };

  const fetchUsers = async () => {
    if (!isAdmin) return;
    const res = await api.getAllUsers();
    setUsersList(res.users || []);
  };

  const fetchSystemHealth = async () => {
    if (!isAdmin) return;
    const res = await api.getSystemHealth();
    setSystemHealth(res);
  };

  const loadData = async () => {
    setLoading(true);
    setError(null);
    try {
      await Promise.all([
        fetchAuditLogs(),
        isAdmin ? fetchUsers() : Promise.resolve(),
        isAdmin ? fetchSystemHealth() : Promise.resolve()
      ]);
    } catch (err: any) {
      setError(err.message || 'Error loading administration data');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, [isAdmin]);

  useEffect(() => {
    const requestedTab = searchParams.get('tab');
    const allowedTabs = isAdmin
      ? ['audit', 'users', 'integrations', 'health']
      : ['audit', 'integrations'];
    setActiveTab(
      requestedTab && allowedTabs.includes(requestedTab)
        ? requestedTab as 'audit' | 'users' | 'integrations' | 'health'
        : isAdmin ? 'health' : 'audit'
    );
  }, [searchParams, isAdmin]);

  const selectTab = (tab: 'audit' | 'users' | 'integrations' | 'health') => {
    setActiveTab(tab);
    setSearchParams({ tab });
  };

  const handleRoleChange = async (targetUserId: string, newRole: string) => {
    try {
      await api.updateUserRole(targetUserId, { role: newRole });
      setActionSuccess(`User role successfully updated to ${newRole}`);
      fetchUsers();
      fetchAuditLogs();
      setTimeout(() => setActionSuccess(null), 4000);
    } catch (err: any) {
      setError(err.message || 'Failed to update user role');
    }
  };

  const handleStatusToggle = async (targetUserId: string, currentActive: boolean) => {
    try {
      await api.updateUserRole(targetUserId, { isActive: !currentActive });
      setActionSuccess(`User status changed to ${!currentActive ? 'Active' : 'Deactivated'}`);
      fetchUsers();
      fetchAuditLogs();
      setTimeout(() => setActionSuccess(null), 4000);
    } catch (err: any) {
      setError(err.message || 'Failed to toggle status');
    }
  };

  const handleCreatePasswordResetLink = async (targetUser: any) => {
    setError(null);
    setActionSuccess(null);
    setResetLinkCopied(false);
    setResettingUserId(targetUser._id);
    try {
      const response = await api.createAdminPasswordResetLink(targetUser._id);
      setResetLink({
        email: targetUser.email,
        url: response.resetUrl,
        expiresAt: response.expiresAt
      });
      setActionSuccess(`A one-time reset link was generated for ${targetUser.email}.`);
      fetchUsers();
      fetchAuditLogs();
    } catch (err: any) {
      setError(err.message || 'Failed to generate password reset link');
    } finally {
      setResettingUserId(null);
    }
  };

  const handleCopyResetLink = async () => {
    if (!resetLink) return;
    try {
      await navigator.clipboard.writeText(resetLink.url);
      setResetLinkCopied(true);
    } catch {
      setError('Clipboard access failed. Select and copy the reset link manually.');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-slate-200">
        <div>
          <h2 className="text-xl font-bold text-slate-900 tracking-tight flex items-center gap-2">
            <ShieldCheck size={22} className="text-emerald-600" />
            <span>Platform Administration & Audit Ledger</span>
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Role-based user management, live service health, and security event review
          </p>
        </div>

        <button
          onClick={loadData}
          disabled={loading}
          className="px-3 py-2 bg-white border border-slate-300 hover:bg-slate-50 text-slate-700 rounded-lg text-xs font-medium transition-colors flex items-center gap-1.5 shadow-2xs self-start"
        >
          <RefreshCw size={13} className={loading ? 'animate-spin' : ''} />
          <span>Refresh</span>
        </button>
      </div>

      {actionSuccess && (
        <div className="bg-emerald-50 border border-emerald-200 text-emerald-800 text-xs p-3 rounded-lg flex items-center gap-2">
          <CheckCircle2 size={15} className="shrink-0 text-emerald-600" />
          <span>{actionSuccess}</span>
        </div>
      )}

      {error && (
        <div className="bg-red-50 border border-red-200 text-red-700 text-xs p-3 rounded-lg flex items-center gap-2">
          <AlertTriangle size={15} className="shrink-0 text-red-600" />
          <span>{error}</span>
        </div>
      )}

      {resetLink && (
        <section className="forensic-card space-y-3 border border-amber-200 bg-amber-50 p-4" aria-label="One-time password reset link">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h3 className="text-sm font-bold text-amber-950">One-time reset link generated</h3>
              <p className="mt-1 text-xs text-amber-900">
                For {resetLink.email}. Expires {new Date(resetLink.expiresAt).toLocaleString()}. Share only through an approved private channel.
              </p>
            </div>
            <button
              type="button"
              onClick={() => setResetLink(null)}
              aria-label="Dismiss reset link"
              className="rounded px-2 py-1 text-xs font-semibold text-amber-900 hover:bg-amber-100"
            >
              Dismiss
            </button>
          </div>
          <div className="flex flex-col gap-2 sm:flex-row">
            <input
              type="text"
              readOnly
              value={resetLink.url}
              onFocus={(event) => event.currentTarget.select()}
              aria-label="One-time password reset URL"
              className="min-w-0 flex-1 rounded-lg border border-amber-300 bg-white px-3 py-2 font-mono text-xs text-slate-800"
            />
            <button
              type="button"
              onClick={handleCopyResetLink}
              className="rounded-lg bg-amber-800 px-3 py-2 text-xs font-semibold text-white hover:bg-amber-900"
            >
              {resetLinkCopied ? 'Copied' : 'Copy link'}
            </button>
          </div>
          <p className="text-[11px] text-amber-900">
            The link is single-use and expires after 30 minutes. It is not stored in the audit log.
          </p>
        </section>
      )}

      {isAdmin && systemHealth && (
        <section className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
          {Object.entries(systemHealth.services || {}).map(([key, service]: [string, any]) => {
            const healthy = ['ONLINE', 'AVAILABLE', 'CONFIGURED'].includes(service.status);
            return (
              <div key={key} className="forensic-card space-y-2 bg-white p-4">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-bold capitalize text-slate-700">{key.replace(/([A-Z])/g, ' $1')}</span>
                  {key === 'database' ? <Database size={15} className="text-purple-600" /> :
                    key === 'api' ? <Server size={15} className="text-blue-600" /> :
                      key === 'virusTotal' ? <KeyRound size={15} className="text-amber-600" /> :
                        <Cpu size={15} className="text-teal-600" />}
                </div>
                <p className={`font-mono text-sm font-bold ${healthy ? 'text-emerald-700' : service.status === 'NOT_CONFIGURED' ? 'text-slate-600' : 'text-amber-700'}`}>
                  {service.status}
                </p>
                <p className="text-[11px] leading-relaxed text-slate-500">{service.detail}</p>
              </div>
            );
          })}
        </section>
      )}

      {/* Navigation Tabs */}
      <div className="flex border-b border-slate-200 gap-4 text-xs font-semibold">
        <button
          onClick={() => selectTab('audit')}
          className={`pb-2.5 transition-colors border-b-2 flex items-center gap-1.5 ${
            activeTab === 'audit'
              ? 'border-blue-600 text-blue-600'
              : 'border-transparent text-slate-500 hover:text-slate-800'
          }`}
        >
          <Clock size={14} />
          <span>NIST Audit Trail ({auditLogs.length})</span>
        </button>

        {isAdmin && (
          <button
            onClick={() => selectTab('users')}
            className={`pb-2.5 transition-colors border-b-2 flex items-center gap-1.5 ${
              activeTab === 'users'
                ? 'border-blue-600 text-blue-600'
                : 'border-transparent text-slate-500 hover:text-slate-800'
            }`}
          >
            <Users size={14} />
            <span>User & Role Management ({usersList.length})</span>
          </button>
        )}

        <button
          onClick={() => selectTab('integrations')}
          className={`pb-2.5 transition-colors border-b-2 flex items-center gap-1.5 ${
            activeTab === 'integrations'
              ? 'border-blue-600 text-blue-600'
              : 'border-transparent text-slate-500 hover:text-slate-800'
          }`}
        >
          <Shield size={14} />
          <span>Security & Standards Policy</span>
        </button>

        {isAdmin && (
          <button
            onClick={() => selectTab('health')}
            className={`pb-2.5 transition-colors border-b-2 flex items-center gap-1.5 ${
              activeTab === 'health'
                ? 'border-blue-600 text-blue-600'
                : 'border-transparent text-slate-500 hover:text-slate-800'
            }`}
          >
            <Activity size={14} />
            <span>System Health</span>
          </button>
        )}
      </div>

      {/* Tab 1: Real Audit Ledger */}
      {activeTab === 'audit' && (
        <div className="forensic-card bg-white p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-100 pb-3">
            <div>
              <h3 className="text-sm font-bold text-slate-900">Security Audit Event Log</h3>
              <p className="text-xs text-slate-500">
                Chronological events stored in MongoDB. This log is not currently hash-chained or independently tamper-evident.
              </p>
            </div>
            <span className="rounded border border-slate-200 bg-slate-50 px-2 py-1 text-[10px] font-semibold text-slate-600">DATABASE EVENT LOG</span>
          </div>

          <div className="border border-slate-200 rounded-lg overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-50 text-slate-500 uppercase tracking-wider text-[10px] border-b border-slate-200 font-semibold font-sans">
                <tr>
                  <th className="py-2.5 px-3">Audit Action</th>
                  <th className="py-2.5 px-3">Actor Email</th>
                  <th className="py-2.5 px-3">Resource Type</th>
                  <th className="py-2.5 px-3">Resource ID / Hash</th>
                  <th className="py-2.5 px-3 text-right">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 font-sans">
                {auditLogs.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-6 text-center text-slate-400 text-xs">
                      No audit events recorded yet.
                    </td>
                  </tr>
                ) : (
                  auditLogs.map((log: any, idx: number) => (
                    <tr key={log._id || idx} className="hover:bg-slate-50">
                      <td className="py-2.5 px-3 font-mono font-bold text-slate-900">{log.action}</td>
                      <td className="py-2.5 px-3 text-slate-600">{log.userEmail}</td>
                      <td className="py-2.5 px-3 text-blue-700 font-medium">{log.resourceType}</td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-slate-500 truncate max-w-xs">
                        {log.details?.sha256 ? `${log.details.sha256.substring(0, 16)}...` : log.resourceId || 'N/A'}
                      </td>
                      <td className="py-2.5 px-3 text-right text-slate-500 text-[11px]">
                        {new Date(log.timestamp || log.createdAt).toLocaleString()}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Tab 2: User & Role Management (Admin Only) */}
      {activeTab === 'users' && isAdmin && (
        <div className="forensic-card bg-white p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-100 pb-3">
            <div>
              <h3 className="text-sm font-bold text-slate-900">System Users & RBAC Authorization</h3>
              <p className="text-xs text-slate-500">
                Grant or restrict access across Regular User, Security Analyst, and System Admin roles
              </p>
            </div>
            <span className="text-xs font-semibold px-2 py-0.5 bg-blue-50 text-blue-700 border border-blue-200 rounded">
              Total Accounts: {usersList.length}
            </span>
          </div>

          <div className="border border-slate-200 rounded-lg overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 text-slate-500 uppercase tracking-wider text-[10px] border-b border-slate-200 font-semibold">
                <tr>
                  <th className="py-2.5 px-3">Name</th>
                  <th className="py-2.5 px-3">Email</th>
                  <th className="py-2.5 px-3">Organization</th>
                  <th className="py-2.5 px-3">Current Role</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {usersList.map((u: any) => (
                  <tr key={u._id} className="hover:bg-slate-50">
                    <td className="py-2.5 px-3 font-semibold text-slate-900">{u.name}</td>
                    <td className="py-2.5 px-3 text-slate-600">{u.email}</td>
                    <td className="py-2.5 px-3 text-slate-500">{u.organization || 'General'}</td>
                    <td className="py-2.5 px-3">
                      <select
                        value={u.role}
                        disabled={u.email === 'analyst@forensics.sih.gov'}
                        onChange={(e) => handleRoleChange(u._id, e.target.value)}
                        className="bg-white border border-slate-300 rounded px-2 py-1 text-xs font-medium text-slate-800"
                      >
                        <option value="user">User (Individual)</option>
                        <option value="analyst">Analyst (Investigator)</option>
                        <option value="admin">Admin (SOC Lead)</option>
                      </select>
                    </td>
                    <td className="py-2.5 px-3">
                      <span className={`text-[10px] font-bold px-2 py-0.5 rounded-full ${
                        u.isActive !== false ? 'bg-emerald-100 text-emerald-800' : 'bg-red-100 text-red-800'
                      }`}>
                        {u.isActive !== false ? 'Active' : 'Deactivated'}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-right">
                      {user?.id !== u._id && u.isActive !== false && (
                        <button
                          type="button"
                          disabled={resettingUserId === u._id}
                          onClick={() => handleCreatePasswordResetLink(u)}
                          className="mr-2 rounded bg-blue-50 px-2.5 py-1 text-[11px] font-semibold text-blue-700 transition-colors hover:bg-blue-100 disabled:opacity-50"
                        >
                          {resettingUserId === u._id ? 'Generating…' : 'Reset password'}
                        </button>
                      )}
                      {u.email !== 'analyst@forensics.sih.gov' && (
                        <button
                          onClick={() => handleStatusToggle(u._id, u.isActive !== false)}
                          className={`px-2.5 py-1 rounded text-[11px] font-semibold transition-colors ${
                            u.isActive !== false
                              ? 'bg-red-50 text-red-600 hover:bg-red-100'
                              : 'bg-emerald-50 text-emerald-700 hover:bg-emerald-100'
                          }`}
                        >
                          {u.isActive !== false ? 'Deactivate' : 'Reactivate'}
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {activeTab === 'health' && isAdmin && (
        <section className="forensic-card space-y-4 bg-white p-5">
          <div className="flex items-start justify-between gap-3 border-b border-slate-100 pb-3">
            <div>
              <h3 className="text-sm font-bold text-slate-900">Live service health</h3>
              <p className="mt-1 text-xs text-slate-500">
                Status is probed by the backend when this page loads. Optional providers are reported as configured, not assumed online.
              </p>
            </div>
            <span className={`rounded-full px-2.5 py-1 text-[10px] font-bold ${
              systemHealth?.status === 'HEALTHY' ? 'bg-emerald-100 text-emerald-800' : 'bg-amber-100 text-amber-800'
            }`}>
              {systemHealth?.status || 'UNAVAILABLE'}
            </span>
          </div>
          <p className="text-[11px] text-slate-500">
            Checked {systemHealth?.checkedAt ? new Date(systemHealth.checkedAt).toLocaleString() : 'not yet checked'}.
            Refresh to probe services again.
          </p>
        </section>
      )}

      {/* Tab 3: Security & Standards Policy */}
      {activeTab === 'integrations' && (
        <div className="forensic-card bg-white p-5 space-y-4">
          <h3 className="text-sm font-bold text-slate-900">Forensics & Application Security Policies</h3>
          
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs text-slate-600">
            <div className="border border-slate-200 rounded-lg p-4 space-y-2">
              <h4 className="font-bold text-slate-800 flex items-center gap-1.5">
                <Lock size={15} className="text-blue-600" />
                <span>ISO/IEC 27037 Evidence Preservation</span>
              </h4>
              <p>
                Email bytes are hashed with SHA-256 during analysis and the digest is stored with the record.
                A matching recomputation confirms the stored bytes match that digest; it does not independently prove immutability or sender authenticity.
              </p>
            </div>

            <div className="border border-slate-200 rounded-lg p-4 space-y-2">
              <h4 className="font-bold text-slate-800 flex items-center gap-1.5">
                <ShieldCheck size={15} className="text-emerald-600" />
                <span>NIST SP 800-86 Incident Response</span>
              </h4>
              <p>
                Selected actions such as ingestion, hash verification, case activity, and PDF exports are recorded as MongoDB audit events.
                The current event collection is not cryptographically chained.
              </p>
            </div>

            <div className="border border-slate-200 rounded-lg p-4 space-y-2">
              <h4 className="font-bold text-slate-800 flex items-center gap-1.5">
                <KeyRound size={15} className="text-amber-600" />
                <span>External Intelligence Integration (VirusTotal / URLhaus)</span>
              </h4>
              <p>
                When a VirusTotal API key is configured, the backend can look up attachment hashes and existing URL reports.
                It does not upload files or submit URLs for scanning; missing results, invalid keys, and rate limits are reported explicitly.
                URLhaus lookups are not implemented.
              </p>
            </div>

            <div className="border border-slate-200 rounded-lg p-4 space-y-2">
              <h4 className="font-bold text-slate-800 flex items-center gap-1.5">
                <Users size={15} className="text-purple-600" />
                <span>Role-Based Access Control (RBAC)</span>
              </h4>
              <p>
                Regular Users are strictly isolated to their own scans and cannot view, export, or modify other users'
                evidence. Analysts and Admins have authorized access to system-wide cases and intelligence graphs.
              </p>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
