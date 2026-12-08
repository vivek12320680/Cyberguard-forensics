import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../services/api';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { displaySenderEmail, displaySenderName, displaySubject } from '../utils/analysisPresentation';
import { useAuth } from '../context/AuthContext';
import {
  ShieldAlert,
  Inbox,
  AlertTriangle,
  Briefcase,
  ArrowUpRight,
  RefreshCw,
  MailPlus,
  CheckCircle2,
  FileDown,
  FileText
} from 'lucide-react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar
} from 'recharts';

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: '#DC2626',
  HIGH: '#D97706',
  MEDIUM: '#EAB308',
  LOW: '#2563EB',
  SAFE: '#16A34A'
};

export const DashboardPage: React.FC = () => {
  const { user } = useAuth();
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [downloadingReportId, setDownloadingReportId] = useState<string | null>(null);
  const [reportError, setReportError] = useState<string | null>(null);

  const fetchStats = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getDashboardStats();
      setData(res);
    } catch (err: any) {
      setError(err.message || 'Failed to fetch dashboard telemetry');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void fetchStats();
  }, [fetchStats]);

  const handleDownloadPdf = async (analysisId: string) => {
    setReportError(null);
    setDownloadingReportId(analysisId);
    try {
      await api.downloadReportPdf(analysisId);
    } catch (err: any) {
      setReportError(err?.message || 'Failed to download PDF report.');
    } finally {
      setDownloadingReportId(null);
    }
  };

  const role = user?.role?.toLowerCase() || 'user';
  const isRegularUser = role === 'user';
  const isAnalyst = role === 'analyst' || role === 'investigator';
  const metrics = data?.metrics || {};
  const recentReports = data?.recentReports || data?.recentAnalyses || [];

  const renderFiveTierSummaryCards = () => (
    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
      <div className="forensic-card bg-white p-4">
        <div className="flex items-center justify-between text-slate-500">
          <span className="text-[11px] font-semibold uppercase tracking-wider">Total Scanned</span>
          <Inbox size={15} className="text-blue-600" />
        </div>
        <p className="mt-2 text-2xl font-bold font-mono text-slate-900">{metrics.totalAnalyzed ?? 0}</p>
        <p className="mt-1 text-[11px] text-slate-500">
          {isRegularUser ? 'Your analyzed emails' : 'Preserved repository records'}
        </p>
      </div>

      <div className="forensic-card bg-white p-4">
        <div className="flex items-center justify-between text-slate-500">
          <span className="text-[11px] font-semibold uppercase tracking-wider">Safe Emails</span>
          <CheckCircle2 size={15} className="text-emerald-600" />
        </div>
        <p className="mt-2 text-2xl font-bold font-mono text-emerald-600">{metrics.safeCount ?? 0}</p>
        <p className="mt-1 text-[11px] text-slate-500">Score 0/100 (Safe)</p>
      </div>

      <div className="forensic-card bg-white p-4">
        <div className="flex items-center justify-between text-slate-500">
          <span className="text-[11px] font-semibold uppercase tracking-wider">Suspicious</span>
          <AlertTriangle size={15} className="text-yellow-600" />
        </div>
        <p className="mt-2 text-2xl font-bold font-mono text-yellow-700">{metrics.suspiciousCount ?? 0}</p>
        <p className="mt-1 text-[11px] text-slate-500">Score &ge; 20/100 (Medium+)</p>
      </div>

      <div className="forensic-card bg-white p-4">
        <div className="flex items-center justify-between text-slate-500">
          <span className="text-[11px] font-semibold uppercase tracking-wider">High-Risk</span>
          <ShieldAlert size={15} className="text-amber-600" />
        </div>
        <p className="mt-2 text-2xl font-bold font-mono text-amber-600">{metrics.highRiskCount ?? 0}</p>
        <p className="mt-1 text-[11px] text-slate-500">Score &ge; 40/100 (High+)</p>
      </div>

      <div className="forensic-card bg-white p-4">
        <div className="flex items-center justify-between text-slate-500">
          <span className="text-[11px] font-semibold uppercase tracking-wider">Critical</span>
          <ShieldAlert size={15} className="text-red-600" />
        </div>
        <p className="mt-2 text-2xl font-bold font-mono text-red-600">{metrics.criticalCount ?? 0}</p>
        <p className="mt-1 text-[11px] text-slate-500">Score &ge; 70/100 (Critical)</p>
      </div>
    </div>
  );

  const renderThreatCharts = () => (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
      <div className="lg:col-span-2 forensic-card p-5 bg-white">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h3 className="text-sm font-bold text-slate-900">7-Day Threat Detection Velocity</h3>
            <p className="text-xs text-slate-500">Chronological analysis volume vs flagged emails (&ge; 20/100)</p>
          </div>
          <span className="text-[11px] text-slate-500 font-mono bg-slate-50 px-2 py-1 rounded border border-slate-200">
            Live Telemetry
          </span>
        </div>

        <div className="h-56 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={data?.sevenDayTrend || []}>
              <defs>
                <linearGradient id="totalGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#2563EB" stopOpacity={0.2} />
                  <stop offset="95%" stopColor="#2563EB" stopOpacity={0} />
                </linearGradient>
                <linearGradient id="threatGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#DC2626" stopOpacity={0.25} />
                  <stop offset="95%" stopColor="#DC2626" stopOpacity={0} />
                </linearGradient>
              </defs>
              <XAxis dataKey="day" tick={{ fontSize: 11, fill: '#64748B' }} stroke="#E2E8F0" />
              <YAxis tick={{ fontSize: 11, fill: '#64748B' }} stroke="#E2E8F0" allowDecimals={false} />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#FFFFFF',
                  borderColor: '#E2E8F0',
                  borderRadius: '8px',
                  fontSize: '12px'
                }}
              />
              <Area type="monotone" dataKey="total" stroke="#2563EB" strokeWidth={2} fillOpacity={1} fill="url(#totalGrad)" name="Total Scanned" />
              <Area type="monotone" dataKey="threats" stroke="#DC2626" strokeWidth={2} fillOpacity={1} fill="url(#threatGrad)" name="Suspicious+" />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </div>

      <div className="forensic-card p-5 bg-white flex flex-col justify-between">
        <div>
          <h3 className="text-sm font-bold text-slate-900 mb-1">Threat Distribution Chart</h3>
          <p className="text-xs text-slate-500 mb-3">Severity breakdown across scanned emails</p>

          <div className="h-40 w-full flex items-center justify-center">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={data?.severityDistribution || []}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={40}
                  outerRadius={60}
                  paddingAngle={3}
                >
                  {(data?.severityDistribution || []).map((entry: any, index: number) => (
                    <Cell key={`cell-${index}`} fill={SEVERITY_COLORS[entry.name] || '#94A3B8'} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#FFFFFF',
                    borderColor: '#E2E8F0',
                    borderRadius: '8px',
                    fontSize: '12px'
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="space-y-1.5 pt-2 border-t border-slate-100 text-xs">
          {(data?.severityDistribution || []).map((item: any, idx: number) => (
            <div key={idx} className="flex items-center justify-between text-slate-600">
              <div className="flex items-center gap-2">
                <span
                  className="w-2.5 h-2.5 rounded-full"
                  style={{ backgroundColor: SEVERITY_COLORS[item.name] || '#94A3B8' }}
                />
                <span>{item.name}</span>
              </div>
              <span className="font-mono font-semibold text-slate-800">{item.value}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );

  const renderRecentScansAndReports = () => (
    <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
      {/* Recent Scan History */}
      <section className="forensic-card overflow-hidden bg-white">
        <div className="flex items-center justify-between border-b border-slate-100 p-5">
          <div>
            <h3 className="text-sm font-bold text-slate-900">Recent Scan History</h3>
            <p className="mt-1 text-xs text-slate-500">
              {isRegularUser ? 'Only your own email scans are shown here.' : 'Latest parsed telemetry and threat ratings'}
            </p>
          </div>
          <Link to="/analyses" className="text-xs font-semibold text-blue-600 hover:text-blue-800 flex items-center gap-1">
            <span>View all</span>
            <ArrowUpRight size={13} />
          </Link>
        </div>
        <div className="divide-y divide-slate-100">
          {loading ? (
            <p className="p-6 text-center text-xs text-slate-500">Loading scan history...</p>
          ) : (data?.recentAnalyses || []).length === 0 ? (
            <div className="p-8 text-center">
              <Inbox size={24} className="mx-auto text-slate-300" />
              <p className="mt-2 text-sm font-semibold text-slate-700">No scans yet</p>
              <p className="mt-1 text-xs text-slate-500">Your scan results will appear here.</p>
            </div>
          ) : (
            data.recentAnalyses.map((item: any) => (
              <Link
                key={item._id}
                to={`/analysis/${item._id}`}
                className="flex flex-col gap-2 px-5 py-3.5 transition-colors hover:bg-slate-50 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="min-w-0">
                  <p className="truncate text-xs font-semibold text-slate-900">{displaySubject(item.metadata)}</p>
                  <p className="mt-0.5 truncate text-[11px] text-slate-500">
                    From: {displaySenderName(item.metadata)} · {displaySenderEmail(item.metadata)}
                  </p>
                  {item.metadata?.input_type === 'body_only' && (
                    <p className="text-[10px] font-semibold text-amber-700">Body-only input (no RFC 5322 headers)</p>
                  )}
                </div>
                <div className="flex items-center gap-3 shrink-0">
                  <SeverityBadge severity={item.threat_analysis?.severity} size="sm" />
                  <span className="font-mono text-xs font-bold text-slate-700">
                    {item.threat_analysis?.threat_score ?? 0}/100
                  </span>
                  <span className="text-[11px] text-slate-500">{new Date(item.createdAt).toLocaleDateString()}</span>
                </div>
              </Link>
            ))
          )}
        </div>
      </section>

      {/* Recent Forensic Reports */}
      <section className="forensic-card overflow-hidden bg-white">
        <div className="flex items-center justify-between border-b border-slate-100 p-5">
          <div>
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-1.5">
              <FileText size={15} className="text-blue-600" />
              <span>Recent Forensic Reports</span>
            </h3>
            <p className="mt-1 text-xs text-slate-500">Inspect detailed dossiers or download signed PDF reports</p>
          </div>
          <Link to="/reports" className="text-xs font-semibold text-blue-600 hover:text-blue-800 flex items-center gap-1">
            <span>Reports Registry</span>
            <ArrowUpRight size={13} />
          </Link>
        </div>

        {reportError && (
          <div role="alert" className="mx-5 mt-3 rounded-lg border border-red-200 bg-red-50 p-2.5 text-xs text-red-700">
            {reportError}
          </div>
        )}

        <div className="divide-y divide-slate-100">
          {loading ? (
            <p className="p-6 text-center text-xs text-slate-500">Loading forensic reports...</p>
          ) : recentReports.length === 0 ? (
            <p className="p-8 text-center text-xs text-slate-500">No forensic reports available yet.</p>
          ) : (
            recentReports.map((rep: any) => {
              const subject = rep.subject || displaySubject(rep.metadata);
              const sha = rep.sha256 || rep.metadata?.sha256 || '';
              const severity = rep.severity || rep.threat_analysis?.severity || 'SAFE';
              const score = rep.threat_score ?? rep.threat_analysis?.threat_score ?? 0;

              return (
                <div
                  key={rep._id}
                  className="flex items-center justify-between gap-3 px-5 py-3.5 hover:bg-slate-50/70 transition-colors"
                >
                  <div className="min-w-0">
                    <Link to={`/analysis/${rep._id}`} className="block truncate text-xs font-semibold text-slate-900 hover:text-blue-700">
                      {subject}
                    </Link>
                    <p className="mt-0.5 truncate font-mono text-[10px] text-slate-500">
                      SHA-256: {sha ? `${sha.slice(0, 18)}...` : 'Not recorded'} · {score}/100 [{severity}]
                    </p>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <Link
                      to={`/analysis/${rep._id}`}
                      className="px-2.5 py-1 bg-slate-100 hover:bg-slate-200 text-slate-700 rounded text-[11px] font-semibold"
                    >
                      View
                    </Link>
                    <button
                      type="button"
                      onClick={() => handleDownloadPdf(rep._id)}
                      disabled={downloadingReportId === rep._id}
                      className="px-2.5 py-1 bg-blue-50 hover:bg-blue-600 text-blue-700 hover:text-white rounded text-[11px] font-semibold inline-flex items-center gap-1 transition-colors disabled:opacity-50"
                    >
                      <FileDown size={12} />
                      <span>{downloadingReportId === rep._id ? 'Exporting...' : 'PDF'}</span>
                    </button>
                  </div>
                </div>
              );
            })
          )}
        </div>
      </section>
    </div>
  );

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      {isRegularUser ? (
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 rounded-2xl bg-gradient-to-r from-blue-700 to-cyan-600 p-6 text-white shadow-sm">
          <div>
            <p className="text-xs font-semibold uppercase tracking-[0.18em] text-blue-100">Personal email safety</p>
            <h2 className="mt-2 text-2xl font-bold tracking-tight">
              Welcome{user?.name ? `, ${user.name.split(' ')[0]}` : ' back'}
            </h2>
            <p className="mt-1 max-w-xl text-sm text-blue-100">
              Scan suspicious messages, review threat distributions, and download forensic reports for your account.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={fetchStats}
              disabled={loading}
              className="inline-flex items-center gap-1.5 rounded-lg bg-white/15 px-3 py-2 text-xs font-semibold text-white hover:bg-white/25"
            >
              <RefreshCw size={13} className={loading ? 'animate-spin' : ''} />
              Refresh
            </button>
            <Link
              to="/submit"
              className="inline-flex items-center justify-center gap-2 rounded-lg bg-white px-4 py-2.5 text-sm font-semibold text-blue-700 transition-colors hover:bg-blue-50"
            >
              <MailPlus size={16} />
              Scan an email
            </Link>
          </div>
        </div>
      ) : (
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-slate-200">
          <div>
            <h2 className="text-xl font-bold text-slate-900 tracking-tight">
              {isAnalyst ? 'Forensic Analyst Workspace' : 'Administrator SOC Overview'}
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Organization-wide threat telemetry, forensic investigations, and operational analytics
            </p>
          </div>

          <div className="flex items-center gap-2.5">
            <button
              type="button"
              onClick={fetchStats}
              disabled={loading}
              className="px-3 py-2 bg-white border border-slate-300 hover:bg-slate-50 text-slate-700 rounded-lg text-xs font-medium transition-colors flex items-center gap-1.5 shadow-2xs"
            >
              <RefreshCw size={13} className={loading ? 'animate-spin' : ''} />
              <span>Refresh</span>
            </button>
            <Link
              to="/submit"
              className="px-3.5 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-lg text-xs font-semibold transition-colors flex items-center gap-1.5 shadow-xs"
            >
              <MailPlus size={14} />
              <span>Analyze New Email</span>
            </Link>
          </div>
        </div>
      )}

      {error && (
        <div className="rounded-lg border border-red-200 bg-red-50 p-4 text-xs text-red-700">{error}</div>
      )}

      {/* Five-tier KPI Cards */}
      {renderFiveTierSummaryCards()}

      {/* Analyst/Admin operational metrics row */}
      {!isRegularUser && (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          <div className="forensic-card bg-white p-4 flex items-center justify-between">
            <div>
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">Active Cases</p>
              <p className="mt-1 text-xl font-bold font-mono text-teal-700">{metrics.activeCasesCount ?? 0}</p>
            </div>
            <Briefcase size={18} className="text-teal-600" />
          </div>
          <div className="forensic-card bg-white p-4 flex items-center justify-between">
            <div>
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">Open / Investigating</p>
              <p className="mt-1 text-xl font-bold font-mono text-blue-700">
                {metrics.openCasesCount ?? 0} / {metrics.investigatingCasesCount ?? 0}
              </p>
            </div>
            <Briefcase size={18} className="text-blue-600" />
          </div>
          {data?.userMetrics ? (
            <div className="forensic-card bg-white p-4 flex items-center justify-between">
              <div>
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">Registered Users</p>
                <p className="mt-1 text-xl font-bold font-mono text-slate-900">
                  {data.userMetrics.total ?? 0}{' '}
                  <span className="text-xs font-normal text-slate-500">
                    ({data.userMetrics.active ?? 0} active · {data.userMetrics.analysts ?? 0} analysts)
                  </span>
                </p>
              </div>
              <Briefcase size={18} className="text-purple-600" />
            </div>
          ) : (
            <div className="forensic-card bg-white p-4 flex items-center justify-between">
              <div>
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">Low-Risk Anomalies</p>
                <p className="mt-1 text-xl font-bold font-mono text-blue-600">{metrics.lowCount ?? 0}</p>
              </div>
              <AlertTriangle size={18} className="text-blue-600" />
            </div>
          )}
        </div>
      )}

      {/* Charts */}
      {renderThreatCharts()}

      {/* Recent Scans & Recent Forensic Reports */}
      {renderRecentScansAndReports()}

      {/* Analyst/Admin Categories & Recent Case Activity or Regular User Alerts */}
      {isRegularUser ? (
        <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
          <section className="forensic-card overflow-hidden bg-white xl:col-span-2">
            <div className="flex items-center justify-between border-b border-slate-100 p-5">
              <div>
                <h3 className="text-sm font-bold text-slate-900">Recent security alerts</h3>
                <p className="mt-1 text-xs text-slate-500">Latest high and critical scans from your account</p>
              </div>
              <Link to="/alerts" className="text-xs font-semibold text-blue-700 hover:text-blue-900">View alerts</Link>
            </div>
            {loading ? (
              <p className="p-6 text-center text-xs text-slate-500">Loading alerts...</p>
            ) : (data?.recentAlerts || []).length === 0 ? (
              <p className="p-6 text-xs text-slate-500">No high or critical alerts are recorded for your account.</p>
            ) : (
              <div className="divide-y divide-slate-100">
                {data.recentAlerts.map((item: any) => (
                  <Link key={item._id} to={`/analysis/${item._id}`} className="flex items-center justify-between gap-3 px-5 py-3 hover:bg-slate-50">
                    <span className="min-w-0">
                      <span className="block truncate text-xs font-semibold text-slate-900">{displaySubject(item.metadata)}</span>
                      <span className="mt-0.5 block truncate text-[11px] text-slate-500">
                        From: {displaySenderName(item.metadata)} · {displaySenderEmail(item.metadata)}
                      </span>
                    </span>
                    <span className="shrink-0"><SeverityBadge severity={item.threat_analysis?.severity} size="sm" /></span>
                  </Link>
                ))}
              </div>
            )}
          </section>

          <section className="forensic-card bg-white p-5">
            <h3 className="text-sm font-bold text-slate-900">Quick safety tip</h3>
            <p className="mt-2 text-xs leading-relaxed text-slate-600">
              Verify urgent requests using a trusted phone number or website, not the contact details or links in the email.
            </p>
            <Link to="/safety-guide" className="mt-3 inline-block text-xs font-semibold text-blue-700 hover:text-blue-900">
              Read the email safety guide
            </Link>
          </section>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <div className="forensic-card p-5 bg-white">
            <h3 className="text-sm font-bold text-slate-900 mb-1">Top Forensic Threat Vectors</h3>
            <p className="text-xs text-slate-500 mb-4">Most frequent rule and ML trigger categories</p>
            <div className="h-52 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data?.categoryDistribution || []} layout="vertical">
                  <XAxis type="number" tick={{ fontSize: 10, fill: '#64748B' }} stroke="#E2E8F0" />
                  <YAxis dataKey="category" type="category" width={120} tick={{ fontSize: 10, fill: '#475569' }} stroke="#E2E8F0" />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#FFFFFF',
                      borderColor: '#E2E8F0',
                      borderRadius: '8px',
                      fontSize: '12px'
                    }}
                  />
                  <Bar dataKey="count" fill="#0D9488" radius={[0, 4, 4, 0]} name="Trigger Count" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <section className="forensic-card overflow-hidden bg-white">
            <div className="flex items-center justify-between border-b border-slate-100 p-5">
              <div>
                <h3 className="text-sm font-bold text-slate-900">Recent case activity</h3>
                <p className="mt-1 text-xs text-slate-500">Case status and assigned analyst from the case register</p>
              </div>
              <Link to="/cases" className="text-xs font-semibold text-blue-700 hover:text-blue-900">Open cases</Link>
            </div>
            <div className="divide-y divide-slate-100">
              {loading ? (
                <p className="p-6 text-center text-xs text-slate-500">Loading cases...</p>
              ) : (data?.recentCases || []).length === 0 ? (
                <p className="p-8 text-center text-xs text-slate-500">No cases have been created.</p>
              ) : data.recentCases.map((item: any) => (
                <Link
                  key={item._id}
                  to={`/cases/${item._id}`}
                  className="flex items-center justify-between gap-3 px-5 py-3.5 hover:bg-slate-50"
                >
                  <span className="min-w-0">
                    <span className="block truncate text-xs font-semibold text-slate-900">{item.title}</span>
                    <span className="mt-0.5 block text-[11px] text-slate-500">{item.caseId} · {item.assignedAnalyst || 'Unassigned'}</span>
                  </span>
                  <span className="shrink-0 rounded-full bg-slate-100 px-2.5 py-1 text-[11px] font-semibold text-slate-700">{item.status}</span>
                </Link>
              ))}
            </div>
          </section>
        </div>
      )}
    </div>
  );
};
