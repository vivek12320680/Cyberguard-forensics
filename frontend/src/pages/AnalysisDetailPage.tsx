import React, { Suspense, lazy, useState, useEffect } from 'react';
import { useParams, Link, useNavigate } from 'react-router-dom';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { ThreatMeter } from '../components/common/ThreatMeter';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { EvidenceHashModal } from '../components/common/EvidenceHashModal';
import { AiInvestigatorDrawer } from '../components/common/AiInvestigatorDrawer';
import {
  displayInputType,
  displayMetadataValue,
  displaySenderEmail,
  displaySenderName,
  displaySubject
} from '../utils/analysisPresentation';
import {
  Briefcase,
  FileDown,
  Bot,
  Globe,
  FileCode,
  Paperclip,
  AlertTriangle,
  CheckCircle2,
  Lock,
  ArrowLeft,
  ChevronRight,
  Trash2
} from 'lucide-react';

const WorldMap = lazy(() => import('../components/network/WorldMap'));

const emailPreviewDocument = (html: string): string => (
  `<!doctype html><html><head><meta charset="utf-8">` +
  `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:; media-src data:; form-action 'none'; base-uri 'none'; object-src 'none'; connect-src 'none'; frame-src 'none'">` +
  `<meta name="referrer" content="no-referrer"></head><body>${html}</body></html>`
);

export const AnalysisDetailPage: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const { user } = useAuth();
  const isRegularUser = user?.role?.toLowerCase() === 'user';

  const [analysis, setAnalysis] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [activeTab, setActiveTab] = useState<'indicators' | 'content' | 'urls' | 'attachments' | 'headers' | 'hops'>('indicators');
  const [contentFormat, setContentFormat] = useState<'text' | 'html'>('text');
  const [hashModalOpen, setHashModalOpen] = useState(false);
  const [aiDrawerOpen, setAiDrawerOpen] = useState(false);
  const [creatingCase, setCreatingCase] = useState(false);
  const [deletingScan, setDeletingScan] = useState(false);
  const [reportDownloadError, setReportDownloadError] = useState<string | null>(null);
  const [downloadingReport, setDownloadingReport] = useState(false);

  useEffect(() => {
    if (!id) return;
    const fetchAnalysis = async () => {
      setLoading(true);
      setError(null);
      try {
        const res = await api.getAnalysisById(id);
        setAnalysis(res.analysis);
      } catch (err: any) {
        setError(err.message || 'Failed to load analysis record');
      } finally {
        setLoading(false);
      }
    };

    fetchAnalysis();
  }, [id]);

  const handleOpenCase = async () => {
    if (!analysis) return;
    const subject = displaySubject(analysis.metadata);
    setCreatingCase(true);
    try {
      const res = await api.createCase({
        title: `Investigation: ${subject}`,
        description: `Inbound email threat investigation regarding "${subject}" from "${analysis.metadata.sender}". Threat score: ${analysis.threat_analysis.threat_score}/100.`,
        severity: analysis.threat_analysis.severity,
        analysisId: analysis._id
      });
      navigate(`/cases/${res.case._id}`);
    } catch (err: any) {
      alert('Failed to initialize case: ' + err.message);
    } finally {
      setCreatingCase(false);
    }
  };

  const handleDeleteScan = async () => {
    if (!analysis) return;
    if (!window.confirm('Are you sure you want to delete this scan record? This action cannot be undone.')) {
      return;
    }
    setDeletingScan(true);
    try {
      await api.deleteAnalysis(analysis._id);
      navigate('/analyses');
    } catch (err: any) {
      alert('Failed to delete scan: ' + err.message);
      setDeletingScan(false);
    }
  };

  const handleDownloadReport = async () => {
    if (!analysis) return;
    setReportDownloadError(null);
    setDownloadingReport(true);
    try {
      await api.downloadReportPdf(analysis._id);
    } catch (err) {
      setReportDownloadError(err instanceof Error ? err.message : 'Failed to download the report.');
    } finally {
      setDownloadingReport(false);
    }
  };

  if (loading) {
    return (
      <div className="py-20 text-center space-y-3">
        <div className="w-8 h-8 border-2 border-blue-600 border-t-transparent rounded-full animate-spin mx-auto" />
        <p className="text-xs text-slate-500 font-medium">Loading comprehensive forensic record...</p>
      </div>
    );
  }

  if (error || !analysis) {
    const isAccessDenied = error?.toLowerCase().includes('access denied') || error?.toLowerCase().includes('permission');
    return (
      <div className="forensic-card p-8 text-center space-y-4">
        <AlertTriangle size={32} className="text-amber-500 mx-auto" />
        <h3 className="text-base font-bold text-slate-900">
          {isAccessDenied ? 'Access Denied (Account Mismatch)' : 'Analysis Not Found'}
        </h3>
        <p className="text-xs text-slate-600 max-w-lg mx-auto">
          {error || 'Requested investigation ID is invalid.'}
        </p>
        {isAccessDenied && (
          <p className="text-xs text-slate-500 max-w-lg mx-auto bg-slate-50 p-3 rounded-lg border border-slate-200">
            <strong>Why this happens:</strong> This email was scanned under a different account. For privacy, scan records are isolated; use the same account that created this scan.
          </p>
        )}
        <div className="pt-2 flex justify-center gap-3">
          <Link to="/analyses" className="inline-flex items-center gap-1.5 text-xs text-blue-600 font-semibold hover:underline">
            <ArrowLeft size={14} /> Back to Analyses Log
          </Link>
          <Link to="/login" className="inline-flex items-center gap-1.5 text-xs text-slate-600 font-semibold hover:underline">
            Switch Account / Re-login
          </Link>
        </div>
      </div>
    );
  }

  const { metadata, threat_analysis, received_hops, auth_headers, urls, attachments, content, headers } = analysis;
  const senderName = displaySenderName(metadata);
  const senderEmail = displaySenderEmail(metadata);
  const metadataValue = (field: string, value?: string) => displayMetadataValue(metadata, field, value);
  const deterministicPointTotal = (threat_analysis.findings || [])
    .filter((finding: any) => finding.category !== 'Machine Learning Intelligence')
    .reduce((total: number, finding: any) => total + (Number(finding.points) || 0), 0);
  const categoryPoints = (category: string) => (threat_analysis.findings || [])
    .filter((finding: any) => finding.category === category)
    .reduce((total: number, finding: any) => total + (Number(finding.points) || 0), 0);
  const replyToRelationship = metadata.reply_to_relationship === 'matches_from'
    ? 'Matches From address'
    : metadata.reply_to_relationship === 'differs_from'
      ? 'Differs from From address'
      : metadata.reply_to_relationship === 'not_comparable'
        ? 'Could not compare with From address'
        : 'Not provided';

  // Only plot coordinates from the current live lookup provider; legacy demo locations are unverified.
  const mapMarkers = (received_hops || [])
    .filter((h: any) => {
      const geo = h.ip_analysis?.geolocation;
      return h.ip_analysis?.is_public &&
        geo?.source === 'ipwho.is Live Telemetry' &&
        geo &&
        Number.isFinite(geo.latitude) &&
        Number.isFinite(geo.longitude) &&
        geo.latitude >= -90 &&
        geo.latitude <= 90 &&
        geo.longitude >= -180 &&
        geo.longitude <= 180;
    })
    .map((h: any) => ({
      ip: h.ip,
      country: h.ip_analysis.geolocation.country,
      city: h.ip_analysis.geolocation.city,
      latitude: h.ip_analysis.geolocation.latitude,
      longitude: h.ip_analysis.geolocation.longitude,
      isp: h.ip_analysis.geolocation.isp,
      asn: h.ip_analysis.geolocation.asn,
      source: h.ip_analysis.geolocation.source,
      occurrenceCount: 1
    }));

  return (
    <div className="space-y-6">
      {/* Top Breadcrumb & Actions Bar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-2 border-b border-slate-200">
        <div>
          <div className="flex items-center gap-2 text-xs text-slate-500 mb-1">
            <Link to="/analyses" className="hover:text-blue-600 transition-colors">Analyses</Link>
            <ChevronRight size={12} />
            <span className="font-mono text-slate-700">{metadata.sha256.substring(0, 12)}...</span>
          </div>
          <h2 className="text-xl font-bold text-slate-900 tracking-tight flex items-center gap-3">
            <span>{displaySubject(metadata)}</span>
            <SeverityBadge severity={threat_analysis.severity} size="md" />
          </h2>
        </div>

        {/* Quick Forensic Action CTAs */}
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => setHashModalOpen(true)}
            className="px-3 py-2 bg-white border border-slate-300 hover:bg-slate-50 text-slate-700 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-colors shadow-2xs"
          >
            <Lock size={13} className="text-emerald-600" />
            <span>Verify SHA-256</span>
          </button>

          {!isRegularUser && (
            <button
              onClick={handleOpenCase}
              disabled={creatingCase}
              className="px-3 py-2 bg-white border border-slate-300 hover:bg-slate-50 text-slate-700 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-colors shadow-2xs disabled:opacity-50"
            >
              <Briefcase size={13} className="text-blue-600" />
              <span>{creatingCase ? 'Creating...' : 'Open Case'}</span>
            </button>
          )}

          <button
            type="button"
            onClick={handleDownloadReport}
            disabled={downloadingReport}
            className="px-3 py-2 bg-white border border-slate-300 hover:bg-slate-50 text-slate-700 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-colors shadow-2xs"
          >
            <FileDown size={13} className="text-slate-600" />
            <span>{downloadingReport ? 'Downloading…' : 'PDF Report'}</span>
          </button>

          <button
            onClick={() => setAiDrawerOpen(true)}
            className="px-3.5 py-2 bg-slate-900 hover:bg-slate-800 text-white rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-colors shadow-xs"
          >
            <Bot size={14} className="text-blue-400" />
            <span>AI Copilot</span>
          </button>

          <button
            onClick={handleDeleteScan}
            disabled={deletingScan}
            className="px-3 py-2 bg-white border border-red-200 text-red-600 hover:bg-red-50 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-colors shadow-2xs disabled:opacity-50"
            title="Delete this scan record"
          >
            <Trash2 size={13} />
            <span>{deletingScan ? 'Deleting...' : 'Delete'}</span>
          </button>
        </div>
        {reportDownloadError && (
          <p role="alert" className="mt-2 text-xs text-red-700">{reportDownloadError}</p>
        )}
      </div>

      {/* Overview Cards Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left: Metadata & RFC Attributes */}
        <div className="lg:col-span-2 forensic-card p-5 bg-white space-y-4">
          <h3 className="text-xs font-bold uppercase tracking-wider text-slate-500 border-b border-slate-100 pb-2">
            Envelope & RFC 5322 Ingestion Attributes
          </h3>
          <p className="text-[11px] text-slate-600">{displayInputType(metadata.input_type)}</p>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
            <div>
              <span className="text-slate-400 font-medium block">Subject:</span>
              <span className="font-semibold text-slate-900 break-all">{metadataValue('subject', metadata.subject)}</span>
            </div>
            <div>
              <span className="text-slate-400 font-medium block">From display name:</span>
              <span className="font-semibold text-slate-900 break-all">{metadataValue('sender_name', senderName)}</span>
            </div>
            <div>
              <span className="text-slate-400 font-medium block">From email address:</span>
              <span className="font-mono text-slate-900 break-all">{metadataValue('sender_email', senderEmail)}</span>
            </div>
            <div>
              <span className="text-slate-400 font-medium block">To:</span>
              <span className="font-semibold text-slate-900 break-all">{metadataValue('recipient', metadata.recipient)}</span>
            </div>
            <div>
              <span className="text-slate-400 font-medium block">CC:</span>
              <span className="font-semibold text-slate-900 break-all">{metadataValue('cc', metadata.cc)}</span>
            </div>
            <div>
              <span className="text-slate-400 font-medium block">BCC:</span>
              <span className="font-semibold text-slate-900 break-all">{metadataValue('bcc', metadata.bcc)}</span>
            </div>
            <div>
              <span className="text-slate-400 font-medium block">Reply-To Address:</span>
              <span className={`font-mono text-[11px] ${metadata.reply_to ? 'text-amber-700 font-bold' : 'text-slate-600'}`}>
                {metadataValue('reply_to', metadata.reply_to)} · {replyToRelationship}
              </span>
            </div>
            <div>
              <span className="text-slate-400 font-medium block">Return-Path:</span>
              <span className="font-mono text-[11px] text-slate-700 truncate block">
                {metadataValue('return_path', metadata.return_path)}
              </span>
            </div>
            <div>
              <span className="text-slate-400 font-medium block">Message Timestamp:</span>
              <span className="text-slate-700">{metadataValue('date', metadata.date)}</span>
            </div>
            <div>
              <span className="text-slate-400 font-medium block">Message-ID:</span>
              <span className="font-mono text-[11px] text-slate-600 truncate block">{metadataValue('message_id', metadata.message_id)}</span>
            </div>
            <div>
              <span className="text-slate-400 font-medium block">Sender IP (Originating Hop):</span>
              <span className="font-mono text-[11px] text-slate-700 break-all">
                {metadata.originating_ip || received_hops?.[0]?.ip || 'Not recorded in supplied headers'}
              </span>
            </div>
            <div>
              <span className="text-slate-400 font-medium block">Sending Server:</span>
              <span className="font-mono text-[11px] text-slate-700 break-all">
                {metadata.sending_server || received_hops?.[0]?.from || received_hops?.[0]?.by || 'Not recorded in supplied headers'}
              </span>
            </div>
          </div>
          <p className="text-[10px] leading-relaxed text-slate-500">
            {metadata.header_verification || 'Header values are extracted from the submitted message and are not independently verified.'}
          </p>

          <div className="pt-2 border-t border-slate-100 flex flex-wrap items-center justify-between gap-2 text-[11px]">
            <span className="text-slate-500 font-mono">
              Analysis ID: <span className="text-slate-700">{analysis._id}</span>
            </span>
            <span className="text-slate-500 font-mono">
              Analyzed: <span className="text-slate-700">{new Date(analysis.createdAt).toLocaleString()}</span>
            </span>
            <span className="text-slate-500 font-mono">
              Payload Size: {(metadata.size_bytes / 1024).toFixed(1)} KB
            </span>
            <span className="text-slate-500 font-mono">
              SHA-256: <span className="text-slate-800 font-bold">{metadata.sha256.substring(0, 20)}...</span>
            </span>
          </div>
        </div>

        {/* Right: Explainable Threat Score Meter */}
        <div>
          <ThreatMeter
            score={threat_analysis.threat_score}
            severity={threat_analysis.severity}
            verdict={threat_analysis.verdict}
          />
          <p className="mt-2 rounded-lg border border-blue-100 bg-blue-50 p-3 text-xs leading-relaxed text-slate-700">
            {threat_analysis.plain_language_summary || 'Review the scored indicators below and verify the sender through an independent channel.'}
          </p>
          <p className="mt-2 px-1 text-[10px] leading-relaxed text-slate-500">
            {threat_analysis.score_explanation || 'Risk points reflect detected evidence, not a probability that the classification is correct.'}
          </p>
        </div>
      </div>

      {/* Authentication Analysis Summary */}
      <div className="forensic-card bg-white p-5 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-100 pb-2">
          <h3 className="text-xs font-bold uppercase tracking-wider text-slate-600">
            Authentication Analysis (SPF / DKIM / DMARC)
          </h3>
          <span className="text-[11px] text-slate-500">
            Missing or unverified headers are reported as NOT EVALUATED — never PASS.
          </span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
          {(['spf', 'dkim', 'dmarc'] as const).map((proto) => {
            const rawStatus = auth_headers?.reported_status?.[proto];
            const status = !rawStatus || rawStatus === 'NOT_RECORDED' ? 'NOT EVALUATED' : String(rawStatus).toUpperCase();
            const evidenceItem = auth_headers?.status_evidence?.[proto];
            const explanation = auth_headers?.status_explanations?.[proto] || (
              status === 'NOT EVALUATED'
                ? `No ${proto.toUpperCase()} result was recorded in the supplied headers.`
                : `Reported ${status} in ${evidenceItem?.source_header || 'message headers'}.`
            );
            const badgeClass = status === 'PASS'
              ? 'badge-safe'
              : status === 'FAIL'
                ? 'badge-critical'
                : status === 'SOFTFAIL'
                  ? 'badge-high'
                  : 'rounded-full border border-slate-200 bg-slate-100 px-2 py-0.5 text-[10px] font-semibold text-slate-700';

            return (
              <div key={proto} className="rounded-lg border border-slate-200 bg-slate-50 p-3 space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="font-bold text-slate-800 uppercase">{proto}</span>
                  <span className={badgeClass}>{status}</span>
                </div>
                <p className="text-[11px] text-slate-600 leading-relaxed">{explanation}</p>
                {auth_headers?.dns_checks?.[proto]?.checked && (
                  <p className="text-[10px] text-blue-800 bg-blue-50 border border-blue-100 rounded px-2 py-1 leading-snug">
                    DNS Check: {auth_headers.dns_checks[proto].explanation}
                  </p>
                )}
                <p className="font-mono text-[10px] text-slate-500 break-all">
                  Source: {evidenceItem?.source_header || 'Not present'}
                </p>
              </div>
            );
          })}
        </div>
      </div>

      {/* Investigation Tabs Container */}
      <div className="forensic-card bg-white overflow-hidden">
        <div className="flex border-b border-slate-200 bg-slate-50/70 overflow-x-auto text-xs font-semibold">
          {[
            { id: 'indicators', label: `Threat Signals (${threat_analysis.findings.length})`, icon: AlertTriangle },
            { id: 'content', label: 'Message Body', icon: FileCode },
            { id: 'urls', label: `Extracted URLs (${urls?.length || 0})`, icon: Globe },
            { id: 'attachments', label: `Attachments (${attachments?.length || 0})`, icon: Paperclip },
            { id: 'hops', label: `Network Hops (${received_hops?.length || 0})`, icon: Globe },
            { id: 'headers', label: 'Raw Headers', icon: FileCode },
          ].map((tab) => {
            const Icon = tab.icon;
            return (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id as any)}
                className={`py-3 px-5 flex items-center gap-2 whitespace-nowrap transition-colors ${
                  activeTab === tab.id
                    ? 'bg-white border-b-2 border-blue-600 text-blue-600 font-bold shadow-2xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                <Icon size={14} />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>

        <div className="p-6">
          {/* TAB 1: THREAT SIGNALS */}
          {activeTab === 'indicators' && (
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <div>
                  <h4 className="text-sm font-bold text-slate-900">Explainable Detection Signals</h4>
                  <p className="text-xs text-slate-500">
                    Rule-based evidence determines the score; ML semantic correlation is informational only.
                  </p>
                </div>
              </div>

              {threat_analysis.findings.length === 0 ? (
                <div className="p-8 text-center bg-slate-50 rounded-lg border border-slate-200">
                  <CheckCircle2 size={32} className="mx-auto text-emerald-600 mb-2" />
                  <p className="text-xs font-semibold text-slate-800">No anomalous threat vectors detected</p>
                  <p className="text-[11px] text-slate-500">
                    No scored threat signals were found in the available evidence. Missing or unverified authentication headers are not a pass.
                  </p>
                </div>
              ) : (
                <div className="space-y-3">
                  {threat_analysis.findings.map((f: any, idx: number) => (
                    <div
                      key={idx}
                      className="p-4 rounded-lg border border-slate-200 bg-white hover:border-slate-300 transition-colors space-y-1.5"
                    >
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          {f.category === 'Machine Learning Intelligence' ? (
                            <span className="rounded-full border border-blue-200 bg-blue-50 px-2 py-0.5 text-[10px] font-semibold text-blue-700">ML ADVISORY</span>
                          ) : (
                            <SeverityBadge severity={f.severity} size="sm" />
                          )}
                          <span className="text-xs font-bold text-slate-900">{f.signal}</span>
                        </div>
                        <span className={`rounded border px-2 py-0.5 font-mono text-xs font-bold ${
                          f.category === 'Machine Learning Intelligence'
                            ? 'border-blue-100 bg-blue-50 text-blue-700'
                            : f.points > 0
                              ? 'border-red-100 bg-red-50 text-red-600'
                              : 'border-slate-200 bg-slate-50 text-slate-500'
                        }`}>
                          {f.category === 'Machine Learning Intelligence' ? '0 risk points' : `+${f.points} pts`}
                        </span>
                      </div>
                      <p className="text-xs text-slate-600 leading-relaxed">{f.description}</p>
                      {f.evidence && (
                        <p className="break-all rounded bg-slate-50 px-2 py-1 text-[11px] text-slate-700">
                          Supporting evidence: <span className="font-mono">{f.evidence}</span>
                        </p>
                      )}
                      <div className="text-[10px] text-slate-400 font-mono pt-1">
                        Category: {f.category}
                      </div>
                    </div>
                  ))}
                </div>
              )}

              <div className="rounded-lg border border-slate-200 bg-slate-50 p-4">
                <h5 className="text-xs font-bold uppercase tracking-wider text-slate-800">Deterministic score breakdown</h5>
                <p className="mt-1 text-[11px] text-slate-600">
                  Listed rule points: {threat_analysis.uncapped_threat_score ?? deterministicPointTotal}; displayed score: {threat_analysis.threat_score}/100. ML advisory contributes 0 points.
                </p>
                <div className="mt-2 grid grid-cols-1 gap-1 text-[11px] text-slate-600 sm:grid-cols-2">
                  <span>Authentication &amp; spoofing: {categoryPoints('Authentication & Spoofing')}</span>
                  <span>URL &amp; domain: {categoryPoints('URL & Domain Intelligence')}</span>
                  <span>Attachments: {categoryPoints('Attachment Forensics')}</span>
                  <span>Content &amp; psychology: {categoryPoints('Content & Psychology')}</span>
                  <span>ML advisory: {categoryPoints('Machine Learning Intelligence')} points</span>
                </div>
              </div>

              {/* Phishing Indicators Matrix */}
              {threat_analysis.phishing_indicators && (
                <div className="rounded-lg border border-slate-200 bg-white p-4 space-y-2">
                  <h5 className="text-xs font-bold uppercase tracking-wider text-slate-800">Phishing Indicator Matrix</h5>
                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 text-xs">
                    {[
                      ['Urgent Language', threat_analysis.phishing_indicators.urgent_language],
                      ['Credential Harvesting', threat_analysis.phishing_indicators.credential_harvesting],
                      ['Suspicious Links', threat_analysis.phishing_indicators.suspicious_links],
                      ['Sender Spoofing', threat_analysis.phishing_indicators.sender_spoofing],
                      ['Social Engineering', threat_analysis.phishing_indicators.social_engineering],
                      ['Payment Fraud / BEC', threat_analysis.phishing_indicators.payment_fraud]
                    ].map(([label, item]: any) => (
                      <div
                        key={label}
                        className={`rounded border p-2 ${
                          item?.detected ? 'border-amber-200 bg-amber-50' : 'border-slate-200 bg-slate-50'
                        }`}
                      >
                        <div className="flex items-center justify-between">
                          <span className="font-semibold text-slate-800 text-[11px]">{label}</span>
                          <span className={`text-[10px] font-bold ${item?.detected ? 'text-amber-800' : 'text-slate-500'}`}>
                            {item?.detected ? 'DETECTED' : 'Not observed'}
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* AI/ML Analysis & False Positive Assessment */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="rounded-lg border border-blue-200 bg-blue-50/50 p-4 space-y-1.5 text-xs">
                  <h5 className="font-bold uppercase tracking-wider text-blue-900">AI / ML Advisory Analysis (0 Risk Points)</h5>
                  <p className="text-slate-700">
                    Prediction: <strong className="font-mono">{threat_analysis.ml_telemetry?.predicted_label || 'ADVISORY'}</strong> ·
                    Confidence: <strong>{threat_analysis.ml_telemetry?.confidence !== undefined ? `${(threat_analysis.ml_telemetry.confidence * 100).toFixed(1)}%` : 'N/A'}</strong>
                  </p>
                  <p className="text-slate-600 leading-relaxed">
                    {threat_analysis.ml_telemetry?.explainable_reasoning || 'Advisory NLP telemetry is kept strictly separate from deterministic risk scoring.'}
                  </p>
                  {threat_analysis.ml_telemetry?.top_features?.length > 0 && (
                    <p className="text-[11px] font-mono text-slate-600">
                      Detected patterns: {threat_analysis.ml_telemetry.top_features.join(', ')}
                    </p>
                  )}
                </div>

                <div className="rounded-lg border border-slate-200 bg-slate-50 p-4 space-y-1.5 text-xs">
                  <h5 className="font-bold uppercase tracking-wider text-slate-800">False Positive Assessment</h5>
                  <p className="text-slate-700">
                    Single-indicator only:{' '}
                    <strong>{threat_analysis.false_positive_assessment?.single_indicator_only ? 'Yes (caution applied)' : 'No'}</strong> ·
                    Alignment: <strong className="font-mono">{threat_analysis.false_positive_assessment?.ml_deterministic_alignment || 'INDEPENDENT'}</strong>
                  </p>
                  <p className="text-slate-600 leading-relaxed">
                    {threat_analysis.false_positive_assessment?.assessment_summary ||
                      'Detections require explicit message evidence; single keywords alone do not classify emails as High or Critical phishing.'}
                  </p>
                </div>
              </div>

              {/* Recommendations */}
              {threat_analysis.recommendations?.length > 0 && (
                <div className="mt-6 p-4 bg-slate-50 rounded-lg border border-slate-200">
                  <h5 className="text-xs font-bold text-slate-800 uppercase tracking-wider mb-2">
                    Recommended actions:
                  </h5>
                  <ul className="space-y-1.5 text-xs text-slate-700">
                    {threat_analysis.recommendations.map((r: string, idx: number) => (
                      <li key={idx} className="flex items-start gap-2">
                        <CheckCircle2 size={14} className="text-blue-600 shrink-0 mt-0.5" />
                        <span>{r}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}

          {/* TAB 2: CONTENT & SAFE PREVIEW */}
          {activeTab === 'content' && (
            <div className="space-y-4">
              <div className="flex items-center justify-between border-b border-slate-200 pb-2">
                <div className="flex items-center gap-2">
                  <span className="text-xs font-bold text-slate-700">Decoded Email Body</span>
                  <div className="inline-flex rounded-md shadow-2xs border border-slate-200 p-0.5 bg-slate-100 text-xs">
                    <button
                      onClick={() => setContentFormat('text')}
                      className={`px-2.5 py-1 rounded font-medium transition-colors ${
                        contentFormat === 'text' ? 'bg-white text-slate-900 shadow-2xs' : 'text-slate-600 hover:text-slate-900'
                      }`}
                    >
                      Plain Text View
                    </button>
                    <button
                      onClick={() => setContentFormat('html')}
                      className={`px-2.5 py-1 rounded font-medium transition-colors ${
                        contentFormat === 'html' ? 'bg-white text-slate-900 shadow-2xs' : 'text-slate-600 hover:text-slate-900'
                      }`}
                    >
                      Sanitized HTML Preview
                    </button>
                  </div>
                </div>
                <span className="text-[11px] text-slate-500 font-mono">
                  {content.plain_text?.length || 0} characters
                </span>
              </div>

              {contentFormat === 'text' ? (
                <div className="bg-slate-50 p-4 rounded-lg border border-slate-200 font-mono text-xs text-slate-800 whitespace-pre-wrap leading-relaxed max-h-96 overflow-y-auto">
                  {content.plain_text || '(No Plain Text Body Found)'}
                </div>
              ) : (
                <div className="space-y-2">
                  <div className="bg-amber-50 border border-amber-200 text-amber-800 text-[11px] p-2.5 rounded-lg flex items-center gap-2">
                    <Lock size={14} className="text-amber-700 shrink-0" />
                    <span>
                      <strong>Sanitized preview:</strong> Active content and remote resources are removed or blocked. Original email bytes remain preserved for forensic verification.
                    </span>
                  </div>
                  {content.html_text ? (
                    <div className="border border-slate-300 rounded-lg overflow-hidden bg-white shadow-2xs">
                      <iframe
                        sandbox=""
                        srcDoc={emailPreviewDocument(content.html_text)}
                        referrerPolicy="no-referrer"
                        className="w-full h-96 border-none"
                        title="Sandboxed Email HTML Preview"
                      />
                    </div>
                  ) : (
                    <div className="p-8 text-center bg-slate-50 border border-slate-200 rounded-lg text-xs text-slate-500">
                      This email does not contain a multipart/html body.
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {/* TAB 3: EXTRACTED URLS */}
          {activeTab === 'urls' && (
            <div className="space-y-3">
              <h4 className="text-sm font-bold text-slate-900 mb-2">Extracted Hyperlinks & Domains</h4>
              {urls.length === 0 ? (
                <p className="text-xs text-slate-500 italic">No external hyperlinks were located in this message.</p>
              ) : (
                <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg overflow-hidden">
                  {urls.map((u: any, idx: number) => (
                    <div key={idx} className="p-3 bg-white hover:bg-slate-50 text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                      <div className="space-y-0.5">
                        <p className="font-mono text-blue-700 font-medium break-all">{u.url}</p>
                        <p className="text-[10px] text-slate-600">
                          Protocol: {u.protocol || 'Not recorded'} | Hostname: {u.hostname || 'Not recorded'} | Domain: {u.domain || 'Not recorded'}
                        </p>
                        {u.normalized_url && u.normalized_url !== u.url && (
                          <p className="break-all text-[10px] text-slate-500">Normalized: {u.normalized_url}</p>
                        )}
                        {u.display_text && u.display_text !== u.url && (
                          <p className="text-[11px] text-slate-500">
                            Display Anchor: <span className="font-semibold text-slate-700">{u.display_text}</span>
                          </p>
                        )}
                        <p className="text-[10px] text-slate-500">
                          Extracted from: {(u.sources || [u.source]).filter(Boolean).join(', ') || 'source not recorded'}
                        </p>
                      </div>
                      <div className="space-y-1">
                        {u.is_mismatched && (
                          <span className="badge-high text-[10px]">Heuristic: anchor mismatch</span>
                        )}
                        <p className="text-[10px] text-slate-600">
                          Heuristic indicators: {u.heuristic_indicators?.length
                            ? u.heuristic_indicators.join('; ')
                            : 'None detected; unfamiliarity alone is not evidence of maliciousness.'}
                        </p>
                        <p className="text-[10px] text-slate-600">
                          Suspicious URL patterns: {u.suspicious_patterns?.length
                            ? u.suspicious_patterns.join('; ')
                            : 'None detected in the available URL structure.'}
                        </p>
                        <p className="text-[10px] text-slate-600">
                          Brand similarity: {u.brand_similarity
                            ? `${u.brand_similarity.matched_brand} compared with ${u.brand_similarity.official_domains?.join(', ')}; ${u.brand_similarity.method}. Heuristic only.`
                            : 'No targeted brand similarity detected.'}
                        </p>
                        <p className="text-[10px] text-slate-500">
                          External URL reputation: {u.external_reputation?.status === 'COMPLETED' && u.external_reputation?.checked
                            ? `VirusTotal report: ${u.external_reputation.verdict} (${u.external_reputation.detections}/${u.external_reputation.total_engines} detections); not independent confirmation.`
                            : `${u.external_reputation?.status || 'NOT_CHECKED'} - ${u.external_reputation?.notice || 'No external reputation result is available.'}`}
                        </p>
                        <p className="text-[10px] text-slate-500">
                          Domain reputation: {u.domain_reputation?.status === 'COMPLETED' && u.domain_reputation?.checked
                            ? `${u.domain_reputation.verdict} (${u.domain_reputation.detections}/${u.domain_reputation.total_engines} engines)`
                            : `${u.domain_reputation?.status || 'NOT_CHECKED'} - ${u.domain_reputation?.notice || 'Domain reputation not evaluated.'}`}
                        </p>
                        <p className="text-[10px] text-slate-500">
                          HTTPS / TLS certificate: {u.tls_certificate?.status === 'COMPLETED'
                            ? `${u.tls_certificate.authorized ? 'Valid' : 'Untrusted'} (Issuer: ${u.tls_certificate.issuer || 'Unknown'}, Expires: ${u.tls_certificate.valid_to || 'Unknown'})`
                            : u.tls_certificate?.notice || (u.protocol === 'https' ? 'HTTPS URL; live TLS certificate inspection was not performed.' : 'Plain HTTP (no TLS).')}
                        </p>
                        {u.redirect_targets?.length > 0 && (
                          <p className="text-[10px] font-mono text-amber-700 break-all">
                            Redirect parameters target: {u.redirect_targets.join(', ')}
                          </p>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* TAB 4: ATTACHMENTS */}
          {activeTab === 'attachments' && (
            <div className="space-y-3">
              <h4 className="text-sm font-bold text-slate-900 mb-2">Extracted Attachments & Hashes</h4>
              {attachments.length === 0 ? (
                <p className="text-xs text-slate-500 italic">No file attachments in this MIME container.</p>
              ) : (
                <div className="grid grid-cols-1 gap-3">
                  {attachments.map((att: any, idx: number) => (
                    <div key={idx} className="p-4 bg-white border border-slate-200 rounded-lg space-y-2">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <Paperclip size={16} className="text-blue-600" />
                          <span className="font-bold text-xs text-slate-900">{att.filename}</span>
                        </div>
                        <span className="text-xs font-mono text-slate-500">
                          {(att.size / 1024).toFixed(1)} KB
                        </span>
                      </div>
                      <div className="space-y-1 text-xs">
                        <p className="text-slate-500 font-mono text-[11px]">
                          Extension: <span className="text-slate-800">.{att.extension || 'none'}</span> | Content-Type:{' '}
                          <span className="text-slate-800">{att.content_type}</span> | Magic Signature:{' '}
                          <span className="text-slate-800">{att.magic_type || 'Unclassified'}</span>
                        </p>
                        <p className="text-slate-500 font-mono text-[11px] break-all">
                          SHA-256: <span className="text-slate-900 font-bold">{att.sha256}</span>
                        </p>
                        <p className="text-slate-600 text-[11px]">
                          Malware Scan:{' '}
                          {att.malware_scan?.status === 'COMPLETED' && att.malware_scan?.checked
                            ? `${att.malware_scan.verdict} (${att.malware_scan.detections}/${att.malware_scan.total_engines} detections)`
                            : `${att.malware_scan?.status || 'NOT_CHECKED'} — ${att.malware_scan?.notice || 'Malware scan not performed; do not assume clean.'}`}
                        </p>
                        {att.suspicious_indicators?.length > 0 && (
                          <p className="text-red-700 font-semibold text-[11px]">
                            Suspicious indicators: {att.suspicious_indicators.join('; ')}
                          </p>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* TAB 5: HOPS & GEOLOCATION */}
          {activeTab === 'hops' && (
            <div className="space-y-5">
              <div>
                <h4 className="text-sm font-bold text-slate-900">IP addresses listed in email headers</h4>
                <p className="text-xs leading-relaxed text-slate-500">
                  These entries may include forged or unverified hops. Mapped points are approximate provider locations,
                  not the sender’s physical location.
                </p>
              </div>

              {/* Map Visualization */}
              {mapMarkers.length > 0 ? (
                <Suspense fallback={<div className="p-6 text-center text-xs text-slate-500">Loading map…</div>}>
                  <WorldMap markers={mapMarkers} />
                </Suspense>
              ) : (
                <div className="p-6 text-center bg-slate-50 rounded-lg border border-slate-200 text-xs text-slate-500">
                  No live-verified public IP locations are available for this email’s headers.
                </div>
              )}

              {/* Hop Timeline Table */}
              <div className="space-y-2">
                <h5 className="text-xs font-bold text-slate-800 uppercase tracking-wider">
                  Recorded Received header entries:
                </h5>
                <div className="border border-slate-200 rounded-lg divide-y divide-slate-100 overflow-hidden text-xs">
                  {(received_hops || []).map((h: any, idx: number) => {
                    const geo = h.ip_analysis?.geolocation?.source === 'ipwho.is Live Telemetry'
                      ? h.ip_analysis.geolocation
                      : null;
                    return (
                      <div key={idx} className="p-3 bg-white hover:bg-slate-50 flex items-start justify-between gap-3">
                        <div className="space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-bold text-slate-900 font-mono">Entry #{h.hop_index}</span>
                            {h.ip && (
                              <span className="font-mono bg-slate-100 text-slate-800 px-1.5 py-0.5 rounded text-[11px]">
                                {h.ip}
                              </span>
                            )}
                            {h.ip && (
                              <span className="text-[10px] font-semibold text-slate-600">
                                {h.ip_analysis?.is_public
                                  ? 'Publicly routable'
                                  : h.ip_analysis?.is_loopback
                                    ? 'Loopback/non-global'
                                    : h.ip_analysis?.is_private
                                      ? 'Private/non-global'
                                      : h.ip_analysis?.is_reserved
                                        ? 'Reserved/non-global'
                                        : h.ip_analysis?.is_valid
                                          ? 'Non-globally routable'
                                          : 'Classification unavailable'}
                              </span>
                            )}
                            {!h.ip && (
                              <span className="text-[10px] font-semibold text-slate-500">
                                No IP address parsed from this header
                              </span>
                            )}
                            {geo ? (
                              <span className="text-slate-600 font-medium">
                                Approx. provider location: {geo.city}, {geo.country} ({geo.isp})
                              </span>
                            ) : h.ip_analysis?.is_public ? (
                              <span className="text-slate-500">No live location available</span>
                            ) : null}
                          </div>
                          <p className="text-[11px] font-mono text-slate-500 break-all">{h.raw}</p>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>
          )}

          {/* TAB 6: RAW HEADERS */}
          {activeTab === 'headers' && (
            <div className="space-y-3">
              <h4 className="text-sm font-bold text-slate-900 mb-2">Parsed RFC 5322 Key-Value Headers</h4>
              <div className="border border-slate-200 rounded-lg overflow-x-auto max-h-96">
                <table className="w-full text-left text-xs font-mono">
                  <thead className="bg-slate-50 text-slate-500 uppercase tracking-wider text-[10px] border-b border-slate-200">
                    <tr>
                      <th className="py-2 px-3 w-1/4">Header Field</th>
                      <th className="py-2 px-3">Header Value</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {Object.entries(headers || {}).map(([k, v]: any, idx: number) => (
                      <tr key={idx} className="hover:bg-slate-50">
                        <td className="py-2 px-3 font-bold text-blue-900">{k}</td>
                        <td className="py-2 px-3 text-slate-700 break-all">{typeof v === 'object' ? JSON.stringify(v) : String(v)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Cryptographic Hash Modal */}
      <EvidenceHashModal
        analysisId={analysis._id}
        isOpen={hashModalOpen}
        onClose={() => setHashModalOpen(false)}
        recordedHash={metadata.sha256}
      />

      {/* AI Copilot Drawer */}
      <AiInvestigatorDrawer
        analysisId={analysis._id}
        isOpen={aiDrawerOpen}
        onClose={() => setAiDrawerOpen(false)}
      />
    </div>
  );
};
