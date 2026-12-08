import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../services/api';
import { displaySubject } from '../utils/analysisPresentation';
import { SeverityBadge } from '../components/common/SeverityBadge';
import {
  FileCode2,
  ShieldCheck,
  ShieldAlert,
  ArrowRight,
  Clock,
  Server,
  AlertTriangle,
  CheckCircle2,
  HelpCircle,
  Search
} from 'lucide-react';

const getReportedAuthStatus = (auth: any, protocol: 'spf' | 'dkim' | 'dmarc'): string => {
  const recorded = auth?.reported_status?.[protocol];
  if (typeof recorded === 'string' && recorded !== 'NOT_RECORDED') return recorded;

  const allowed = 'pass|fail|softfail|neutral|none|temperror|permerror';
  const authResults = String(auth?.authentication_results || '');
  const result = authResults.match(new RegExp('(?:^|[\\s;])' + protocol + '\\s*=\\s*(' + allowed + ')(?=[\\s;]|$)', 'i'));
  if (result) return result[1].toUpperCase();

  if (protocol === 'spf') {
    const receivedSpf = String(auth?.received_spf || '');
    const receivedResult = receivedSpf.match(new RegExp('^\\s*(' + allowed + ')(?=[\\s;]|$)', 'i'));
    if (receivedResult) return receivedResult[1].toUpperCase();
  }

  return 'NOT EVALUATED';
};

const getAuthBadgeClass = (status: string): string => {
  if (status === 'PASS') return 'badge-safe';
  if (status === 'FAIL') return 'badge-critical';
  if (status === 'SOFTFAIL') return 'badge-high';
  if (status === 'TEMPERROR' || status === 'PERMERROR') return 'rounded-full border border-amber-200 bg-amber-50 px-2 py-1 text-[10px] font-semibold text-amber-700';
  return 'rounded-full border border-slate-200 bg-slate-100 px-2 py-1 text-[10px] font-semibold text-slate-600';
};

const getAddressDomain = (address: string | undefined): string => {
  const match = address?.match(/@([a-z0-9.-]+)/i);
  return match?.[1]?.toLowerCase().replace(/[.,;:]+$/, '') || '';
};

export const HeaderForensicsPage: React.FC = () => {
  const [analyses, setAnalyses] = useState<any[]>([]);
  const [selectedId, setSelectedId] = useState<string>('');
  const [selectedAnalysis, setSelectedAnalysis] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [headerSearch, setHeaderSearch] = useState('');
  const [loadError, setLoadError] = useState<string | null>(null);

  useEffect(() => {
    const loadList = async () => {
      try {
        const res = await api.getAnalyses({ limit: 15 });
        setAnalyses(res.analyses);
        if (res.analyses.length > 0) {
          setSelectedId(res.analyses[0]._id);
        }
      } catch (err) {
        setLoadError(err instanceof Error ? err.message : 'Failed to load analyses.');
      } finally {
        setLoading(false);
      }
    };
    loadList();
  }, []);

  useEffect(() => {
    if (!selectedId) return;
    const loadDetails = async () => {
      try {
        const res = await api.getAnalysisById(selectedId);
        setSelectedAnalysis(res.analysis);
      } catch (err) {
        setLoadError(err instanceof Error ? err.message : 'Failed to load analysis details.');
      }
    };
    loadDetails();
  }, [selectedId]);

  if (loading) {
    return <div className="py-20 text-center text-xs text-slate-500">Loading forensic records...</div>;
  }

  const { metadata, auth_headers, received_hops, headers, threat_analysis } = selectedAnalysis || {};

  const spfStatus = getReportedAuthStatus(auth_headers, 'spf');
  const dkimStatus = getReportedAuthStatus(auth_headers, 'dkim');
  const dmarcStatus = getReportedAuthStatus(auth_headers, 'dmarc');
  const authEvidence = (protocol: 'spf' | 'dkim' | 'dmarc') =>
    auth_headers?.status_evidence?.[protocol] || {
      source_header: 'Not recorded in this analysis',
      evidence: 'Authentication result evidence is unavailable.'
    };
  const fromDomain = getAddressDomain(metadata?.sender);
  const replyToDomain = getAddressDomain(metadata?.reply_to);
  const replyToStatus = !metadata?.reply_to
    ? 'NOT_RECORDED'
    : fromDomain && replyToDomain
      ? fromDomain === replyToDomain ? 'MATCH' : 'DIFFERENT'
      : 'UNPARSEABLE';

  const filteredHeaders = Object.entries(headers || {}).filter(([k, v]: any) => {
    if (!headerSearch) return true;
    const term = headerSearch.toLowerCase();
    return k.toLowerCase().includes(term) || String(v).toLowerCase().includes(term);
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-slate-200">
        <div>
          <h2 className="text-xl font-bold text-slate-900 tracking-tight flex items-center gap-2">
            <FileCode2 size={22} className="text-blue-600" />
            <span>Email Header & Authentication Forensics</span>
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Review reported SPF, DKIM, and DMARC results; this workspace does not independently verify mail-server claims.
          </p>
        </div>

        {/* Record Selector */}
        <div className="flex items-center gap-2">
          <span className="text-xs text-slate-500 font-semibold">Inspecting Artifact:</span>
          <select
            value={selectedId}
            onChange={(e) => setSelectedId(e.target.value)}
            className="bg-white border border-slate-300 rounded-lg px-3 py-1.5 text-xs text-slate-900 font-medium focus:outline-none focus:ring-1 focus:ring-blue-500 max-w-xs"
          >
            {analyses.map((a) => (
              <option key={a._id} value={a._id}>
                {displaySubject(a.metadata).substring(0, 35)} ({a.threat_analysis.severity})
              </option>
            ))}
          </select>
        </div>
      </div>

      {loadError && <div role="alert" className="rounded-lg border border-red-200 bg-red-50 p-3 text-xs text-red-700">{loadError}</div>}

      {selectedAnalysis ? (
        <div className="space-y-6">
          {/* Authentication Scorecard */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            {/* SPF Card */}
            <div className="forensic-card p-4 bg-white space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold uppercase tracking-wider text-slate-500">SPF Protocol</span>
                <span className={getAuthBadgeClass(spfStatus)}>{spfStatus}</span>
              </div>
              <p className="text-xs text-slate-700 font-mono truncate">
                {authEvidence('spf').evidence}
              </p>
              <p className="text-[11px] text-slate-500 leading-tight">
                Source: {authEvidence('spf').source_header}. Reported header value only; SPF is not independently verified.
              </p>
            </div>

            {/* DKIM Card */}
            <div className="forensic-card p-4 bg-white space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold uppercase tracking-wider text-slate-500">DKIM Result</span>
                <span className={getAuthBadgeClass(dkimStatus)}>{dkimStatus}</span>
              </div>
              <p className="text-xs text-slate-700 font-mono truncate">
                {auth_headers?.dkim_signature
                  ? 'Signature header present; cryptographic verification not performed'
                  : dkimStatus === 'NOT EVALUATED' ? 'No DKIM result or signature recorded' : 'Reported result without a signature header'}
              </p>
              <p className="text-[11px] text-slate-500 leading-tight">
                Source: {authEvidence('dkim').source_header}. {authEvidence('dkim').evidence} A DKIM-Signature header alone does not mean the signature has been validated.
              </p>
            </div>

            <div className="forensic-card space-y-2 bg-white p-4">
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold uppercase tracking-wider text-slate-500">DMARC Result</span>
                <span className={getAuthBadgeClass(dmarcStatus)}>{dmarcStatus}</span>
              </div>
              <p className="truncate font-mono text-xs text-slate-700">
                {authEvidence('dmarc').evidence}
              </p>
              <p className="text-[11px] leading-tight text-slate-500">
                Source: {authEvidence('dmarc').source_header}. Reported header value only; DMARC alignment and policy are not independently evaluated here.
              </p>
            </div>

            <div className="forensic-card p-4 bg-white space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold uppercase tracking-wider text-slate-500">From / Reply-To</span>
                <span className={replyToStatus === 'DIFFERENT' ? 'badge-high' : replyToStatus === 'MATCH' ? 'badge-safe' : getAuthBadgeClass('NOT_RECORDED')}>
                  {replyToStatus}
                </span>
              </div>
              <p className="text-xs text-slate-700 font-mono truncate">
                {replyToStatus === 'NOT_RECORDED'
                  ? 'No Reply-To address was supplied'
                  : `${fromDomain || 'Unknown From domain'} / ${replyToDomain || 'Unparseable Reply-To'}`}
              </p>
              <p className="text-[11px] text-slate-500 leading-tight">
                Different domains can be a warning sign, but do not by themselves prove spoofing.
              </p>
            </div>
          </div>

          {/* Routing Hop Timeline */}
          <div className="forensic-card p-5 bg-white space-y-4">
            <div className="flex items-center justify-between border-b border-slate-100 pb-3">
              <div>
                <h3 className="text-sm font-bold text-slate-900">MTA Relay Hop Journey (Bottom to Top)</h3>
                <p className="text-xs text-slate-500">
                  Chronological transit hops reconstructed from parsed RFC "Received:" headers
                </p>
              </div>
              <span className="text-xs font-mono font-bold text-slate-700 bg-slate-100 px-2 py-1 rounded">
                {(received_hops || []).length} Recorded Hops
              </span>
            </div>

            <div className="space-y-4 relative before:absolute before:inset-0 before:left-3.5 before:w-0.5 before:bg-slate-200">
              {(received_hops || []).map((h: any, idx: number) => {
                const geo = h.ip_analysis?.geolocation;
                const isSuspicious = geo?.is_suspicious;

                return (
                  <div key={idx} className="relative flex items-start gap-4 pl-8">
                    <div
                      className={`absolute left-2 top-1.5 w-3.5 h-3.5 rounded-full border-2 bg-white ${
                        isSuspicious ? 'border-red-600' : 'border-blue-600'
                      }`}
                    />

                    <div className="flex-1 bg-slate-50 hover:bg-slate-100/70 p-4 rounded-lg border border-slate-200 transition-colors space-y-1.5">
                      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1">
                        <div className="flex items-center gap-2">
                          <span className="font-bold font-mono text-xs text-slate-900">
                            Hop #{h.hop_index}
                          </span>
                          {h.ip && (
                            <span className="font-mono text-xs font-semibold px-2 py-0.5 bg-white border border-slate-300 rounded text-blue-700">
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
                          {isSuspicious && (
                            <span className="badge-critical text-[10px]">THREAT FLAGGED HOST</span>
                          )}
                        </div>

                        {h.timestamp && (
                          <div className="flex items-center gap-1 text-[11px] text-slate-500 font-mono">
                            <Clock size={12} />
                            <span>{h.timestamp}</span>
                          </div>
                        )}
                      </div>

                      {geo && (
                        <p className="text-xs text-slate-700">
                          Approx. network location:{' '}
                          <span className="font-semibold text-slate-900">
                            {geo.city}, {geo.country}
                          </span>{' '}
                          | ASN: <span className="font-mono">{geo.asn}</span> ({geo.isp})
                        </p>
                      )}

                      <p className="text-[11px] font-mono text-slate-500 break-all bg-white p-2 rounded border border-slate-200/80">
                        {h.raw}
                      </p>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Raw Headers Filterable Table */}
          <div className="forensic-card p-5 bg-white space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-bold text-slate-900">RFC 5322 Raw Header Dictionary</h3>
                <p className="text-xs text-slate-500">Direct extracted header parameters and client signatures</p>
              </div>

              <div className="relative w-full sm:w-64">
                <Search size={14} className="absolute left-3 top-2.5 text-slate-400" />
                <input
                  type="text"
                  value={headerSearch}
                  onChange={(e) => setHeaderSearch(e.target.value)}
                  placeholder="Filter headers (e.g. DKIM, IP, From)..."
                  className="w-full pl-8 pr-3 py-1.5 border border-slate-300 rounded-lg text-xs text-slate-900 focus:outline-none focus:ring-1 focus:ring-blue-500"
                />
              </div>
            </div>

            <div className="border border-slate-200 rounded-lg overflow-x-auto max-h-96">
              <table className="w-full text-left text-xs font-mono">
                <thead className="bg-slate-50 text-slate-500 uppercase tracking-wider text-[10px] border-b border-slate-200">
                  <tr>
                    <th className="py-2.5 px-3 w-1/3">Header Name</th>
                    <th className="py-2.5 px-3">Field Value</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {filteredHeaders.map(([k, v]: any, idx: number) => (
                    <tr key={idx} className="hover:bg-slate-50">
                      <td className="py-2 px-3 font-bold text-blue-900">{k}</td>
                      <td className="py-2 px-3 text-slate-700 break-all">{typeof v === 'object' ? JSON.stringify(v) : String(v)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      ) : (
        <div className="forensic-card p-12 text-center text-xs text-slate-400">
          Select or ingest an email to inspect headers.
        </div>
      )}
    </div>
  );
};
