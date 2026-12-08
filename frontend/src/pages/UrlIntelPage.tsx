import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../services/api';
import {
  Globe2,
  ShieldAlert,
  AlertTriangle,
  ExternalLink,
  Search,
  Filter,
  CheckCircle2,
  Lock,
  ArrowRight
} from 'lucide-react';

export const UrlIntelPage: React.FC = () => {
  const [analyses, setAnalyses] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [filterType, setFilterType] = useState<string>('ALL');
  const [search, setSearch] = useState('');

  useEffect(() => {
    const fetchAnalyses = async () => {
      try {
        const res = await api.getAnalyses({ limit: 30 });
        setAnalyses(res.analyses);
      } catch (err) {
        console.error('Failed to load analyses:', err);
      } finally {
        setLoading(false);
      }
    };
    fetchAnalyses();
  }, []);

  // Aggregate all URLs from all analyses
  const allUrls: any[] = [];
  analyses.forEach((a) => {
    (a.urls || []).forEach((u: any) => {
      const indicators = u.heuristic_indicators || [];
      const isIpHost = indicators.includes('URL host is an IP address');
      const isLookalike = Boolean(u.brand_similarity?.matched_brand)
        || indicators.some((indicator: string) => indicator.includes('Punycode'));
      const isShortener = indicators.includes('URL uses a known shortening service');

      allUrls.push({
        ...u,
        analysisId: a._id,
        analysisSubject: a.metadata.subject,
        analysisSeverity: a.threat_analysis.severity,
        isIpHost,
        isLookalike,
        isShortener
      });
    });
  });

  const filteredUrls = allUrls.filter((item) => {
    if (filterType === 'SUSPICIOUS' && !item.heuristic_indicators?.length && !item.suspicious_patterns?.length) return false;
    if (filterType === 'IP_HOST' && !item.isIpHost) return false;
    if (filterType === 'MISMATCH' && !item.is_mismatched) return false;
    if (search && !item.url.toLowerCase().includes(search.toLowerCase())) return false;
    return true;
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-slate-200">
        <div>
          <h2 className="text-xl font-bold text-slate-900 tracking-tight flex items-center gap-2">
            <Globe2 size={22} className="text-teal-600" />
            <span>URL, Domain & Hyperlink Forensics</span>
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Static structure inspection, typosquatting discovery, Punycode analysis, and deceptive anchor link tracking
          </p>
        </div>

        <div className="flex items-center gap-2">
          <div className="relative w-64">
            <Search size={14} className="absolute left-3 top-2.5 text-slate-400" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search URLs or domains..."
              className="w-full pl-8 pr-3 py-1.5 border border-slate-300 rounded-lg text-xs text-slate-900 focus:outline-none focus:ring-1 focus:ring-blue-500 bg-white"
            />
          </div>

          <select
            value={filterType}
            onChange={(e) => setFilterType(e.target.value)}
            className="bg-white border border-slate-300 rounded-lg px-3 py-1.5 text-xs text-slate-800 font-medium focus:outline-none focus:ring-1 focus:ring-blue-500"
          >
            <option value="ALL">All URLs ({allUrls.length})</option>
            <option value="SUSPICIOUS">Flagged Anomalies</option>
            <option value="IP_HOST">Raw IP Hosts</option>
            <option value="MISMATCH">Anchor Text Mismatch</option>
          </select>
        </div>
      </div>

      {/* Safety Guideline Card */}
      <div className="bg-blue-50/70 border border-blue-200 rounded-xl p-4 text-xs text-blue-900 flex items-start gap-3">
        <Lock size={18} className="text-blue-600 shrink-0 mt-0.5" />
        <div className="space-y-1">
          <p className="font-semibold text-blue-950">Active Defensive Inspection Protocol Active</p>
          <p className="text-blue-800/90 leading-relaxed">
            Extracted links are checked for evidence such as IP-based hosts, Punycode, redirect patterns, and brand similarity. When configured, VirusTotal checks existing URL reports only; URLs are not submitted for scanning. Heuristic signals and external reputation results are shown separately, and untrusted links are never opened automatically.
          </p>
        </div>
      </div>

      {/* URLs Table */}
      <div className="forensic-card bg-white overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-slate-500 font-semibold uppercase tracking-wider text-[10px] border-b border-slate-200">
              <tr>
                <th className="py-3 px-4">Extracted Target URL</th>
                <th className="py-3 px-4">Display Anchor Text</th>
                <th className="py-3 px-4">Risk Classifications</th>
                <th className="py-3 px-4">Source Investigation</th>
                <th className="py-3 px-4 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 font-mono">
              {filteredUrls.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-12 text-center text-slate-400 font-sans">
                    No URLs matching the filter criteria.
                  </td>
                </tr>
              ) : (
                filteredUrls.map((u: any, idx: number) => (
                  <tr key={idx} className="hover:bg-slate-50/80 transition-colors">
                    <td className="py-3 px-4 max-w-sm">
                      <p className="font-bold text-blue-700 truncate" title={u.url}>
                        {u.url}
                      </p>
                      <p className="mt-1 text-[10px] text-slate-500">
                        {u.protocol || 'Protocol not recorded'} | {u.hostname || 'Hostname not recorded'} | {u.domain || 'Domain not recorded'}
                      </p>
                    </td>
                    <td className="py-3 px-4 max-w-xs font-sans text-slate-700">
                      <span className="truncate block" title={u.display_text}>
                        {u.display_text || '—'}
                      </span>
                    </td>
                    <td className="py-3 px-4 font-sans space-x-1">
                      {u.isIpHost && (
                        <span className="badge-critical text-[10px]">
                          Raw IP Host
                        </span>
                      )}
                      {u.isLookalike && (
                        <span className="badge-critical text-[10px]">
                          Lookalike Typosquatting
                        </span>
                      )}
                      {u.is_mismatched && (
                        <span className="badge-high text-[10px]">
                          Anchor Mismatch
                        </span>
                      )}
                      {u.isShortener && (
                        <span className="badge-high text-[10px]">
                          Shortener
                        </span>
                      )}
                      {u.heuristic_indicators?.map((indicator: string) => (
                        <span key={indicator} className="badge-high text-[10px]">
                          {indicator}
                        </span>
                      ))}
                      {!u.heuristic_indicators?.length && !u.suspicious_patterns?.length && (
                        <span className="badge-safe text-[10px]">
                          No local heuristic flags
                        </span>
                      )}
                      {u.suspicious_patterns?.map((pattern: string) => (
                        <span key={pattern} className="badge-high text-[10px]">
                          {pattern}
                        </span>
                      ))}
                      <p className="mt-1 text-[10px] text-slate-500">
                        External reputation: {u.external_reputation?.status || 'NOT_CHECKED'}
                        {u.external_reputation?.status === 'COMPLETED' && u.external_reputation?.checked
                          ? ` - VirusTotal reports ${u.external_reputation.verdict} (${u.external_reputation.detections}/${u.external_reputation.total_engines}); not independent confirmation.`
                          : ` - ${u.external_reputation?.notice || 'No external reputation result available.'}`}
                      </p>
                    </td>
                    <td className="py-3 px-4 font-sans text-slate-600 max-w-xs">
                      <span className="truncate block">{u.analysisSubject}</span>
                    </td>
                    <td className="py-3 px-4 font-sans text-right">
                      <Link
                        to={`/analysis/${u.analysisId}`}
                        className="px-2.5 py-1 bg-slate-100 hover:bg-blue-50 hover:text-blue-600 text-slate-700 rounded font-semibold text-[11px] transition-colors inline-flex items-center gap-1"
                      >
                        <span>Inspect Email</span>
                        <ArrowRight size={11} />
                      </Link>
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
