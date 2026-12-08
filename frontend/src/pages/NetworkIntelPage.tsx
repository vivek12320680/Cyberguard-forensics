import React, { Suspense, lazy, useState, useEffect } from 'react';
import { api } from '../services/api';
import { displaySubject } from '../utils/analysisPresentation';
import type { GeoMarker } from '../components/network/WorldMap';
import { Network, Search } from 'lucide-react';

const WorldMap = lazy(() => import('../components/network/WorldMap'));
const LIVE_GEOLOCATION_SOURCE = 'ipwho.is Live Telemetry';

export const NetworkIntelPage: React.FC = () => {
  const [analyses, setAnalyses] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [queryIp, setQueryIp] = useState('');
  const [lookupResult, setLookupResult] = useState<any>(null);
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [searching, setSearching] = useState(false);

  useEffect(() => {
    const fetchAnalyses = async () => {
      try {
        const res = await api.getAnalyses({ limit: 30 });
        setAnalyses(res.analyses || []);
      } catch (err) {
        setLoadError(err instanceof Error ? err.message : 'Failed to load network telemetry.');
      } finally {
        setLoading(false);
      }
    };
    fetchAnalyses();
  }, []);

  const allHops: any[] = [];
  const markersByIp = new Map<string, { marker: GeoMarker; analysisIds: Set<string> }>();

  analyses.forEach((a) => {
    (a.received_hops || []).forEach((h: any) => {
      if (h.ip && h.ip_analysis) {
        allHops.push({
          ...h,
          analysisId: a._id,
          analysisSubject: a.metadata.subject,
          analysisSeverity: a.threat_analysis.severity
        });

        const geo = h.ip_analysis.geolocation;
        if (
          h.ip_analysis.is_public &&
          geo &&
          geo.source === LIVE_GEOLOCATION_SOURCE &&
          Number.isFinite(geo.latitude) &&
          Number.isFinite(geo.longitude) &&
          geo.latitude >= -90 &&
          geo.latitude <= 90 &&
          geo.longitude >= -180 &&
          geo.longitude <= 180
        ) {
          const existing = markersByIp.get(h.ip);
          if (existing) {
            existing.analysisIds.add(a._id);
          } else {
            markersByIp.set(h.ip, {
              marker: {
                ip: h.ip,
                country: geo.country,
                city: geo.city,
                latitude: geo.latitude,
                longitude: geo.longitude,
                isp: geo.isp,
                asn: geo.asn,
                source: geo.source
              },
              analysisIds: new Set([a._id])
            });
          }
        }
      }
    });
  });

  const manualGeo = lookupResult?.geolocation;
  if (
    manualGeo?.source === LIVE_GEOLOCATION_SOURCE &&
    Number.isFinite(manualGeo.latitude) &&
    Number.isFinite(manualGeo.longitude) &&
    manualGeo.latitude >= -90 &&
    manualGeo.latitude <= 90 &&
    manualGeo.longitude >= -180 &&
    manualGeo.longitude <= 180
  ) {
    const existing = markersByIp.get(manualGeo.ip);
    if (!existing) {
      markersByIp.set(manualGeo.ip, {
        marker: {
          ip: manualGeo.ip,
          country: manualGeo.country,
          city: manualGeo.city,
          latitude: manualGeo.latitude,
          longitude: manualGeo.longitude,
          isp: manualGeo.isp,
          asn: manualGeo.asn,
          source: manualGeo.source,
          contextLabel: 'Manual IP lookup; not necessarily present in the recent email headers'
        },
        analysisIds: new Set()
      });
    }
  }

  const mapMarkers = Array.from(markersByIp.values()).map(({ marker, analysisIds }) => ({
    ...marker,
    occurrenceCount: analysisIds.size,
    analysisSubjects: analyses
      .filter((analysis) => analysisIds.has(analysis._id))
      .map((analysis) => displaySubject(analysis.metadata))
      .slice(0, 3)
  }));

  const handleManualLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!queryIp.trim()) return;
    setSearching(true);
    setLookupError(null);
    setLookupResult(null);
    try {
      const res = await api.queryIp(queryIp.trim());
      setLookupResult(res);
    } catch (err) {
      setLookupError(err instanceof Error ? err.message : 'IP geolocation lookup failed.');
    } finally {
      setSearching(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="pb-2 border-b border-slate-200">
        <h2 className="text-xl font-bold text-slate-900 tracking-tight flex items-center gap-2">
          <Network size={22} className="text-blue-600" />
          <span>IP locations from email headers</span>
        </h2>
        <p className="text-xs text-slate-500 mt-0.5">
          See approximate network-provider locations for public IPs recorded in the latest email headers.
        </p>
      </div>

      <div className="rounded-lg border border-blue-200 bg-blue-50 p-4 text-xs leading-relaxed text-blue-900">
        <strong>How to read this:</strong> IPs are taken from email <code>Received</code> headers, which can include
        unverified or forged entries. A mapped point estimates the IP provider’s network location—not the sender’s
        physical location. Only live provider results are plotted; old demo coordinates are hidden.
      </div>

      {loadError && (
        <div className="rounded-lg border border-red-200 bg-red-50 p-4 text-xs text-red-700">{loadError}</div>
      )}

      {/* Manual IP Lookup Tool */}
      <div className="forensic-card p-5 bg-white space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-bold text-slate-900">Look up a public IP</h3>
            <p className="text-xs text-slate-500">
              Check its network provider and approximate location. Private and reserved IPs are not geolocated.
            </p>
          </div>

          <form onSubmit={handleManualLookup} className="flex items-center gap-2 w-full sm:w-auto">
            <input
              type="text"
              value={queryIp}
              onChange={(e) => setQueryIp(e.target.value)}
              placeholder="e.g. 185.220.101.5 or 209.85.220.41"
              className="bg-slate-50 border border-slate-300 rounded-lg px-3 py-1.5 text-xs font-mono text-slate-900 focus:outline-none focus:ring-1 focus:ring-blue-500 w-full sm:w-64"
            />
            <button
              type="submit"
              disabled={searching || !queryIp.trim()}
              className="px-4 py-1.5 bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-colors shrink-0"
            >
              <Search size={13} />
              <span>{searching ? 'Querying...' : 'Lookup'}</span>
            </button>
          </form>
        </div>

        {lookupError && (
          <div className="rounded-lg border border-red-200 bg-red-50 p-3 text-xs text-red-700">{lookupError}</div>
        )}

        {lookupResult && (
          <div className="mt-3 p-4 bg-slate-50 rounded-lg border border-slate-200 text-xs space-y-2 animate-in fade-in duration-150">
            <div className="flex items-center justify-between">
              <span className="font-mono font-bold text-sm text-blue-900">{lookupResult.ip}</span>
              <span className={`px-2 py-0.5 rounded text-[11px] font-bold ${
                lookupResult.is_public ? 'bg-blue-50 text-blue-700 border border-blue-200' : 'bg-slate-200 text-slate-700'
              }`}>
                {lookupResult.classification || (
                  lookupResult.is_valid
                    ? lookupResult.is_public ? 'Public Host' : 'Non-routable IP'
                    : 'Invalid IP'
                )}
              </span>
            </div>

            {lookupResult.geolocation ? (
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-2 border-t border-slate-200">
                <div>
                  <span className="text-slate-400 block text-[10px] uppercase font-bold">Country / City</span>
                  <span className="font-semibold text-slate-900">
                    {lookupResult.geolocation.city}, {lookupResult.geolocation.country} ({lookupResult.geolocation.country_code})
                  </span>
                </div>
                <div>
                  <span className="text-slate-400 block text-[10px] uppercase font-bold">Data source</span>
                  <span className="font-semibold text-slate-900">{lookupResult.geolocation.source}</span>
                </div>
                <div>
                  <span className="text-slate-400 block text-[10px] uppercase font-bold">ISP / Provider</span>
                  <span className="font-semibold text-slate-900 truncate block">
                    {lookupResult.geolocation.isp}
                  </span>
                </div>
                <div>
                  <span className="text-slate-400 block text-[10px] uppercase font-bold">ASN Identifier</span>
                  <span className="font-mono text-slate-900 font-semibold">
                    {lookupResult.geolocation.asn || 'AS-N/A'}
                  </span>
                </div>
                <div>
                  <span className="text-slate-400 block text-[10px] uppercase font-bold">Coordinates</span>
                  <span className="font-mono text-slate-700">
                    {lookupResult.geolocation.latitude?.toFixed(2)}, {lookupResult.geolocation.longitude?.toFixed(2)}
                  </span>
                </div>
              </div>
            ) : (
              <p className="text-slate-500 italic">
                {lookupResult.is_public
                  ? lookupResult.notice || 'Location lookup is unavailable for this public IP.'
                  : lookupResult.is_valid
                    ? 'This address is not globally routable and has no public geolocation.'
                    : 'The provided value is not a valid IP address.'}
              </p>
            )}
            {lookupResult.notice && lookupResult.geolocation && (
              <p className="border-t border-slate-200 pt-2 text-[10px] text-slate-500">{lookupResult.notice}</p>
            )}
          </div>
        )}
      </div>

      {/* World Map Container */}
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-bold text-slate-900">Approximate IP locations</h3>
          <span className="text-xs text-slate-500 font-mono">
            {mapMarkers.length} mapped IP{mapMarkers.length === 1 ? '' : 's'}
          </span>
        </div>
        {loading ? (
          <div className="forensic-card bg-white p-8 text-center text-xs text-slate-500">Loading IP locations...</div>
        ) : mapMarkers.length > 0 ? (
          <Suspense fallback={<div className="forensic-card bg-white p-8 text-center text-xs text-slate-500">Loading map…</div>}>
            <WorldMap markers={mapMarkers} />
          </Suspense>
        ) : (
          <div className="forensic-card bg-white p-8 text-center text-xs text-slate-500">
            No live-verified public IP locations were found in the latest email headers. Use the lookup above to check a public IP.
          </div>
        )}
      </div>

      {/* All Hops Table */}
      <div className="forensic-card bg-white p-5 space-y-4">
        <div>
          <h3 className="text-sm font-bold text-slate-900">IP addresses found in recent email headers</h3>
          <p className="text-xs text-slate-500">Header entries are evidence to review—not independently verified network routes.</p>
        </div>

        <div className="border border-slate-200 rounded-lg overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-slate-500 font-semibold uppercase tracking-wider text-[10px] border-b border-slate-200">
              <tr>
                <th className="py-2.5 px-3">IP Address</th>
                <th className="py-2.5 px-3">Address type</th>
                <th className="py-2.5 px-3">Approx. provider location</th>
                <th className="py-2.5 px-3">Network provider</th>
                <th className="py-2.5 px-3">Associated Email Subject</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 font-mono">
              {allHops.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-slate-400 font-sans">
                    {loading ? 'Loading network hops...' : 'No network hops recorded in recent scans.'}
                  </td>
                </tr>
              ) : (
                allHops.map((h: any, idx: number) => {
                  const storedGeo = h.ip_analysis?.geolocation;
                  const geo = storedGeo?.source === LIVE_GEOLOCATION_SOURCE ? storedGeo : null;
                  return (
                    <tr key={idx} className="hover:bg-slate-50/70">
                      <td className="py-2.5 px-3 font-bold text-blue-700">{h.ip}</td>
                      <td className="py-2.5 px-3 font-sans">
                        {h.ip_analysis?.is_public ? (
                          <span className="badge-low text-[10px]">Public IP · header unverified</span>
                        ) : (
                        <span className="badge-safe text-[10px]">Non-public IP</span>
                        )}
                      </td>
                      <td className="py-2.5 px-3 font-sans text-slate-800">
                        {geo ? `${geo.city}, ${geo.country}` : h.ip_analysis?.is_public ? 'No live location available' : 'Not publicly routable'}
                      </td>
                      <td className="py-2.5 px-3 font-sans text-slate-600 truncate max-w-xs">
                        {geo ? `${geo.asn || 'ASN unavailable'} · ${geo.isp}` : h.ip_analysis?.is_public ? 'No live provider result' : 'Not applicable'}
                      </td>
                      <td className="py-2.5 px-3 font-sans text-slate-600 truncate max-w-xs">
                        {h.analysisSubject}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
