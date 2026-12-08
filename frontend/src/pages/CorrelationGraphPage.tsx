import React, { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../services/api';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { Briefcase, Globe, Mail, Network, Paperclip, RefreshCw, Share2 } from 'lucide-react';

interface GraphNode {
  id: string;
  label: string;
  type: 'email' | 'domain' | 'ip' | 'attachment' | 'case';
  severity?: string;
  score?: number;
  data?: Record<string, unknown>;
}

interface GraphLink {
  source: string;
  target: string;
  label: string;
  analysis_count: number;
}

const NODE_STYLE: Record<GraphNode['type'], { label: string; color: string; icon: React.ElementType }> = {
  email: { label: 'Email', color: '#2563EB', icon: Mail },
  domain: { label: 'Sender domain', color: '#0D9488', icon: Globe },
  ip: { label: 'IP in header', color: '#D97706', icon: Network },
  attachment: { label: 'Attachment hash', color: '#DC2626', icon: Paperclip },
  case: { label: 'Case', color: '#7C3AED', icon: Briefcase }
};

const truncate = (value: string, maxLength: number): string =>
  value.length > maxLength ? `${value.slice(0, maxLength - 1)}…` : value;

export const CorrelationGraphPage: React.FC = () => {
  const [graphData, setGraphData] = useState<{ nodes: GraphNode[]; links: GraphLink[]; scope?: any }>({
    nodes: [],
    links: []
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [typeFilter, setTypeFilter] = useState('ALL');

  const fetchGraph = async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await api.getCorrelationGraph();
      const nextData = {
        nodes: (response.nodes || []) as GraphNode[],
        links: (response.links || []) as GraphLink[],
        scope: response.scope
      };
      setGraphData(nextData);
      setSelectedNodeId((current) =>
        nextData.nodes.some((node) => node.id === current) ? current : nextData.nodes[0]?.id || null
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not load correlation data.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchGraph();
  }, []);

  const filteredNodes = useMemo(
    () => graphData.nodes.filter((node) => typeFilter === 'ALL' || node.type === typeFilter),
    [graphData.nodes, typeFilter]
  );
  const positionedNodes = useMemo(() => {
    const groups = new Map<string, GraphNode[]>();
    filteredNodes.forEach((node) => {
      groups.set(node.type, [...(groups.get(node.type) || []), node]);
    });

    const columns: Record<GraphNode['type'], number> = {
      email: 115,
      domain: 300,
      ip: 485,
      attachment: 670,
      case: 855
    };
    const nodes: Array<GraphNode & { x: number; y: number }> = [];
    Object.keys(NODE_STYLE).forEach((type) => {
      const group = groups.get(type) || [];
      group.forEach((node, index) => {
        const rowHeight = 38;
        nodes.push({
          ...node,
          x: columns[type as GraphNode['type']],
          y: 60 + rowHeight * index
        });
      });
    });
    return nodes;
  }, [filteredNodes]);

  const nodeMap = useMemo(
    () => new Map(positionedNodes.map((node) => [node.id, node])),
    [positionedNodes]
  );
  const visibleLinks = graphData.links.filter(
    (link) => nodeMap.has(link.source) && nodeMap.has(link.target)
  );
  const selectedNode =
    positionedNodes.find((node) => node.id === selectedNodeId) || positionedNodes[0] || null;
  const selectedLinks = selectedNode
    ? visibleLinks.filter((link) => link.source === selectedNode.id || link.target === selectedNode.id)
    : [];
  const selectedConnections = selectedLinks.map((link) => {
    const otherId = link.source === selectedNode?.id ? link.target : link.source;
    return {
      link,
      node: graphData.nodes.find((node) => node.id === otherId)
    };
  }).filter((connection): connection is { link: GraphLink; node: GraphNode } => Boolean(connection.node));
  const graphHeight = Math.max(
    650,
    140 + Math.max(0, ...Object.keys(NODE_STYLE).map((type) => filteredNodes.filter((node) => node.type === type).length)) * 38
  );

  const counts = graphData.nodes.reduce<Record<string, number>>((result, node) => {
    result[node.type] = (result[node.type] || 0) + 1;
    return result;
  }, {});

  return (
    <div className="space-y-5">
      <header className="flex flex-col gap-3 border-b border-slate-200 pb-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="flex items-center gap-2 text-xl font-bold tracking-tight text-slate-900">
            <Share2 size={22} className="text-blue-600" />
            Email connection graph
          </h2>
          <p className="mt-1 text-xs text-slate-600">
            See which emails share a sender domain, header IP, attachment hash, or investigation case.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <select
            aria-label="Filter graph entities"
            value={typeFilter}
            onChange={(event) => setTypeFilter(event.target.value)}
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-800 focus:outline-none focus:ring-1 focus:ring-blue-500"
          >
            <option value="ALL">All entities</option>
            {Object.entries(NODE_STYLE).map(([type, style]) => (
              <option key={type} value={type}>{style.label}</option>
            ))}
          </select>
          <button
            onClick={fetchGraph}
            disabled={loading}
            className="flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw size={13} className={loading ? 'animate-spin' : ''} />
            Refresh
          </button>
        </div>
      </header>

      <section className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
        {Object.entries(NODE_STYLE).map(([type, style]) => {
          const Icon = style.icon;
          return (
            <button
              key={type}
              onClick={() => setTypeFilter(typeFilter === type ? 'ALL' : type)}
              className={`flex items-center gap-3 rounded-xl border bg-white p-3 text-left transition-colors ${
                typeFilter === type ? 'border-blue-300 ring-1 ring-blue-200' : 'border-slate-200 hover:bg-slate-50'
              }`}
            >
              <span className="rounded-lg p-2 text-white" style={{ backgroundColor: style.color }}>
                <Icon size={15} />
              </span>
              <span>
                <span className="block text-lg font-bold leading-tight text-slate-900">{counts[type] || 0}</span>
                <span className="text-[10px] text-slate-500">{style.label}</span>
              </span>
            </button>
          );
        })}
      </section>

      <div className="rounded-lg border border-amber-200 bg-amber-50 p-4 text-xs leading-relaxed text-amber-950">
        <strong>These are leads, not proof.</strong> A shared sender domain only means the sender address used that domain.
        An IP is an address listed in an email <code>Received</code> header, which may be unverified. A shared full
        SHA-256 hash is a stronger file match. Check the original evidence before drawing conclusions.
      </div>

      {error && (
        <div role="alert" className="rounded-lg border border-red-200 bg-red-50 p-4 text-xs text-red-700">
          {error}
        </div>
      )}

      {loading && graphData.nodes.length === 0 ? (
        <div className="forensic-card bg-white p-12 text-center text-sm text-slate-500">Loading email connections…</div>
      ) : graphData.nodes.length === 0 ? (
        <div className="forensic-card space-y-3 bg-white p-10 text-center">
          <Share2 size={28} className="mx-auto text-slate-300" />
          <h3 className="text-sm font-bold text-slate-800">No connections to show yet</h3>
          <p className="mx-auto max-w-lg text-xs leading-relaxed text-slate-500">
            Analyze emails first. Connections appear when their sender domain, header IP, exact attachment hash,
            or case is available.
          </p>
          <Link to="/submit" className="inline-flex rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-700">
            Analyze an email
          </Link>
        </div>
      ) : filteredNodes.length === 0 ? (
        <div className="forensic-card bg-white p-8 text-center text-xs text-slate-500">
          No entities match this filter. Choose another entity type.
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,2fr)_minmax(280px,1fr)]">
          <section className="forensic-card relative overflow-hidden rounded-xl border border-slate-800 bg-slate-950 p-2 shadow-lg">
            <div className="flex flex-wrap gap-x-4 gap-y-2 border-b border-slate-800 px-3 py-2">
              {Object.entries(NODE_STYLE).map(([type, style]) => (
                <span key={type} className="flex items-center gap-1.5 text-[10px] text-slate-300">
                  <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: style.color }} />
                  {style.label}
                </span>
              ))}
            </div>
            <div className="overflow-x-auto">
              <svg
                viewBox={`0 0 970 ${graphHeight}`}
                style={{ height: graphHeight }}
                className="min-w-[760px] w-full select-none"
              >
                <defs>
                  <pattern id="correlation-grid" width="32" height="32" patternUnits="userSpaceOnUse">
                    <path d="M 32 0 L 0 0 0 32" fill="none" stroke="#1E293B" strokeWidth="0.5" />
                  </pattern>
                </defs>
                <rect width="970" height={graphHeight} fill="url(#correlation-grid)" />
                {Object.entries(NODE_STYLE).map(([type, style]) => {
                  const xPositions: Record<string, number> = {
                    email: 115,
                    domain: 300,
                    ip: 485,
                    attachment: 670,
                    case: 855
                  };
                  return (
                    <text
                      key={type}
                      x={xPositions[type]}
                      y="28"
                      fill="#94A3B8"
                      fontSize="10"
                      textAnchor="middle"
                      fontFamily="Inter, sans-serif"
                    >
                      {style.label}
                    </text>
                  );
                })}
                {visibleLinks.map((link) => {
                  const source = nodeMap.get(link.source);
                  const target = nodeMap.get(link.target);
                  if (!source || !target) return null;
                  const highlighted = selectedNode?.id === link.source || selectedNode?.id === link.target;
                  return (
                    <line
                      key={`${link.source}-${link.target}-${link.label}`}
                      x1={source.x}
                      y1={source.y}
                      x2={target.x}
                      y2={target.y}
                      stroke={highlighted ? '#38BDF8' : '#475569'}
                      strokeWidth={highlighted ? 2 : 1}
                      strokeOpacity={highlighted ? 0.9 : 0.45}
                    />
                  );
                })}
                {positionedNodes.map((node) => {
                  const style = NODE_STYLE[node.type];
                  const selected = selectedNode?.id === node.id;
                  return (
                    <g
                      key={node.id}
                      role="button"
                      tabIndex={0}
                      aria-label={`${style.label}: ${node.label}`}
                      onClick={() => setSelectedNodeId(node.id)}
                      onKeyDown={(event) => {
                        if (event.key === 'Enter' || event.key === ' ') setSelectedNodeId(node.id);
                      }}
                      className="cursor-pointer"
                    >
                      <circle
                        cx={node.x}
                        cy={node.y}
                        r={selected ? 13 : 10}
                        fill={style.color}
                        stroke={selected ? '#BAE6FD' : '#FFFFFF'}
                        strokeWidth={selected ? 3 : 1.5}
                      />
                      <text
                        x={node.x}
                        y={node.y + 25}
                        fill={selected ? '#FFFFFF' : '#CBD5E1'}
                        fontSize="10"
                        textAnchor="middle"
                        fontFamily="Inter, sans-serif"
                        pointerEvents="none"
                      >
                        {truncate(node.label, 24)}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>
            {graphData.scope && (
              <p className="px-3 pb-2 text-[10px] text-slate-400">
                Showing up to {graphData.scope.analysis_limit} recent email analyses and {graphData.scope.case_limit} recent cases.
                {graphData.scope.analyses_included < graphData.scope.analysis_limit &&
                  ` ${graphData.scope.analyses_included} analyses currently included.`}
              </p>
            )}
          </section>

          <aside className="forensic-card bg-white p-5">
            <h3 className="border-b border-slate-100 pb-3 text-sm font-bold text-slate-900">Selected item</h3>
            {selectedNode ? (
              <div className="space-y-4 pt-4">
                <div>
                  <span className="text-[10px] font-bold uppercase text-slate-400">
                    {NODE_STYLE[selectedNode.type].label}
                  </span>
                  <p className="mt-1 break-all text-sm font-bold text-slate-900">{selectedNode.label}</p>
                </div>

                {selectedNode.type === 'email' && (
                  <div className="space-y-2 rounded-lg bg-slate-50 p-3 text-xs">
                    <p className="break-all"><strong>Sender:</strong> {String(selectedNode.data?.sender || 'Not recorded')}</p>
                    <p><strong>Evidence score:</strong> {selectedNode.score ?? 'Not available'}/100</p>
                    <Link
                      to={`/analysis/${selectedNode.data?.analysisId}`}
                      className="inline-block font-semibold text-blue-700 hover:underline"
                    >
                      Open email analysis
                    </Link>
                  </div>
                )}

                {selectedNode.severity && <SeverityBadge severity={selectedNode.severity} size="sm" />}

                {selectedNode.type !== 'email' && (
                  <p className="text-xs text-slate-600">
                    Connected to <strong>{Number(selectedNode.data?.analysis_count || 0)}</strong> included email
                    {Number(selectedNode.data?.analysis_count || 0) === 1 ? '' : 's'}.
                  </p>
                )}

                {selectedNode.type === 'ip' && (
                  <p className="rounded-lg border border-amber-200 bg-amber-50 p-3 text-[11px] leading-relaxed text-amber-900">
                    {String(selectedNode.data?.evidenceNote || 'This IP is listed in an email Received header; the header chain has not been independently verified.')}
                  </p>
                )}

                {selectedNode.type === 'attachment' && (
                  <div className="break-all rounded-lg bg-slate-50 p-3 text-[10px] text-slate-700">
                    SHA-256: {String(selectedNode.data?.sha256 || 'Unavailable')}
                  </div>
                )}

                {selectedNode.type === 'case' && (
                  <p className="text-xs text-slate-600">Status: {String(selectedNode.data?.status || 'Unknown')}</p>
                )}

                <div className="border-t border-slate-100 pt-3">
                  <h4 className="text-xs font-bold text-slate-800">Why it is connected</h4>
                  {selectedConnections.length === 0 ? (
                    <p className="mt-2 text-xs text-slate-500">No connected items are visible with the current filter.</p>
                  ) : (
                    <ul className="mt-2 space-y-2">
                      {selectedConnections.map(({ link, node }) => (
                        <li key={`${link.source}-${link.target}`} className="rounded-lg border border-slate-200 p-2.5">
                          <button
                            onClick={() => {
                              setTypeFilter('ALL');
                              setSelectedNodeId(node.id);
                            }}
                            className="text-left text-xs font-semibold text-blue-700 hover:underline"
                          >
                            {truncate(node.label, 48)}
                          </button>
                          <p className="mt-1 text-[10px] leading-relaxed text-slate-600">{link.label}</p>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            ) : (
              <p className="py-8 text-center text-xs text-slate-500">Select an item to see its evidence and connections.</p>
            )}
          </aside>
        </div>
      )}
    </div>
  );
};
