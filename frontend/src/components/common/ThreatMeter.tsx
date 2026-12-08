import React from 'react';

interface ThreatMeterProps {
  score: number;
  severity: string;
  verdict?: string;
  size?: 'compact' | 'large';
}

export const ThreatMeter: React.FC<ThreatMeterProps> = ({
  score,
  severity,
  verdict,
  size = 'large'
}) => {
  const cappedScore = Math.min(100, Math.max(0, score));
  const displaySeverity = (severity || 'UNKNOWN').toUpperCase();
  const severityColors: Record<string, { track: string; text: string; badge: string }> = {
    CRITICAL: { track: 'bg-red-600', text: 'text-red-700', badge: 'bg-red-50 border-red-200' },
    HIGH: { track: 'bg-amber-500', text: 'text-amber-700', badge: 'bg-amber-50 border-amber-200' },
    MEDIUM: { track: 'bg-yellow-500', text: 'text-yellow-700', badge: 'bg-yellow-50 border-yellow-200' },
    LOW: { track: 'bg-blue-500', text: 'text-blue-700', badge: 'bg-blue-50 border-blue-200' },
    SAFE: { track: 'bg-emerald-500', text: 'text-emerald-700', badge: 'bg-emerald-50 border-emerald-200' }
  };
  const colors = severityColors[displaySeverity] || {
    track: 'bg-slate-400',
    text: 'text-slate-700',
    badge: 'bg-slate-50 border-slate-200'
  };

  if (size === 'compact') {
    return (
      <div className="flex items-center gap-2">
        <div className="w-20 bg-slate-100 rounded-full h-2 overflow-hidden border border-slate-200">
          <div
            className={`h-full ${colors.track} transition-all duration-500`}
            style={{ width: `${cappedScore}%` }}
          />
        </div>
        <span className={`text-xs font-mono font-bold ${colors.text}`}>
          {cappedScore}/100
        </span>
      </div>
    );
  }

  return (
    <div className="forensic-card p-5 bg-white">
      <div className="flex items-center justify-between mb-3">
        <span className="text-xs font-semibold uppercase tracking-wider text-slate-500">
          Explainable Threat Score
        </span>
        <span className={`text-xs font-bold px-2 py-0.5 rounded border ${colors.badge} ${colors.text}`}>
          {displaySeverity}
        </span>
      </div>

      <div className="flex items-baseline gap-2 mb-2">
        <span className={`text-4xl font-extrabold font-mono tracking-tight ${colors.text}`}>
          {cappedScore}
        </span>
        <span className="text-sm font-medium text-slate-400">/ 100</span>
      </div>

      <div className="w-full bg-slate-100 rounded-full h-3 mb-3 overflow-hidden border border-slate-200">
        <div
          className={`h-full ${colors.track} transition-all duration-700 rounded-full`}
          style={{ width: `${cappedScore}%` }}
        />
      </div>

      {verdict && (
        <p className="text-xs font-medium text-slate-600">
          Classification: <span className="font-semibold text-slate-900">{verdict}</span>
        </p>
      )}

      <div className="mt-4 pt-3 border-t border-slate-100 flex items-center justify-between text-[11px] text-slate-500 font-mono">
        <span>0 Safe</span>
        <span>20 Medium</span>
        <span>40 High</span>
        <span>70 Critical</span>
      </div>
    </div>
  );
};
