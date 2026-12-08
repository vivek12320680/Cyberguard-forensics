import React from 'react';
import { ShieldAlert, AlertTriangle, AlertCircle, Info, CheckCircle2 } from 'lucide-react';

interface SeverityBadgeProps {
  severity?: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'SAFE' | string;
  size?: 'sm' | 'md' | 'lg';
  showIcon?: boolean;
}

export const SeverityBadge: React.FC<SeverityBadgeProps> = ({
  severity,
  size = 'md',
  showIcon = true
}) => {
  const normalized = severity?.trim().toUpperCase() || 'UNKNOWN';

  const sizeClasses = {
    sm: 'text-[10px] px-2 py-0.5',
    md: 'text-xs px-2.5 py-0.5',
    lg: 'text-sm px-3 py-1 font-bold'
  };

  const iconSizes = {
    sm: 12,
    md: 14,
    lg: 16
  };

  switch (normalized) {
    case 'CRITICAL':
      return (
        <span className={`badge-critical ${sizeClasses[size]}`}>
          {showIcon && <ShieldAlert size={iconSizes[size]} />}
          CRITICAL
        </span>
      );
    case 'HIGH':
      return (
        <span className={`badge-high ${sizeClasses[size]}`}>
          {showIcon && <AlertTriangle size={iconSizes[size]} />}
          HIGH
        </span>
      );
    case 'MEDIUM':
      return (
        <span className={`badge-medium ${sizeClasses[size]}`}>
          {showIcon && <AlertCircle size={iconSizes[size]} />}
          MEDIUM
        </span>
      );
    case 'LOW':
      return (
        <span className={`badge-low ${sizeClasses[size]}`}>
          {showIcon && <Info size={iconSizes[size]} />}
          LOW
        </span>
      );
    case 'SAFE':
      return (
        <span className={`badge-safe ${sizeClasses[size]}`}>
          {showIcon && <CheckCircle2 size={iconSizes[size]} />}
          SAFE
        </span>
      );
    default:
      return (
        <span className={`rounded-full border border-slate-200 bg-slate-50 text-slate-600 ${sizeClasses[size]}`}>
          {showIcon && <Info size={iconSizes[size]} />}
          UNKNOWN
        </span>
      );
  }
};
