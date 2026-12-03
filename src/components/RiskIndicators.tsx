import { AlertOctagon, AlertTriangle, Info, ShieldAlert, CheckCircle2, MinusCircle } from 'lucide-react';
import type { RiskLevel, SeverityLevel } from '../types';

export function SeverityIndicator({ severity }: { severity: SeverityLevel }) {
  if (severity === 'Critical') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-red-400 whitespace-nowrap shrink-0">
        <AlertOctagon className="h-3.5 w-3.5" aria-hidden="true" />
        <span>Critical</span>
      </span>
    );
  }
  if (severity === 'High') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-orange-400 whitespace-nowrap shrink-0">
        <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
        <span>High</span>
      </span>
    );
  }
  if (severity === 'Medium') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-400 whitespace-nowrap shrink-0">
        <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
        <span>Medium</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-sky-400 whitespace-nowrap shrink-0">
      <Info className="h-3.5 w-3.5" aria-hidden="true" />
      <span>Low</span>
    </span>
  );
}

export function RiskLevelText({ level }: { level: RiskLevel | string }) {
  if (level === 'Low Risk') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-400 whitespace-nowrap shrink-0">
        <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
        <span>Low Risk</span>
      </span>
    );
  }
  if (level === 'Moderate Risk') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-400 whitespace-nowrap shrink-0">
        <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
        <span>Moderate Risk</span>
      </span>
    );
  }
  if (level === 'High Risk') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-orange-400 whitespace-nowrap shrink-0">
        <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
        <span>High Risk</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-red-400 whitespace-nowrap shrink-0">
      <AlertOctagon className="h-3.5 w-3.5" aria-hidden="true" />
      <span>{level || 'Critical Risk'}</span>
    </span>
  );
}

export function ModuleStatusIndicator({ status }: { status: string }) {
  if (status === 'passed') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400 whitespace-nowrap shrink-0">
        <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
        <span>Passed</span>
      </span>
    );
  }
  if (status === 'warning') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-400 whitespace-nowrap shrink-0">
        <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
        <span>Needs Attention</span>
      </span>
    );
  }
  if (status === 'failed') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-red-400 whitespace-nowrap shrink-0">
        <AlertOctagon className="h-3.5 w-3.5" aria-hidden="true" />
        <span>Issues Found</span>
      </span>
    );
  }
  if (status === 'unavailable') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 whitespace-nowrap shrink-0">
        <MinusCircle className="h-3.5 w-3.5" aria-hidden="true" />
        <span>Unavailable</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 whitespace-nowrap shrink-0">
      <MinusCircle className="h-3.5 w-3.5" aria-hidden="true" />
      <span>Skipped</span>
    </span>
  );
}
