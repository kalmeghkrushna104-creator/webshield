import { ShieldCheck } from 'lucide-react';

export function WebShieldLogo({ size = 'md' }: { size?: 'sm' | 'md' | 'lg' }) {
  const iconCls = size === 'lg' ? 'h-7 w-7' : size === 'sm' ? 'h-5 w-5' : 'h-6 w-6';
  const textCls = size === 'lg' ? 'text-xl' : size === 'sm' ? 'text-base' : 'text-lg';

  return (
    <span className="inline-flex items-center gap-2.5 whitespace-nowrap shrink-0 select-none">
      <span className="inline-flex items-center justify-center rounded-lg bg-cyan-500/15 border border-cyan-400/30 p-1.5 text-cyan-400">
        <ShieldCheck className={iconCls} aria-hidden="true" />
      </span>
      <span className={`font-display font-bold tracking-tight text-white ${textCls}`}>
        WebShield
      </span>
    </span>
  );
}
