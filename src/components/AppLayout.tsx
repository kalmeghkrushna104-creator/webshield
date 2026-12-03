import React, { useState } from 'react';
import { NavLink, useNavigate } from 'react-router-dom';
import {
  LayoutDashboard,
  ShieldPlus,
  Globe,
  History,
  FileText,
  Settings,
  LogOut,
  ShieldAlert,
  Menu,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { WebShieldLogo } from './WebShieldLogo';

interface AppLayoutProps {
  title: string;
  subtitle?: string;
  actions?: React.ReactNode;
  children: React.ReactNode;
}

const NAV_ITEMS = [
  { to: '/app/overview', label: 'Overview', icon: LayoutDashboard },
  { to: '/app/assess', label: 'New Assessment', icon: ShieldPlus },
  { to: '/app/websites', label: 'My Websites', icon: Globe },
  { to: '/app/history', label: 'Assessment History', icon: History },
  { to: '/app/reports', label: 'Reports', icon: FileText },
  { to: '/app/settings', label: 'Settings', icon: Settings },
];

export function AppLayout({ title, subtitle, actions, children }: AppLayoutProps) {
  const { user, logout } = useAuth();
  const { notify } = useToast();
  const navigate = useNavigate();
  const [mobileOpen, setMobileOpen] = useState(false);

  const handleLogout = async () => {
    await logout();
    notify('info', 'You have been signed out.');
    navigate('/login');
  };

  const navLinkClass = ({ isActive }: { isActive: boolean }) =>
    `flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-sm font-medium transition-colors whitespace-nowrap shrink-0 ${
      isActive
        ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
        : 'text-slate-300 hover:text-white hover:bg-slate-800/60 border border-transparent'
    }`;

  const sidebarContent = (
    <div className="flex flex-col h-full bg-[#091020] border-r border-slate-800/80 w-[260px]">
      <div className="px-5 py-5 border-b border-slate-800/80 flex items-center justify-between">
        <NavLink to="/app/overview" onClick={() => setMobileOpen(false)}>
          <WebShieldLogo size="md" />
        </NavLink>
        <button
          type="button"
          onClick={() => setMobileOpen(false)}
          className="lg:hidden text-slate-400 hover:text-white p-1"
          aria-label="Close navigation menu"
        >
          <X className="h-5 w-5" />
        </button>
      </div>

      <nav className="flex-1 px-3 py-5 space-y-1 overflow-y-auto" aria-label="Main Navigation">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          return (
            <NavLink
              key={item.to}
              to={item.to}
              className={navLinkClass}
              onClick={() => setMobileOpen(false)}
            >
              <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{item.label}</span>
            </NavLink>
          );
        })}

        {user?.role === 'admin' && (
          <div className="pt-5 mt-5 border-t border-slate-800/80">
            <p className="px-3.5 pb-2 text-xs font-medium text-slate-500">Administration</p>
            <NavLink
              to="/app/admin"
              className={navLinkClass}
              onClick={() => setMobileOpen(false)}
            >
              <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>Admin Console</span>
            </NavLink>
          </div>
        )}
      </nav>

      <div className="p-4 border-t border-slate-800/80 space-y-3">
        <div className="px-2">
          <p className="text-sm font-medium text-slate-100 truncate">
            {user?.full_name || user?.username}
          </p>
          <p className="text-xs text-slate-400 truncate">
            {user?.email} · {user?.role === 'admin' ? 'Administrator' : 'Assessor'}
          </p>
        </div>

        <button
          type="button"
          onClick={handleLogout}
          className="w-full flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-sm font-medium text-slate-300 hover:text-red-300 hover:bg-red-500/10 border border-transparent hover:border-red-500/20 transition-colors whitespace-nowrap"
        >
          <LogOut className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>Logout</span>
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-[#060B16] text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block shrink-0 sticky top-0 h-screen">{sidebarContent}</aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/70 backdrop-blur-xs"
            onClick={() => setMobileOpen(false)}
            aria-hidden="true"
          />
          <div className="relative z-10 h-full">{sidebarContent}</div>
        </div>
      )}

      {/* Main Content Viewport */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="sticky top-0 z-30 bg-[#060B16]/90 backdrop-blur-md border-b border-slate-800/80 px-5 sm:px-8 py-4 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="lg:hidden p-2 rounded-lg border border-slate-800 text-slate-300 hover:text-white hover:bg-slate-800/60"
              aria-label="Open navigation menu"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="min-w-0">
              <h1 className="font-display text-lg sm:text-xl font-semibold text-white truncate">
                {title}
              </h1>
              {subtitle && <p className="text-xs sm:text-sm text-slate-400 truncate">{subtitle}</p>}
            </div>
          </div>
          {actions && <div className="flex items-center gap-3 shrink-0">{actions}</div>}
        </header>

        <main className="flex-1 px-5 sm:px-8 py-6 max-w-[1280px] w-full mx-auto">
          {children}
        </main>
      </div>
    </div>
  );
}
