import React from 'react';
import { useAuth } from '../../context/AuthContext';
import { Shield, LogOut, Menu, X } from 'lucide-react';

interface NavbarProps {
  mobileNavOpen: boolean;
  onMobileNavToggle: () => void;
}

export const Navbar: React.FC<NavbarProps> = ({ mobileNavOpen, onMobileNavToggle }) => {
  const { user, logout } = useAuth();
  const role = user?.role?.toLowerCase();
  const workspaceLabel = role === 'admin'
    ? 'Administrator SOC'
    : role === 'analyst' || role === 'investigator'
      ? 'Analyst Workspace'
      : 'Personal Email Safety';

  return (
    <header className="z-50 flex h-16 shrink-0 items-center justify-between border-b border-slate-800 bg-[#0c172a] px-3 shadow-lg shadow-slate-950/10 sm:px-6">
      <div className="flex items-center gap-4">
        <button
          type="button"
          onClick={onMobileNavToggle}
          aria-label={mobileNavOpen ? 'Close navigation' : 'Open navigation'}
          aria-expanded={mobileNavOpen}
          aria-controls="primary-navigation"
          className="rounded-lg p-2 text-slate-300 transition-colors hover:bg-slate-800 hover:text-white md:hidden"
        >
          {mobileNavOpen ? <X size={18} /> : <Menu size={18} />}
        </button>
        <div className="flex items-center gap-2">
          <div className="rounded-lg bg-gradient-to-br from-blue-500 to-teal-500 p-1.5 text-white shadow-md shadow-teal-950/30">
            <Shield size={16} />
          </div>
          <div>
            <h1 className="flex items-center gap-2 text-sm font-bold tracking-tight text-white">
              CYBERGUARD FORENSICS
              <span className="rounded border border-teal-400/20 bg-teal-400/10 px-1.5 py-0.5 text-[10px] font-semibold text-teal-300">
                SIH CAPSTONE
              </span>
            </h1>
          </div>
        </div>
      </div>

      <div className="flex items-center gap-4">
        {/* Workspace indicator */}
        <div className="hidden items-center gap-2 rounded-full border border-slate-700 bg-slate-800/70 px-2.5 py-1 text-xs text-slate-300 md:flex">
          <span className="h-2 w-2 rounded-full bg-teal-400 shadow-[0_0_8px_rgba(45,212,191,0.65)]" />
          <span className="text-[11px] font-medium text-slate-200">{workspaceLabel}</span>
        </div>

        {/* User Badge / Profile */}
        <div className="flex items-center gap-3 border-l border-slate-700 pl-3">
          <div className="text-right hidden sm:block">
            <p className="text-xs font-semibold text-slate-100">{user?.name || 'Lead Analyst'}</p>
            <p className="text-[10px] text-slate-400">{user?.organization || 'Security Operations Center'}</p>
          </div>
          <div className="flex h-8 w-8 items-center justify-center rounded-full border border-teal-400/30 bg-teal-400/10 text-xs font-bold text-teal-200">
            {user?.name ? user.name[0].toUpperCase() : 'A'}
          </div>
          <button
            onClick={logout}
            title="Sign Out"
            className="rounded-lg p-1.5 text-slate-400 transition-colors hover:bg-red-500/10 hover:text-red-300"
          >
            <LogOut size={16} />
          </button>
        </div>
      </div>
    </header>
  );
};
