import React from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import { useAuth } from '../../context/AuthContext';
import {
  LayoutDashboard,
  MailPlus,
  Inbox,
  FileCode2,
  Globe2,
  Network,
  Briefcase,
  Share2,
  FileText,
  Settings,
  ShieldCheck,
  Film,
  Bot,
  Bell,
  BookOpen,
  Users,
  Activity
} from 'lucide-react';

interface SidebarProps {
  mobileNavOpen: boolean;
  onNavigate: () => void;
}

export const Sidebar: React.FC<SidebarProps> = ({ mobileNavOpen, onNavigate }) => {
  const { user } = useAuth();
  const location = useLocation();
  const role = user?.role?.toLowerCase() || 'user';
  const isRegularUser = role === 'user';
  const isAdmin = role === 'admin';

  const navGroups = isRegularUser
    ? [
        {
          title: 'MY EMAIL',
          items: [
            { label: 'My Dashboard', icon: LayoutDashboard, path: '/' },
            { label: 'Scan an Email', icon: MailPlus, path: '/submit' },
            { label: 'My Scan History', icon: Inbox, path: '/analyses' },
            { label: 'Security Alerts', icon: Bell, path: '/alerts' },
            { label: 'AI Assistant', icon: Bot, path: '/assistant' },
            { label: 'My Reports', icon: FileText, path: '/reports' }
          ]
        },
        {
          title: 'HELP & ACCOUNT',
          items: [
            { label: 'Email Safety Guide', icon: BookOpen, path: '/safety-guide' },
            { label: 'Product Walkthrough', icon: Film, path: '/walkthrough' },
            { label: 'Settings', icon: Settings, path: '/settings' }
          ]
        }
      ]
    : isAdmin
      ? [
          {
            title: 'SOC OPERATIONS',
            items: [
              { label: 'SOC Overview', icon: LayoutDashboard, path: '/' },
              { label: 'Threat Monitoring', icon: Bell, path: '/alerts' },
              { label: 'Email Investigations', icon: Inbox, path: '/analyses' },
              { label: 'Scan an Email', icon: MailPlus, path: '/submit' }
            ]
          },
          {
            title: 'FORENSIC OVERSIGHT',
            items: [
              { label: 'Header Forensics', icon: FileCode2, path: '/headers' },
              { label: 'URL & Domain Intelligence', icon: Globe2, path: '/intel' },
              { label: 'IP & Network Intelligence', icon: Network, path: '/network' },
              { label: 'Threat Correlation', icon: Share2, path: '/correlation' },
              { label: 'Case Oversight', icon: Briefcase, path: '/cases' },
              { label: 'AI Investigation Assistant', icon: Bot, path: '/assistant' },
              { label: 'Forensic Reports', icon: FileText, path: '/reports' }
            ]
          },
          {
            title: 'ADMINISTRATION',
            items: [
              { label: 'User Management', icon: Users, path: '/admin?tab=users' },
              { label: 'Security Audit Ledger', icon: ShieldCheck, path: '/admin?tab=audit' },
              { label: 'System Health', icon: Activity, path: '/admin?tab=health' },
              { label: 'Settings', icon: Settings, path: '/settings' }
            ]
          }
        ]
      : [
          {
            title: 'INVESTIGATIONS',
            items: [
              { label: 'Analyst Overview', icon: LayoutDashboard, path: '/' },
              { label: 'Email Investigations', icon: Inbox, path: '/analyses' },
              { label: 'Analyze an Email', icon: MailPlus, path: '/submit' },
              { label: 'Assigned Cases', icon: Briefcase, path: '/cases' }
            ]
          },
          {
            title: 'FORENSIC INTELLIGENCE',
            items: [
              { label: 'Header Forensics', icon: FileCode2, path: '/headers' },
              { label: 'URL & Domain Intelligence', icon: Globe2, path: '/intel' },
              { label: 'IP & Network Intelligence', icon: Network, path: '/network' },
              { label: 'Threat Correlation', icon: Share2, path: '/correlation' }
            ]
          },
          {
            title: 'INVESTIGATION TOOLS',
            items: [
              { label: 'AI Investigation Assistant', icon: Bot, path: '/assistant' },
              { label: 'Forensic Reports', icon: FileText, path: '/reports' },
              { label: 'Security Audit Ledger', icon: ShieldCheck, path: '/admin?tab=audit' },
              { label: 'Settings', icon: Settings, path: '/settings' }
            ]
          }
        ];

  return (
    <aside
      id="primary-navigation"
      aria-label="Primary navigation"
      className={`fixed bottom-0 left-0 top-16 z-40 flex h-[calc(100vh-4rem)] w-64 shrink-0 select-none flex-col justify-between overflow-y-auto border-r border-slate-800 bg-[#101c31] transition-transform duration-200 md:relative md:inset-auto md:z-auto md:h-auto md:w-60 md:translate-x-0 md:overflow-visible ${
        mobileNavOpen ? 'translate-x-0' : '-translate-x-full'
      }`}
    >
      <div className="py-4">
        <div className="px-5 mb-3 flex items-center justify-between">
          <p className="text-[10px] font-bold uppercase tracking-wider text-slate-500">
            {isRegularUser ? 'User Workspace' : isAdmin ? 'SOC Administration' : 'Forensic Intelligence'}
          </p>
          <span className={`text-[9px] uppercase font-bold px-1.5 py-0.5 rounded-sm ${
            isAdmin ? 'bg-purple-100 text-purple-700' : isRegularUser ? 'bg-slate-100 text-slate-600' : 'bg-blue-100 text-blue-700'
          }`}>
            {role}
          </span>
        </div>

        <nav className="space-y-4 px-3">
          {navGroups.map((group) => (
            <section key={group.title} aria-label={group.title}>
              <p className="px-3 pb-1 text-[9px] font-bold uppercase tracking-[0.14em] text-slate-500">{group.title}</p>
              <div className="space-y-0.5">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  return (
                    <NavLink
                      key={item.path}
                      to={item.path}
                      end={item.path === '/'}
                      onClick={onNavigate}
                      className={({ isActive }) =>
                        {
                          const targetSearch = item.path.split('?')[1];
                          const active = isActive && (!targetSearch || location.search === `?${targetSearch}`);
                          return `flex items-center gap-3 rounded-lg px-3 py-2 text-xs font-medium transition-colors ${
                          active
                            ? 'border border-teal-300/20 bg-teal-300/10 font-semibold text-teal-200 shadow-sm shadow-teal-950/20'
                            : 'text-slate-300 hover:bg-slate-800/80 hover:text-white'
                          }`;
                        }
                      }
                    >
                      <Icon size={16} className="shrink-0" />
                      <span>{item.label}</span>
                    </NavLink>
                  );
                })}
              </div>
            </section>
          ))}
        </nav>
      </div>

      <div className="border-t border-slate-800 bg-slate-950/20 p-4">
        <div className="space-y-1 rounded-xl border border-slate-700/80 bg-slate-800/60 p-3 shadow-sm">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-100">
            <span>Evidence Digest</span>
            <span className="text-emerald-600 font-mono text-[10px]">SHA-256</span>
          </div>
          <p className="text-[10px] leading-relaxed text-slate-400">
            Preserved email bytes can be checked against their recorded digest.
          </p>
        </div>
      </div>
    </aside>
  );
};
