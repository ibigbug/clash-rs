import { NavLink, Outlet } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { getVersion } from '../lib/api';
import {
  LayoutDashboard, Activity, Filter, Terminal,
  Server, SlidersHorizontal, GitBranch, Shield, Sparkles,
} from 'lucide-react';
import logoUrl from '../assets/logo.png';
import { ThemeToggle } from './ThemeToggle';
import { LanguageToggle } from './LanguageToggle';
import { useI18n, type MessageKey } from '../i18n';

const navItems: { to: string; label: MessageKey; icon: typeof LayoutDashboard; end?: boolean }[] = [
  { to: '/', label: 'layout.navOverview', icon: LayoutDashboard, end: true },
  { to: '/flows', label: 'layout.navFlows', icon: GitBranch },
  { to: '/connections', label: 'layout.navConnections', icon: Activity },
  { to: '/proxies', label: 'layout.navProxies', icon: Shield },
  { to: '/rules', label: 'layout.navRules', icon: Filter },
  { to: '/dns', label: 'layout.navDns', icon: Server },
  { to: '/logs', label: 'layout.navLogs', icon: Terminal },
  { to: '/settings', label: 'layout.navSettings', icon: SlidersHorizontal },
];

export function Layout() {
  const { t } = useI18n();
  const { data: version, error } = useQuery({
    queryKey: ['version'],
    queryFn: getVersion,
    refetchInterval: 10000,
    retry: 0,
  });
  const isConnected = !!version && !error;

  return (
    <div className="flex flex-col h-screen overflow-hidden">
      {/* Top nav bar — Apple liquid glass */}
      <header className="liquid-glass flex-shrink-0 sticky top-0 z-50" style={{ height: 52 }}>
        {/* Inner content constrained to same max-width as pages */}
        <div className="h-full max-w-7xl mx-auto px-4 flex items-center gap-3">
          {/* Logo — real clash-rs icon from public/favicon.svg */}
          <div className="flex items-center gap-2 flex-shrink-0">
            <img src={logoUrl} alt="clash-rs" className="w-7 h-7 rounded-lg" />
            <span className="font-semibold text-[15px] hidden sm:inline" style={{ color: 'var(--color-text-primary)' }}>
              clash-rs
            </span>
          </div>

          {/* Nav */}
          <nav className="flex items-center gap-0.5 flex-1 overflow-x-auto">
            {navItems.map(({ to, label: labelKey, icon: Icon, end }) => {
              const label = t(labelKey);
              return (
                <NavLink
                  key={to}
                  to={to}
                  end={end}
                  aria-label={label}
                  title={label}
                  className={({ isActive }) =>
                    `flex items-center gap-1.5 px-3 py-1.5 rounded-full text-[13px] font-medium whitespace-nowrap transition-all flex-shrink-0 ${
                      isActive
                        ? 'nav-pill-glass text-[#0071e3]'
                        : 'nav-inactive'
                    }`
                  }
                >
                  <Icon size={14} />
                  <span className="hidden sm:inline">{label}</span>
                </NavLink>
              );
            })}
          </nav>

          <NavLink
            to="/chat"
            aria-label={t('layout.navChat')}
            title={t('layout.navChat')}
            className={({ isActive }) =>
              `assistant-pill flex items-center gap-1.5 px-3 py-1.5 rounded-full text-[13px] font-semibold whitespace-nowrap flex-shrink-0 text-white ${isActive ? 'is-active' : ''}`
            }
          >
            <Sparkles size={14} />
            <span>{t('layout.navChat')}</span>
          </NavLink>

          <LanguageToggle />
          <ThemeToggle />

          {/* Connection status */}
          <div className="flex items-center gap-2 flex-shrink-0">
            <div className="relative w-2 h-2 flex-shrink-0">
              <div className={`w-2 h-2 rounded-full ${isConnected ? 'bg-[#34c759]' : 'bg-[#ff3b30]'}`} />
              {isConnected && (
                <div
                  className="absolute inset-0 w-2 h-2 rounded-full bg-[#34c759] animate-ping"
                  style={{ opacity: 0.6 }}
                />
              )}
            </div>
            <span className="text-[13px] font-medium hidden sm:inline" style={{ color: 'var(--color-text-secondary)' }}>
              {isConnected ? `v${version?.version}` : t('layout.offline')}
            </span>
          </div>
        </div>
      </header>

      {/* Page content — centred, max-width capped */}
      <main className="flex-1 overflow-auto">
        <div className="max-w-7xl mx-auto">
          <Outlet />
        </div>
      </main>
    </div>
  );
}
