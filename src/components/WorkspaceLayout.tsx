import React, { useEffect, useState } from 'react';
import { NEXA_IMAGES, NexaPage } from '../data/nexagovData';
import { NexagovLogo } from './NexagovLogo';

interface WorkspaceLayoutProps {
  currentPage: NexaPage;
  breadcrumb: string;
  subtitle: string;
  notificationMessage: string;
  showDashboardBack?: boolean;
  onNavigate: (page: NexaPage) => void;
  onShowToast: (msg: string) => void;
  onGlobalSearch: (query: string) => void;
  children: React.ReactNode;
}

const NAV_ITEMS: { page: NexaPage; label: string; icon: string }[] = [
  { page: 'website-scanner', label: 'Website Assessment', icon: 'radar' },
  { page: 'ai-intelligence', label: 'AI Intelligence', icon: 'psychology' },
  { page: 'auto-fix-studio', label: 'Auto-Fix Studio', icon: 'code' },
  { page: 'citizen-experience-lab', label: 'Citizen Experience Lab', icon: 'accessibility_new' },
  { page: 'reports-verification', label: 'Reports & Verification', icon: 'description' },
  { page: 'dashboard', label: 'Dashboard', icon: 'dashboard' },
];

export const WorkspaceLayout: React.FC<WorkspaceLayoutProps> = ({
  currentPage,
  breadcrumb,
  subtitle,
  notificationMessage,
  showDashboardBack = true,
  onNavigate,
  onShowToast,
  onGlobalSearch,
  children,
}) => {
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [searchValue, setSearchValue] = useState('');
  const [showNotifications, setShowNotifications] = useState(false);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setDrawerOpen(false);
        setShowNotifications(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  const handleNavClick = (page: NexaPage) => {
    setDrawerOpen(false);
    onNavigate(page);
  };

  const handleSearchKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter' && searchValue.trim()) {
      onGlobalSearch(searchValue.trim());
    }
  };

  return (
    <div className="min-h-screen flex nexa-canvas relative overflow-x-hidden">
      {/* Pull-Out Navigation Backdrop & Drawer */}
      {drawerOpen && (
        <div
          className="fixed inset-0 z-40 bg-[#07152F]/60 backdrop-blur-xs transition-opacity"
          onClick={() => setDrawerOpen(false)}
          aria-hidden="true"
        />
      )}

      <aside
        aria-label="Application Navigation"
        className={`fixed top-0 left-0 bottom-0 z-50 w-72 nexa-sidebar text-[#FFFFFF] p-gutter-lg border-r border-[#00D4FF]/25 transform transition-transform duration-200 ease-out ${
          drawerOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="min-h-full flex flex-col justify-between gap-gutter-lg">
          <div className="flex flex-col gap-gutter-lg">
            <div className="flex items-center justify-between pb-gutter-md border-b border-[#00D4FF]/20">
              <button
                type="button"
                onClick={() => handleNavClick('home')}
                className="flex items-center gap-gutter-sm text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#00D4FF] rounded-lg"
                title="Return to Landing Page"
              >
                <div className="p-1.5 rounded-xl bg-[#087BFF]/15 border border-[#00D4FF]/40 shadow-[0_0_18px_rgba(0,212,255,0.35)]">
                  <NexagovLogo idSuffix={`drawer-${currentPage}`} className="w-8 h-8 shrink-0" />
                </div>
                <div className="flex flex-col">
                  <span className="font-headline text-title-lg text-[#FFFFFF] leading-none tracking-tight">
                    NEXAGOV
                  </span>
                  <span className="font-body text-body-sm text-[#00D4FF]">
                    Governance Intelligence
                  </span>
                </div>
              </button>
              <button
                type="button"
                onClick={() => setDrawerOpen(false)}
                aria-label="Close navigation"
                className="w-8 h-8 rounded-full flex items-center justify-center text-[#EAF3FF] hover:bg-[#0B2D65] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#00D4FF]"
              >
                <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                  close
                </span>
              </button>
            </div>

            <nav aria-label="Application navigation" className="flex flex-col gap-gutter-xs">
              {NAV_ITEMS.map((item) => {
                const isActive = item.page === currentPage;
                return (
                  <button
                    key={item.page}
                    type="button"
                    onClick={() => handleNavClick(item.page)}
                    className={
                      isActive
                        ? 'nexa-nav-active flex items-center gap-gutter-sm px-gutter-md py-2.5 rounded-md text-[#FFFFFF] font-label text-label-lg text-left whitespace-nowrap shrink-0'
                        : 'flex items-center gap-gutter-sm px-gutter-md py-2.5 rounded-md text-[#EAF3FF]/85 hover:bg-[#087BFF]/20 hover:text-[#FFFFFF] font-label text-label-lg transition-colors duration-150 text-left whitespace-nowrap shrink-0'
                    }
                  >
                    <span
                      className={`material-symbols-outlined text-title-md ${
                        isActive ? 'text-[#00D4FF]' : 'text-[#FFFFFF]'
                      }`}
                      aria-hidden="true"
                    >
                      {item.icon}
                    </span>
                    <span>{item.label}</span>
                  </button>
                );
              })}

              <div className="border-t border-[#00D4FF]/20 my-gutter-sm" />

              <button
                type="button"
                onClick={() => {
                  setDrawerOpen(false);
                  onShowToast('System settings are configured for GIGW 3.0 & WCAG 2.1 AA.');
                }}
                className="flex items-center gap-gutter-sm px-gutter-md py-2.5 rounded-md text-[#EAF3FF]/85 hover:bg-[#087BFF]/20 hover:text-[#FFFFFF] font-label text-label-lg transition-colors duration-150 text-left"
              >
                <span className="material-symbols-outlined text-title-md text-[#FFFFFF]" aria-hidden="true">
                  settings
                </span>
                <span>Settings</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setDrawerOpen(false);
                  onShowToast('NIC & GIGW Compliance Helpdesk is available 24/7.');
                }}
                className="flex items-center gap-gutter-sm px-gutter-md py-2.5 rounded-md text-[#EAF3FF]/85 hover:bg-[#087BFF]/20 hover:text-[#FFFFFF] font-label text-label-lg transition-colors duration-150 text-left"
              >
                <span className="material-symbols-outlined text-title-md text-[#FFFFFF]" aria-hidden="true">
                  help
                </span>
                <span>Help &amp; Support</span>
              </button>
            </nav>
          </div>

          <footer className="pt-gutter-md border-t border-[#00D4FF]/20 flex items-center gap-gutter-sm">
            <span className="material-symbols-outlined text-[#00D4FF] text-title-md" aria-hidden="true">
              account_balance
            </span>
            <span className="font-body text-body-sm text-[#EAF3FF]/90">
              Powered by GIGW Standards
            </span>
          </footer>
        </div>
      </aside>

      {/* Left-Edge Pull Handle for Side Panel */}
      <button
        type="button"
        onClick={() => setDrawerOpen(true)}
        aria-label="Pull out navigation panel"
        className="fixed left-0 top-1/2 -translate-y-1/2 z-30 flex items-center justify-center w-6 h-16 rounded-r-xl nexa-sidebar border border-l-0 border-[#00D4FF]/45 text-[#00D4FF] shadow-[4px_0_20px_rgba(0,212,255,0.28)] hover:w-7 transition-all"
      >
        <span className="material-symbols-outlined text-title-md" aria-hidden="true">
          chevron_right
        </span>
      </button>

      {/* Main Column */}
      <div className="flex-1 flex flex-col min-w-0 relative">
        {/* Top-Right Blue-Violet Light-Wave Background Artwork */}
        <div
          className="pointer-events-none absolute top-0 right-0 w-full h-[400px] overflow-hidden z-0"
          aria-hidden="true"
        >
          <div
            className="absolute inset-0"
            style={{
              backgroundImage: `url('${NEXA_IMAGES.neonRibbons}')`,
              backgroundSize: 'cover',
              backgroundPosition: 'right center',
              backgroundRepeat: 'no-repeat',
              WebkitMaskImage:
                'radial-gradient(ellipse 72% 94% at 88% 18%, rgba(0,0,0,1) 28%, rgba(0,0,0,0.82) 50%, rgba(0,0,0,0.18) 72%, rgba(0,0,0,0) 94%)',
              maskImage:
                'radial-gradient(ellipse 72% 94% at 88% 18%, rgba(0,0,0,1) 28%, rgba(0,0,0,0.82) 50%, rgba(0,0,0,0.18) 72%, rgba(0,0,0,0) 94%)',
            }}
          />
        </div>

        {/* Premium Translucent Navy Top Navigation */}
        <header className="relative z-20 nexa-topbar px-page-margin py-gutter-md flex items-center justify-between gap-gutter-md">
          <div className="flex items-center gap-gutter-md min-w-0">
            <button
              type="button"
              onClick={() => setDrawerOpen(true)}
              aria-label="Open navigation panel"
              className="inline-flex items-center justify-center w-10 h-10 rounded-full bg-[#0B2D65] border border-[#00D4FF]/40 text-[#FFFFFF] hover:shadow-[0_0_16px_rgba(0,212,255,0.45)] transition-shadow shrink-0"
            >
              <span className="material-symbols-outlined text-title-lg" aria-hidden="true">
                menu
              </span>
            </button>
            <div className="flex flex-col min-w-0">
              <span className="font-label text-label-sm text-[#00D4FF] truncate">{breadcrumb}</span>
              <span className="font-headline text-title-md text-[#FFFFFF] truncate">{subtitle}</span>
            </div>
          </div>

          <div className="flex items-center gap-gutter-md shrink-0">
            <label className="hidden md:flex relative w-72 items-center">
              <span
                className="material-symbols-outlined text-[#00D4FF] absolute left-3.5 text-title-md"
                aria-hidden="true"
              >
                search
              </span>
              <input
                type="search"
                value={searchValue}
                onChange={(e) => setSearchValue(e.target.value)}
                onKeyDown={handleSearchKeyDown}
                placeholder="Search portals, reports, guidelines..."
                className="w-full rounded-full border border-[#087BFF]/45 bg-[#07152F]/75 pl-10 pr-gutter-md py-2 font-body text-body-md text-[#FFFFFF] placeholder:text-[#EAF3FF]/60 focus:border-[#00D4FF] focus:outline-none focus:ring-2 focus:ring-[#00D4FF]/50 shadow-[0_0_14px_rgba(8,123,255,0.2)]"
              />
            </label>

            {showDashboardBack && (
              <button
                type="button"
                onClick={() => onNavigate('dashboard')}
                className="hidden sm:inline-flex items-center gap-1.5 px-gutter-md py-1.5 rounded-full bg-[#0B2D65]/90 border border-[#00D4FF]/40 text-[#EAF3FF] hover:text-[#FFFFFF] hover:shadow-[0_0_16px_rgba(0,212,255,0.45)] font-label text-label-sm transition-all whitespace-nowrap shrink-0"
              >
                <span className="material-symbols-outlined text-title-sm" aria-hidden="true">
                  arrow_back
                </span>
                <span>Dashboard</span>
              </button>
            )}

            <div className="relative">
              <button
                type="button"
                aria-label="Notifications"
                onClick={() => {
                  setShowNotifications((prev) => !prev);
                  onShowToast(notificationMessage);
                }}
                className="relative inline-flex items-center justify-center w-10 h-10 rounded-full bg-[#0B2D65]/90 border border-[#00D4FF]/40 text-[#FFFFFF] hover:shadow-[0_0_16px_rgba(0,212,255,0.45)]"
              >
                <span className="material-symbols-outlined text-title-lg" aria-hidden="true">
                  notifications
                </span>
                <span className="absolute top-2 right-2.5 w-2 h-2 rounded-full bg-[#00D4FF] shadow-[0_0_8px_#00D4FF]" />
              </button>

              {showNotifications && (
                <div className="absolute right-0 mt-2 w-72 rounded-xl nexa-navy-panel p-gutter-md text-[#FFFFFF] z-40 shadow-2xl">
                  <div className="flex items-center justify-between pb-2 border-b border-[#00D4FF]/20">
                    <span className="font-label text-label-md text-[#00D4FF]">
                      Compliance Alerts
                    </span>
                    <button
                      type="button"
                      onClick={() => setShowNotifications(false)}
                      className="text-body-sm text-[#EAF3FF]/75 hover:text-[#FFFFFF]"
                    >
                      Dismiss
                    </button>
                  </div>
                  <p className="pt-2 font-body text-body-sm text-[#EAF3FF]">
                    {notificationMessage}
                  </p>
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={() => onNavigate('reports-verification')}
              className="flex items-center gap-gutter-sm px-gutter-md py-1.5 rounded-full bg-[#0B2D65]/90 border border-[#00D4FF]/40 shadow-[0_0_16px_rgba(8,123,255,0.25)] hover:border-[#00D4FF]/70 transition-colors shrink-0"
            >
              <div className="w-7 h-7 rounded-full nexa-btn-glow text-[#FFFFFF] flex items-center justify-center font-label text-label-sm">
                <span>A</span>
              </div>
              <span className="font-label text-label-md text-[#FFFFFF] whitespace-nowrap">
                Admin
              </span>
            </button>
          </div>
        </header>

        {/* Main Content */}
        <main className="relative z-10 flex-1 px-page-margin py-gutter-lg flex flex-col gap-gutter-md max-w-6xl mx-auto w-full">
          {children}
        </main>
      </div>
    </div>
  );
};
