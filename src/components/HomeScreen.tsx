import React, { useEffect, useState } from 'react';
import { NEXA_IMAGES, NexaPage } from '../data/nexagovData';
import { NexagovLogo } from './NexagovLogo';

interface HomeScreenProps {
  onNavigate: (page: NexaPage) => void;
}

export const HomeScreen: React.FC<HomeScreenProps> = ({ onNavigate }) => {
  const [introState, setIntroState] = useState<{
    active: boolean;
    target: NexaPage;
    label: string;
  }>({ active: false, target: 'dashboard', label: 'Enter Dashboard' });

  useEffect(() => {
    if (!introState.active) return;
    const timer = window.setTimeout(() => {
      setIntroState((prev) => ({ ...prev, active: false }));
      onNavigate(introState.target);
    }, 1450);
    return () => window.clearTimeout(timer);
  }, [introState.active, introState.target, onNavigate]);

  const launchIntro = (target: NexaPage, label: string) => {
    setIntroState({ active: true, target, label });
  };

  const skipIntro = () => {
    const target = introState.target;
    setIntroState((prev) => ({ ...prev, active: false }));
    onNavigate(target);
  };

  const scrollToSection = (id: string) => {
    const el = document.getElementById(id);
    if (el) {
      el.scrollIntoView({ behavior: 'smooth' });
    }
  };

  return (
    <div className="min-h-screen flex flex-col bg-sidebar-bg text-on-sidebar">
      {/* First Viewport: Faithful 1:1 Hero Section + Header + Footer Strip */}
      <div className="min-h-screen flex flex-col justify-between bg-sidebar-bg">
        {/* Top Navigation + Hero Section */}
        <div className="relative overflow-hidden bg-sidebar-bg text-on-sidebar flex-1 flex flex-col justify-between">
          {/* Background Parliament Image */}
          <div className="absolute inset-0 bg-gradient-to-br from-[#07152F] via-[#0B2D65] to-[#16245E]">
            <img
              src={NEXA_IMAGES.heroParliament}
              alt="Indian Parliament House with national flag"
              referrerPolicy="no-referrer"
              className="w-full h-full object-cover object-right opacity-85"
            />
            <div className="absolute inset-0 bg-gradient-to-r from-sidebar-bg via-sidebar-bg/90 to-transparent" />
          </div>

          {/* Top Header Bar */}
          <header className="relative z-20 w-full max-w-7xl mx-auto px-page-margin pt-gutter-lg pb-gutter-md">
            <div className="flex items-center justify-between gap-gutter-md rounded-full bg-light-surface-container-lowest/95 backdrop-blur-md px-gutter-lg py-3 border border-light-outline-variant shadow-sm">
              {/* Brand Mark (original N logo only) */}
              <button
                type="button"
                onClick={() => scrollToSection('home')}
                aria-label="NEXAGOV Home"
                className="flex items-center shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary rounded-full"
              >
                <NexagovLogo idSuffix="home-nav" className="w-9 h-9" />
              </button>

              {/* Center Navigation Links */}
              <nav aria-label="Primary navigation" className="hidden md:flex items-center gap-gutter-sm">
                <button
                  type="button"
                  onClick={() => scrollToSection('home')}
                  className="inline-flex items-center gap-gutter-xs px-gutter-md py-2 rounded-full bg-light-primary text-light-on-primary font-label text-label-md whitespace-nowrap shrink-0"
                >
                  <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                    home
                  </span>
                  <span>Home</span>
                </button>
                <button
                  type="button"
                  onClick={() => scrollToSection('about')}
                  className="px-gutter-md py-2 rounded-full text-light-on-surface-variant hover:text-light-primary font-label text-label-md transition-colors duration-150 whitespace-nowrap shrink-0"
                >
                  About
                </button>
                <button
                  type="button"
                  onClick={() => scrollToSection('features')}
                  className="px-gutter-md py-2 rounded-full text-light-on-surface-variant hover:text-light-primary font-label text-label-md transition-colors duration-150 whitespace-nowrap shrink-0"
                >
                  Features
                </button>
                <button
                  type="button"
                  onClick={() => scrollToSection('impact')}
                  className="px-gutter-md py-2 rounded-full text-light-on-surface-variant hover:text-light-primary font-label text-label-md transition-colors duration-150 whitespace-nowrap shrink-0"
                >
                  Impact
                </button>
                <button
                  type="button"
                  onClick={() => scrollToSection('contact')}
                  className="px-gutter-md py-2 rounded-full text-light-on-surface-variant hover:text-light-primary font-label text-label-md transition-colors duration-150 whitespace-nowrap shrink-0"
                >
                  Contact
                </button>
              </nav>

              {/* Get Started CTA */}
              <button
                type="button"
                onClick={() => launchIntro('dashboard', 'Enter Dashboard')}
                className="inline-flex items-center justify-center gap-gutter-sm px-gutter-lg py-2.5 rounded-full bg-light-primary text-light-on-primary font-label text-label-lg hover:bg-light-primary-container focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-cyan transition-colors duration-150 whitespace-nowrap shrink-0"
              >
                <span>Get Started</span>
                <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                  arrow_forward
                </span>
              </button>
            </div>
          </header>

          {/* Hero Content */}
          <main id="home" className="relative z-10 w-full max-w-7xl mx-auto px-page-margin py-section my-auto">
            <div className="max-w-2xl flex flex-col items-start gap-gutter-lg">
              <div className="inline-flex items-center gap-gutter-sm px-gutter-md py-1.5 rounded-full bg-sidebar-surface/90 border border-on-sidebar-muted/30">
                <span
                  className="material-symbols-outlined text-accent-cyan text-title-md"
                  aria-hidden="true"
                >
                  verified_user
                </span>
                <span className="font-label text-label-md text-on-sidebar">
                  GIGW Compliance Platform
                </span>
              </div>

              <h1 className="font-display text-[44px] sm:text-display-xl text-on-sidebar text-balance tracking-tight">
                NEXA<span className="text-accent-cyan">GOV</span>
              </h1>

              <p className="font-body text-body-lg text-on-sidebar-muted text-pretty max-w-prose">
                Scan, analyze and improve your government website for better accessibility,
                compliance and citizen experience.
              </p>

              <div className="flex flex-wrap items-center gap-gutter-lg pt-gutter-sm">
                <button
                  type="button"
                  onClick={() => launchIntro('website-scanner', 'Enter Website Assessment')}
                  className="inline-flex items-center justify-center gap-gutter-sm px-gutter-xl py-3.5 rounded-full bg-light-primary-container text-light-on-primary-container font-label text-label-lg hover:bg-light-primary border border-accent-cyan/40 shadow-lg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-cyan transition-colors duration-150 whitespace-nowrap shrink-0"
                >
                  <span className="material-symbols-outlined text-title-lg" aria-hidden="true">
                    play_circle
                  </span>
                  <span>Start Assessment</span>
                  <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                    arrow_forward
                  </span>
                </button>
              </div>
            </div>
          </main>
        </div>

        {/* Footer Strip */}
        <footer
          id="contact"
          className="bg-sidebar-bg text-on-sidebar-muted py-gutter-md border-t border-sidebar-surface"
        >
          <div className="max-w-7xl mx-auto px-page-margin flex flex-wrap items-center justify-between gap-gutter-md">
            <span className="font-body text-body-sm">NEXAGOV Digital Governance Intelligence</span>
            <span className="font-body text-body-sm">GIGW 3.0 &amp; WCAG 2.1 AA Ready</span>
          </div>
        </footer>
      </div>

      {/* Below-the-fold Anchor Sections so Home Navigation Links Scroll Cleanly */}
      <section id="about" className="nexa-canvas text-[#07152F] py-section border-t border-[#087BFF]/20">
        <div className="max-w-7xl mx-auto px-page-margin flex flex-col gap-gutter-xl">
          <div className="max-w-3xl flex flex-col gap-gutter-sm">
            <span className="font-label text-label-md text-[#002E92]">
              About NEXAGOV
            </span>
            <h2 className="font-display text-headline-lg text-[#07152F] text-balance">
              Unified Governance Auditing for Public Digital Infrastructure
            </h2>
            <p className="font-body text-body-lg text-[#0B2D65]">
              Built around Guidelines for Indian Government Websites (GIGW 3.0) and WCAG 2.1 AA,
              NEXAGOV helps ministries and state departments inspect accessibility, multilingual
              support, security headers, and real-world citizen usability from one workspace.
            </p>
          </div>

          <div id="features" className="grid grid-cols-1 md:grid-cols-3 gap-gutter-md">
            <button
              type="button"
              onClick={() => onNavigate('website-scanner')}
              className="nexa-glass-card rounded-xl p-gutter-lg text-left flex flex-col gap-gutter-sm"
            >
              <span className="w-11 h-11 rounded-full nexa-icon-glow text-[#002E92] flex items-center justify-center">
                <span className="material-symbols-outlined text-title-lg" aria-hidden="true">
                  radar
                </span>
              </span>
              <h3 className="font-headline text-title-lg text-[#07152F]">Website Assessment</h3>
              <p className="font-body text-body-md text-[#0B2D65]">
                Automated 5-engine diagnostics across GIGW 3.0 clauses, WCAG 2.1 AA contrast,
                responsive viewports, and security headers.
              </p>
            </button>

            <button
              type="button"
              onClick={() => onNavigate('ai-intelligence')}
              className="nexa-glass-card rounded-xl p-gutter-lg text-left flex flex-col gap-gutter-sm"
            >
              <span className="w-11 h-11 rounded-full nexa-icon-glow text-[#002E92] flex items-center justify-center">
                <span className="material-symbols-outlined text-title-lg" aria-hidden="true">
                  psychology
                </span>
              </span>
              <h3 className="font-headline text-title-lg text-[#07152F]">
                AI Intelligence &amp; Auto-Fix
              </h3>
              <p className="font-body text-body-md text-[#0B2D65]">
                Prioritizes violations by citizen impact and generates verified HTML5 diffs ready
                for one-click remediation.
              </p>
            </button>

            <button
              type="button"
              onClick={() => onNavigate('citizen-experience-lab')}
              className="nexa-glass-card rounded-xl p-gutter-lg text-left flex flex-col gap-gutter-sm"
            >
              <span className="w-11 h-11 rounded-full nexa-icon-glow text-[#002E92] flex items-center justify-center">
                <span className="material-symbols-outlined text-title-lg" aria-hidden="true">
                  accessibility_new
                </span>
              </span>
              <h3 className="font-headline text-title-lg text-[#07152F]">
                Citizen Experience Lab
              </h3>
              <p className="font-body text-body-md text-[#0B2D65]">
                Simulate low vision, color blindness, keyboard navigation, screen readers, 390px
                mobile, and rural 3G connectivity.
              </p>
            </button>
          </div>

          <div
            id="impact"
            className="nexa-navy-panel rounded-xl p-gutter-lg grid grid-cols-1 md:grid-cols-4 gap-gutter-md text-[#FFFFFF] items-center"
          >
            <div className="md:col-span-2 flex flex-col gap-gutter-xs">
              <span className="font-label text-label-md text-[#00D4FF]">National Impact</span>
              <h3 className="font-headline text-headline-md text-[#FFFFFF]">
                Measurable Citizen Accessibility Gains
              </h3>
              <p className="font-body text-body-md text-[#EAF3FF]/90">
                Track compliance progression across 22 scheduled Indian languages and export
                verifiable audit certificates.
              </p>
            </div>
            <div className="flex flex-col gap-1">
              <span className="font-headline text-display-md text-[#00D4FF] tabular-nums">
                92.4%
              </span>
              <span className="font-body text-body-sm text-[#EAF3FF]">
                Average GIGW 3.0 Portal Score
              </span>
            </div>
            <div className="flex flex-col items-start md:items-end justify-center">
              <button
                type="button"
                onClick={() => launchIntro('dashboard', 'Enter Dashboard')}
                className="inline-flex items-center gap-gutter-sm px-gutter-lg py-3 rounded-full nexa-btn-glow text-[#FFFFFF] font-label text-label-md whitespace-nowrap"
              >
                <span>Open Governance Dashboard</span>
                <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                  arrow_forward
                </span>
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Netflix-style Launch Intro Overlay */}
      {introState.active && (
        <div
          className="fixed inset-0 z-50 bg-light-inverse-surface flex flex-col items-center justify-center gap-gutter-lg px-gutter-lg"
          role="dialog"
          aria-modal="true"
          aria-label="Launching NEXAGOV"
        >
          <div className="animate-netflix-logo flex flex-col items-center gap-gutter-md">
            <div className="w-24 h-24 rounded-xl bg-light-primary flex items-center justify-center shadow-2xl border border-accent-cyan/40">
              <svg viewBox="0 0 36 36" className="w-16 h-16" fill="none" aria-hidden="true">
                <path d="M7 28V8L16.5 22.5V8H21V28L11.5 13.5V28H7Z" fill="#FFFFFF" />
                <path d="M21 8L29 20V28H24.5V19L21 13.5V8Z" fill="#00B4D8" />
              </svg>
            </div>
            <div className="animate-netflix-text flex flex-col items-center gap-gutter-xs">
              <span className="font-display text-display-lg text-light-inverse-on-surface tracking-widest">
                NEXAGOV
              </span>
              <span className="font-label text-label-lg text-accent-cyan">
                DIGITAL GOVERNANCE INTELLIGENCE
              </span>
            </div>
          </div>

          <button
            type="button"
            onClick={skipIntro}
            className="mt-gutter-md inline-flex items-center gap-gutter-sm px-gutter-lg py-2.5 rounded-full bg-sidebar-surface text-on-sidebar font-label text-label-md hover:bg-light-primary transition-colors duration-150"
          >
            <span>{introState.label}</span>
            <span className="material-symbols-outlined text-title-md" aria-hidden="true">
              arrow_forward
            </span>
          </button>
        </div>
      )}
    </div>
  );
};
