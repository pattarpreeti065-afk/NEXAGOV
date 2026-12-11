import React, { useEffect, useState } from 'react';
import {
  NEXA_IMAGES,
  NexaPage,
  ScanRecord,
} from '../data/nexagovData';
import { WorkspaceLayout } from './WorkspaceLayout';

interface BackendRecentScan {
  scan_id: string;
  target_url: string;
  source_type: string;
  automated_score: number | null;
  checks_passed_count: number;
  checks_failed_count: number;
  checks_manual_required_count: number;
  created_at: string;
}

interface BackendChapterStat {
  label: string;
  passed: number;
  failed: number;
  manual: number;
}

interface BackendLanguageCheck {
  clause_code: string;
  title: string;
  outcome: string;
  evidence?: string | null;
}

interface BackendDashboardOverview {
  assessments_count: number;
  websites_scanned_count?: number;
  total_runs_count: number;
  average_automated_score: number | null;
  total_passed_checks: number;
  total_failed_checks: number;
  critical_findings_count?: number;
  high_findings_count?: number;
  total_manual_required: number;
  verifications_count: number;
  verified_resolved_count?: number;
  approved_patches_count?: number;
  ai_analyses_count?: number;
  chapter_breakdown?: BackendChapterStat[];
  language_checks?: BackendLanguageCheck[];
  latest_verification: {
    verification_id: string;
    certificate_id: string;
    verification_status: string;
    before_automated_score: number | null;
    after_automated_score: number | null;
    resolved_count: number;
    still_failing_count: number;
    regressions_count: number;
  } | null;
  recent_scans: BackendRecentScan[];
  certification_disclaimer: string;
}

interface DashboardScreenProps {
  overallScore: number;
  websitesScannedCount: number;
  passedChecksCount: number;
  issuesDetectedCount: number;
  recentScans: ScanRecord[];
  onNavigate: (page: NexaPage) => void;
  onSelectPortalToScan: (url: string, scanId?: string) => void;
  onShowToast: (msg: string) => void;
  onGlobalSearch: (query: string) => void;
}

const CHART_X_POSITIONS = [50, 240, 410, 555];

function statusLabelFromVerification(status?: string | null): string {
  switch (status) {
    case 'regressions_detected':
      return 'Regressions Detected';
    case 'partial_remediation':
      return 'Partial Remediation';
    case 'unresolved':
      return 'Failures Remaining';
    case 'manual_verification_pending':
      return 'Manual Review Pending';
    case 'all_automated_resolved':
      return 'Automated Checks Resolved';
    default:
      return 'GIGW 3.0 Audit Scope';
  }
}

export const DashboardScreen: React.FC<DashboardScreenProps> = ({
  onNavigate,
  onSelectPortalToScan,
  onShowToast,
  onGlobalSearch,
}) => {
  const [overview, setOverview] = useState<BackendDashboardOverview | null>(null);
  const [hoveredWeek, setHoveredWeek] = useState<number>(0);
  const [loading, setLoading] = useState<boolean>(true);
  const [backendError, setBackendError] = useState<string>('');

  useEffect(() => {
    let cancelled = false;
    const loadOverview = async () => {
      setLoading(true);
      setBackendError('');
      try {
        const API_BASE_URL = 'https://nexagov-1.vercel.app';

const res = await fetch(
  'https://nexagov-1.vercel.app/api/v1/dashboard/overview'
);
        if (!res.ok) {
          if (!cancelled) {
            setBackendError('Unable to retrieve dashboard telemetry from FastAPI backend.');
          }
          return;
        }
        const data = (await res.json()) as BackendDashboardOverview;
        if (!cancelled) {
          setOverview(data);
          const count = Math.min(4, data.recent_scans.length);
          if (count > 0) {
            setHoveredWeek(count - 1);
          }
        }
      } catch {
        if (!cancelled) {
          setBackendError('FastAPI compliance backend is unreachable on /api/v1/dashboard/overview.');
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    };
    void loadOverview();
    return () => {
      cancelled = true;
    };
  }, []);

  const effectiveScore = overview?.average_automated_score ?? 0;
  const effectiveScanned = overview?.assessments_count ?? 0;
  const effectivePassed = overview?.total_passed_checks ?? 0;
  const effectiveFailed = overview?.total_failed_checks ?? 0;
  const latestVerification = overview?.latest_verification ?? null;

  const totalAutoOutcomes = effectivePassed + effectiveFailed;
  const passRatePct =
    totalAutoOutcomes > 0 ? ((effectivePassed / totalAutoOutcomes) * 100).toFixed(1) : '0.0';

  // Plot up to 4 most recent persisted scans chronologically on the SVG chart
  const chartScans = overview ? [...overview.recent_scans].slice(0, 4).reverse() : [];
  const chartPoints =
    chartScans.length > 0
      ? chartScans.map((scan, idx) => {
          const score = scan.automated_score ?? 0;
          const x =
            chartScans.length === 1
              ? 300
              : CHART_X_POSITIONS[
                  Math.round((idx / (chartScans.length - 1)) * (CHART_X_POSITIONS.length - 1))
                ];
          const y = Math.round(115 - (Math.min(100, Math.max(0, score)) / 100) * 95);
          let host = scan.target_url;
          try {
            host = new URL(scan.target_url).hostname;
          } catch {
            // keep string
          }
          return {
            label: host,
            x,
            y,
            score: `${score.toFixed(1)}%`,
          };
        })
      : [{ label: 'No scans yet', x: 300, y: 110, score: '0.0%' }];

  const safeHoverIdx = Math.min(hoveredWeek, chartPoints.length - 1);
  const activePoint = chartPoints[safeHoverIdx] ?? chartPoints[0];

  const linePath =
    chartPoints.length > 1
      ? chartPoints.map((pt, i) => `${i === 0 ? 'M' : 'L'}${pt.x},${pt.y}`).join(' ')
      : `M50,${activePoint.y} L555,${activePoint.y}`;
  const areaPath =
    chartPoints.length > 1
      ? `${linePath} L${chartPoints[chartPoints.length - 1].x},120 L${chartPoints[0].x},120 Z`
      : `M50,${activePoint.y} L555,${activePoint.y} L555,120 L50,120 Z`;

  return (
    <WorkspaceLayout
      currentPage="dashboard"
      breadcrumb="NEXAGOV / Dashboard"
      subtitle="Governance Overview"
      notificationMessage={
        latestVerification
          ? `Latest verification: ${statusLabelFromVerification(
              latestVerification.verification_status
            )} (${latestVerification.certificate_id})`
          : `${effectiveScanned} GIGW assessment(s) persisted in database.`
      }
      showDashboardBack={false}
      onNavigate={onNavigate}
      onShowToast={onShowToast}
      onGlobalSearch={onGlobalSearch}
    >
      {/* Deep Navy Illuminated Hero Banner + Light-Wave & Parliament Diagram */}
      <section className="nexa-navy-panel rounded-xl p-gutter-lg grid grid-cols-1 lg:grid-cols-12 items-center gap-gutter-lg relative overflow-hidden">
        <div
          className="pointer-events-none absolute inset-0 z-0"
          style={{
            backgroundImage: `linear-gradient(90deg, rgba(7,21,47,0.72) 0%, rgba(7,21,47,0.28) 46%, rgba(7,21,47,0) 76%), url('${NEXA_IMAGES.bannerScanner}')`,
            backgroundSize: 'cover',
            backgroundPosition: 'right center',
            backgroundRepeat: 'no-repeat',
          }}
          aria-hidden="true"
        />
        <div className="lg:col-span-8 flex flex-col items-start gap-gutter-sm relative z-10">
          <span className="px-gutter-md py-1 rounded-full bg-[#087BFF]/25 border border-[#00D4FF]/50 text-[#00D4FF] font-label text-label-md">
            AI-Powered Digital Governance
          </span>
          <h1 className="font-display text-display-md text-[#FFFFFF]">Dashboard</h1>
          <p className="font-body text-body-lg text-[#EAF3FF]/95 text-pretty">
            Monitor GIGW 3.0 automated assessment scope, manual review boundaries, and verified
            remediation outcomes across government portals.
          </p>
          <button
            type="button"
            onClick={() => onNavigate('website-scanner')}
            className="mt-gutter-xs inline-flex items-center gap-gutter-sm px-gutter-lg py-3 rounded-full bg-light-primary nexa-btn-glow text-[#FFFFFF] font-label text-label-lg transition-all duration-150 whitespace-nowrap"
          >
            <span>Quick Start Assessment</span>
            <span className="material-symbols-outlined text-title-md" aria-hidden="true">
              arrow_forward
            </span>
          </button>
        </div>

        <div className="lg:col-span-4 flex items-start justify-end self-start relative z-10 min-h-[150px]">
          <button
            type="button"
            onClick={() => onNavigate('reports-verification')}
            className="flex items-center gap-gutter-xs px-gutter-md py-1.5 rounded-full bg-[#07152F]/90 border border-[#00D4FF]/60 shadow-[0_0_16px_rgba(0,212,255,0.45)] cursor-pointer"
          >
            <span className="material-symbols-outlined text-[#00D4FF] text-title-md" aria-hidden="true">
              fact_check
            </span>
            <span className="font-label text-label-sm text-[#FFFFFF] whitespace-nowrap">
              {statusLabelFromVerification(latestVerification?.verification_status)}
            </span>
          </button>
        </div>
      </section>

      {backendError && (
        <div className="nexa-glass-card rounded-xl px-gutter-md py-3 bg-light-error-container border border-light-error/45 text-light-on-error-container font-body text-body-sm">
          {backendError}
        </div>
      )}

      {/* 4 Glassmorphic Glowing Metric Cards */}
      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-gutter-md">
        <button
          type="button"
          onClick={() => onNavigate('reports-verification')}
          className="text-left nexa-glass-card rounded-xl p-gutter-md flex items-center gap-gutter-md cursor-pointer"
        >
          <div className="w-12 h-12 rounded-full nexa-icon-glow text-[#002E92] flex items-center justify-center shrink-0">
            <span className="material-symbols-outlined text-title-lg" aria-hidden="true">
              analytics
            </span>
          </div>
          <div className="flex flex-col">
            <span className="font-label text-label-md text-[#0B2D65]">Automated GIGW Score</span>
            <span className="font-headline text-headline-md text-[#07152F] tabular-nums">
              {effectiveScore.toFixed(1)}%
            </span>
            <span className="font-label text-label-sm text-[#0B2D65]">
              Preliminary testable checks only
            </span>
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('website-scanner')}
          className="text-left nexa-glass-card rounded-xl p-gutter-md flex items-center gap-gutter-md cursor-pointer"
        >
          <div className="w-12 h-12 rounded-full nexa-icon-glow text-[#002E92] flex items-center justify-center shrink-0">
            <span className="material-symbols-outlined text-title-lg" aria-hidden="true">
              public
            </span>
          </div>
          <div className="flex flex-col">
            <span className="font-label text-label-md text-[#0B2D65]">Websites Scanned</span>
            <span className="font-headline text-headline-md text-[#07152F] tabular-nums">
              {loading ? '…' : overview?.websites_scanned_count ?? effectiveScanned}
            </span>
            <span className="font-label text-[11px] leading-4 whitespace-nowrap text-[#0B2D65]">
              {effectiveScanned} scan(s) • {overview?.verifications_count ?? 0} verification(s)
            </span>
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('citizen-experience-lab')}
          className="text-left nexa-glass-card rounded-xl p-gutter-md flex items-center gap-gutter-md cursor-pointer"
        >
          <div className="w-12 h-12 rounded-full nexa-icon-glow text-[#002E92] flex items-center justify-center shrink-0">
            <span className="material-symbols-outlined text-title-lg" aria-hidden="true">
              task_alt
            </span>
          </div>
          <div className="flex flex-col">
            <span className="font-label text-label-md text-[#0B2D65]">Passed Checks</span>
            <span className="font-headline text-headline-md text-[#07152F] tabular-nums">
              {loading ? '…' : effectivePassed.toLocaleString()}
            </span>
            <span className="font-label text-[11px] leading-4 text-success">
              {passRatePct}% auto • {overview?.verified_resolved_count ?? 0} verified resolved
            </span>
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('auto-fix-studio')}
          className="text-left nexa-glass-card rounded-xl p-gutter-md flex items-center gap-gutter-md cursor-pointer"
        >
          <div className="w-12 h-12 rounded-full bg-light-error-container border border-light-error/30 text-light-error flex items-center justify-center shrink-0">
            <span className="material-symbols-outlined text-title-lg" aria-hidden="true">
              warning
            </span>
          </div>
          <div className="flex flex-col">
            <span className="font-label text-label-md text-[#0B2D65]">Issues Detected</span>
            <span className="font-headline text-headline-md text-[#07152F] tabular-nums">
              {loading ? '…' : effectiveFailed}
            </span>
            <span className="font-label text-[11px] leading-4 text-light-error">
              {overview?.critical_findings_count ?? 0} critical • {overview?.high_findings_count ?? 0} high
            </span>
            <span className="font-label text-[11px] leading-4 text-[#0B2D65]">
              {overview?.total_manual_required ?? 0} manual • {overview?.ai_analyses_count ?? 0} AI / {overview?.approved_patches_count ?? 0} patched
            </span>
          </div>
        </button>
      </section>

      {/* Middle Row: Luminous Compliance Analytics + Accessibility Breakdown */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-md items-stretch">
        <article className="lg:col-span-7 nexa-glass-card rounded-xl p-gutter-lg flex flex-col justify-between gap-gutter-sm">
          <div className="flex flex-wrap items-center justify-between gap-gutter-md">
            <button
              type="button"
              onClick={() => onNavigate('ai-intelligence')}
              className="font-headline text-title-lg text-[#07152F] hover:text-[#002E92] text-left"
            >
              Compliance Analytics
            </button>
            <div className="flex items-center gap-gutter-md">
              <span className="font-label text-label-md text-[#002E92]">
                ● Automated Scan Trend
              </span>
              <span className="font-label text-label-md text-[#7047FF]">● Target (90%)</span>
            </div>
          </div>

          <div className="w-full h-36">
            <svg
              viewBox="0 0 600 140"
              className="w-full h-full overflow-visible"
              aria-label="Compliance Analytics Chart"
            >
              <defs>
                <linearGradient id="dash-glow-area" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#087BFF" stopOpacity="0.34" />
                  <stop offset="100%" stopColor="#00D4FF" stopOpacity="0.02" />
                </linearGradient>
                <linearGradient id="dash-glow-line" x1="0" y1="0" x2="1" y2="0">
                  <stop offset="0%" stopColor="#087BFF" />
                  <stop offset="50%" stopColor="#00D4FF" />
                  <stop offset="100%" stopColor="#7047FF" />
                </linearGradient>
              </defs>
              <line x1="30" y1="20" x2="570" y2="20" stroke="#B6C4FF" strokeWidth="1" />
              <line x1="30" y1="55" x2="570" y2="55" stroke="#B6C4FF" strokeWidth="1" />
              <line x1="30" y1="90" x2="570" y2="90" stroke="#B6C4FF" strokeWidth="1" />
              <line
                x1="30"
                y1="30"
                x2="570"
                y2="30"
                stroke="#7047FF"
                strokeWidth="1.5"
                strokeDasharray="5 5"
                opacity="0.65"
              />
              <path d={areaPath} fill="url(#dash-glow-area)" />
              <path
                d={linePath}
                fill="none"
                stroke="url(#dash-glow-line)"
                strokeWidth="3.5"
                strokeLinecap="round"
              />
              {chartPoints.map((pt, idx) => {
                const isSelected = idx === safeHoverIdx;
                return (
                  <g
                    key={`${pt.label}-${idx}`}
                    className="cursor-pointer"
                    onMouseEnter={() => setHoveredWeek(idx)}
                    onClick={() => setHoveredWeek(idx)}
                  >
                    <circle cx={pt.x} cy={pt.y} r="14" fill="transparent" />
                    <circle
                      cx={pt.x}
                      cy={pt.y}
                      r={isSelected ? 6 : 4.5}
                      fill={idx % 2 === 1 ? '#00D4FF' : '#087BFF'}
                      stroke={isSelected ? '#07152F' : 'none'}
                      strokeWidth={isSelected ? 2.5 : 0}
                    />
                  </g>
                );
              })}
              <rect
                x={Math.min(506, Math.max(18, activePoint.x - 32))}
                y={Math.max(0, activePoint.y - 24)}
                width="64"
                height="20"
                rx="10"
                fill="#07152F"
              />
              <text
                x={Math.min(538, Math.max(50, activePoint.x))}
                y={Math.max(14, activePoint.y - 10)}
                textAnchor="middle"
                fill="#00D4FF"
                fontSize="11"
                fontWeight="700"
                fontFamily="Inter, sans-serif"
              >
                {activePoint.score}
              </text>
            </svg>
          </div>

          <div className="flex items-center justify-between px-gutter-sm gap-2 overflow-x-auto">
            {chartPoints.map((pt, idx) => (
              <button
                key={`${pt.label}-btn-${idx}`}
                type="button"
                onClick={() => setHoveredWeek(idx)}
                className={`font-label text-label-sm px-2 py-0.5 rounded transition-colors truncate max-w-[140px] ${
                  idx === safeHoverIdx
                    ? 'bg-[#07152F] text-[#00D4FF]'
                    : 'text-[#0B2D65] hover:text-[#002E92]'
                }`}
              >
                {pt.label}
              </button>
            ))}
          </div>
        </article>

        {/* Accessibility Score Breakdown */}
        <button
          type="button"
          onClick={() => onNavigate('citizen-experience-lab')}
          className="text-left cursor-pointer lg:col-span-5 nexa-glass-card rounded-xl p-gutter-lg flex flex-col justify-between gap-gutter-sm"
        >
          <div className="flex items-center justify-between w-full">
            <h2 className="font-headline text-title-lg text-[#07152F]">GIGW &amp; WCAG Scope</h2>
            <span className="font-label text-[11px] text-[#515C89]">Automated coverage</span>
          </div>
          <div className="flex flex-col gap-gutter-sm w-full">
            {[
              {
                name: 'Automated Pass Share',
                pct: Number(passRatePct),
                gradient: 'from-[#087BFF] to-[#00D4FF]',
              },
              {
                name: 'Average Scan Score',
                pct: Math.round(effectiveScore),
                gradient: 'from-[#00D4FF] to-[#087BFF]',
              },
              {
                name: 'Post-Fix Score (Latest)',
                pct: Math.round(latestVerification?.after_automated_score ?? effectiveScore),
                gradient: 'from-[#087BFF] to-[#7047FF]',
              },
              {
                name: 'Pre-Fix Score (Latest)',
                pct: Math.round(latestVerification?.before_automated_score ?? effectiveScore),
                gradient: 'from-[#15803D] to-[#00D4FF]',
              },
            ].map((bar) => (
              <div key={bar.name} className="flex flex-col gap-1">
                <div className="flex justify-between">
                  <span className="font-label text-label-md text-[#07152F]">{bar.name}</span>
                  <span className="font-label text-label-md text-[#002E92] tabular-nums">
                    {bar.pct}%
                  </span>
                </div>
                <div className="h-2.5 rounded-full bg-[#DCE1FF] overflow-hidden">
                  <div
                    className={`h-full rounded-full bg-gradient-to-r ${bar.gradient}`}
                    style={{ width: `${Math.min(100, Math.max(0, bar.pct))}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        </button>
      </section>

      {/* Bottom Row: Indian-Language & GIGW Chapter Coverage + Recent Scans */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-md items-stretch">
        <button
          type="button"
          onClick={() => onNavigate('ai-intelligence')}
          className="text-left cursor-pointer lg:col-span-5 nexa-glass-card rounded-xl p-gutter-lg flex flex-col gap-gutter-md"
        >
          <h2 className="font-headline text-title-lg text-[#07152F]">
            Indian-Language &amp; Chapter Coverage
          </h2>
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-gutter-sm w-full">
            {(overview?.language_checks && overview.language_checks.length > 0
              ? overview.language_checks.map((lc) => ({
                  label: `GIGW ${lc.clause_code}`,
                  value:
                    lc.outcome === 'passed'
                      ? 'Passed'
                      : lc.outcome === 'failed'
                      ? 'Failed'
                      : 'Manual Review',
                  tone:
                    lc.outcome === 'passed'
                      ? 'text-success'
                      : lc.outcome === 'failed'
                      ? 'text-light-error'
                      : 'text-warning',
                }))
              : [
                  { label: 'GIGW 5.2.38', value: 'Pending Scan', tone: 'text-[#515C89]' },
                  { label: 'GIGW 5.2.39', value: 'Pending Scan', tone: 'text-[#515C89]' },
                ]
            ).map((tile) => (
              <div
                key={tile.label}
                className="p-gutter-sm rounded-lg bg-[#FFFFFF]/80 border border-[#087BFF]/25 flex flex-col"
              >
                <span className="font-label text-label-sm whitespace-nowrap text-[#07152F]">
                  {tile.label}
                </span>
                <span className={`font-title text-title-md ${tile.tone}`}>{tile.value}</span>
              </div>
            ))}

            {(overview?.chapter_breakdown || [])
              .slice(0, 3)
              .map((ch) => (
                <div
                  key={ch.label}
                  className="p-gutter-sm rounded-lg bg-[#FFFFFF]/80 border border-[#087BFF]/25 flex flex-col"
                >
                  <span className="font-label text-label-sm truncate text-[#07152F]">
                    {ch.label}
                  </span>
                  <span className="font-title text-title-md tabular-nums text-[#002E92]">
                    {ch.passed}P / {ch.failed}F
                  </span>
                </div>
              ))}

            <div className="p-gutter-sm rounded-lg bg-[#07152F] border border-[#00D4FF]/45 flex flex-col">
              <span className="font-label text-label-sm whitespace-nowrap text-[#FFFFFF]">
                22 Scheduled
              </span>
              <span className="font-title text-title-md text-[#00D4FF]">Manual Review</span>
            </div>
          </div>
        </button>

        <article className="lg:col-span-7 nexa-glass-card rounded-xl p-gutter-lg flex flex-col gap-gutter-sm">
          <div className="flex items-center justify-between">
            <h2 className="font-headline text-title-lg text-[#07152F]">Recent Website Scans</h2>
            <button
              type="button"
              onClick={() => onNavigate('reports-verification')}
              className="font-label text-label-md text-[#002E92] hover:underline whitespace-nowrap"
            >
              View All →
            </button>
          </div>
          <div className="flex flex-col gap-gutter-xs">
            {!overview || overview.recent_scans.length === 0 ? (
              <div className="p-gutter-md rounded-lg bg-[#FFFFFF]/70 border border-[#087BFF]/20 flex items-center justify-between gap-2">
                <span className="font-body text-body-md text-[#0B2D65]">
                  No scans executed yet. Start a GIGW 3.0 URL assessment to populate metrics.
                </span>
                <button
                  type="button"
                  onClick={() => onNavigate('website-scanner')}
                  className="px-gutter-md py-1.5 rounded-full bg-light-primary text-[#FFFFFF] font-label text-label-sm whitespace-nowrap"
                >
                  Scan Now
                </button>
              </div>
            ) : (
              overview.recent_scans.slice(0, 3).map((scan) => {
                const scoreVal = scan.automated_score ?? 0;
                const noFailures = scan.checks_failed_count === 0;
                return (
                  <button
                    key={scan.scan_id}
                    type="button"
                    onClick={() => onSelectPortalToScan(scan.target_url, scan.scan_id)}
                    className="flex items-center justify-between p-gutter-sm rounded-lg bg-[#FFFFFF]/85 border border-[#087BFF]/20 hover:border-[#087BFF]/60 transition-colors text-left"
                  >
                    <div className="flex flex-col truncate pr-2">
                      <span className="font-mono text-mono-md text-[#002E92] truncate">
                        {scan.target_url}
                      </span>
                      <span className="font-body text-[11px] text-[#515C89]">
                        {scan.source_type === 'remediated_html' ? 'Re-scan Copy' : 'Live URL Scan'} •{' '}
                        {scan.checks_passed_count} passed / {scan.checks_failed_count} failed
                      </span>
                    </div>
                    <div className="flex items-center gap-gutter-md shrink-0">
                      <span className="font-label text-label-md text-[#07152F] tabular-nums">
                        {scoreVal}%
                      </span>
                      <span
                        className={`px-gutter-sm py-0.5 rounded-full font-label text-label-sm whitespace-nowrap ${
                          noFailures
                            ? 'bg-success-container text-on-success-container'
                            : 'bg-warning-container text-on-warning-container'
                        }`}
                      >
                        {noFailures ? 'Auto Checks Passed' : 'Needs Review'}
                      </span>
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </article>
      </section>
    </WorkspaceLayout>
  );
};
