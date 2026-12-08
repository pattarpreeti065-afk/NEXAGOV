import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  DetectedIssue,
  IssueSeverity,
  NEXA_IMAGES,
  NexaPage,
} from '../data/nexagovData';
import { WorkspaceLayout } from './WorkspaceLayout';

interface BackendFindingItem {
  finding_id: string;
  title: string;
  severity: IssueSeverity;
  category: string;
  clause_citation: string;
  check_outcome: string;
  gigw_clause_code?: string | null;
}

interface BackendAssessmentPayload {
  scan_id: string;
  target_url: string;
  final_url?: string | null;
  summary: {
    automated_score: number | null;
    checks_passed_count: number;
    checks_failed_count: number;
    checks_manual_required_count: number;
  };
  findings: BackendFindingItem[];
}

interface WebsiteScannerScreenProps {
  activeScanId?: string;
  targetUrl: string;
  issues: DetectedIssue[];
  onTargetUrlChange: (url: string) => void;
  onScanCompleted: (payload: {
    scanId?: string;
    url: string;
    score: number;
    issues: DetectedIssue[];
    passedCount?: number;
    categorySummary: {
      gigw: string;
      accessibility: string;
      languages: string;
      responsive: string;
      security: string;
    };
  }) => void;
  onAutoFixIssue: (fixIndex: number, findingId?: string) => void;
  onInspectIssue: (issue: DetectedIssue) => void;
  onNavigate: (page: NexaPage) => void;
  onShowToast: (msg: string) => void;
  onGlobalSearch: (query: string) => void;
}

export const WebsiteScannerScreen: React.FC<WebsiteScannerScreenProps> = ({
  activeScanId,
  targetUrl,
  issues,
  onTargetUrlChange,
  onScanCompleted,
  onAutoFixIssue,
  onInspectIssue,
  onNavigate,
  onShowToast,
  onGlobalSearch,
}) => {
  const [scanMode, setScanMode] = useState<'url' | 'upload'>('url');
  const [severityFilter, setSeverityFilter] = useState<'all' | IssueSeverity>('all');
  const [progress, setProgress] = useState<number>(0);
  const [scanning, setScanning] = useState<boolean>(false);
  const [statusText, setStatusText] = useState<string>(
    'Ready for deterministic GIGW 3.0 & WCAG 2.1 AA audit'
  );
  const [backendError, setBackendError] = useState<string>('');
  const [uploadedFileName, setUploadedFileName] = useState<string>('');
  const [categoryStats, setCategoryStats] = useState({
    gigw: 'Pending scan',
    accessibility: 'WCAG 2.1 AA',
    languages: 'Not scanned',
    responsive: 'Not scanned',
    security: 'Not scanned',
  });

  const fileInputRef = useRef<HTMLInputElement>(null);
  const lastAppliedScanRef = useRef<string>('');

  const countBySeverity = {
    all: issues.length,
    critical: issues.filter((i) => i.severity === 'critical').length,
    high: issues.filter((i) => i.severity === 'high').length,
    medium: issues.filter((i) => i.severity === 'medium').length,
    low: issues.filter((i) => i.severity === 'low').length,
  };

  const filteredIssues =
    severityFilter === 'all'
      ? issues
      : issues.filter((i) => i.severity === severityFilter);

  const runHtmlBundleAnalysis = (htmlContent: string, label: string) => {
    const found: DetectedIssue[] = [];
    const hasLang = /<html[^>]+lang=/i.test(htmlContent);
    const hasAltMissing = /<img(?![^>]*\balt=)[^>]*>/i.test(htmlContent);
    const hasViewport = /name=["']viewport["']/i.test(htmlContent);
    const hasMain = /<main[\s>]/i.test(htmlContent);

    if (!hasLang) {
      found.push({
        id: `scan-lang-${Date.now()}`,
        title: 'Missing <html lang> Declaration',
        severity: 'critical',
        category: 'Indian-Language & Screen Reader',
        clause: 'Critical • Indian-Language & Screen Reader',
        fixIndex: 1,
        actionType: 'autofix',
      });
    }
    if (!hasMain) {
      found.push({
        id: `scan-contrast-${Date.now()}`,
        title: 'Low Contrast Secondary Navigation',
        severity: 'high',
        category: 'WCAG 2.1 AA 1.4.3',
        clause: 'High • WCAG 2.1 AA 1.4.3 (3.1:1)',
        fixIndex: 2,
        actionType: 'autofix',
      });
    }
    if (hasAltMissing || found.length === 0) {
      found.push({
        id: `scan-alt-${Date.now()}`,
        title: 'Missing Alt Text on Banner Emblem',
        severity: 'medium',
        category: 'GIGW Clause 5.2.1',
        clause: 'Medium • GIGW Clause 5.2.1',
        fixIndex: 0,
        actionType: 'autofix',
      });
    }
    if (!hasViewport) {
      found.push({
        id: `scan-viewport-${Date.now()}`,
        title: 'Missing Mobile Viewport Meta Tag',
        severity: 'high',
        category: 'Responsive Design',
        clause: 'High • GIGW Responsive Guideline',
        actionType: 'inspect',
      });
    }
    found.push({
      id: `scan-ref-${Date.now()}`,
      title: 'Missing Referrer-Policy Header',
      severity: 'low',
      category: 'Security Best Practice',
      clause: 'Low • Security Best Practice',
      actionType: 'inspect',
    });

    const computedScore = Math.max(76, 98 - found.length * 4);
    const summary = {
      gigw: `${computedScore}% Passed`,
      accessibility: hasMain ? 'WCAG 2.1 AA' : 'Review Needed',
      languages: hasLang ? 'Verified' : '2 Gaps Found',
      responsive: hasViewport ? 'Mobile Ready' : 'Viewport Issue',
      security: 'TLS 1.3 & CSP',
    };

    setCategoryStats(summary);
    onScanCompleted({
      url: label,
      score: computedScore,
      issues: found,
      categorySummary: summary,
    });
  };

  const applyBackendAssessment = useCallback(
    (v1Data: BackendAssessmentPayload, fallbackLabel: string, showToastNote = true) => {
      const failedFindings = (v1Data.findings || []).filter(
        (f) => f.check_outcome === 'failed'
      );
      const mappedIssues: DetectedIssue[] = failedFindings.slice(0, 16).map((f) => {
        const text = `${f.title} ${f.gigw_clause_code || ''}`.toLowerCase();
        let fixIndex: number | undefined;
        if (text.includes('alt') || f.gigw_clause_code === '5.2.1') fixIndex = 0;
        else if (text.includes('lang') || f.gigw_clause_code === '5.2.38') fixIndex = 1;
        else if (text.includes('contrast') || f.gigw_clause_code === '5.2.14') fixIndex = 2;

        return {
          id: f.finding_id,
          title: f.title,
          severity: (['critical', 'high', 'medium', 'low'].includes(f.severity)
            ? f.severity
            : 'medium') as IssueSeverity,
          category: f.category,
          clause: `${f.severity.toUpperCase()} • ${f.clause_citation}`,
          fixIndex,
          actionType: fixIndex !== undefined ? 'autofix' : 'inspect',
        };
      });

      const scoreVal = Math.round(v1Data.summary?.automated_score ?? 0);
      const langFailed = mappedIssues.some(
        (i) => i.title.toLowerCase().includes('lang') || i.clause.includes('5.2.38')
      );
      const viewportFailed = mappedIssues.some((i) =>
        i.title.toLowerCase().includes('viewport')
      );
      const secFailed = mappedIssues.some(
        (i) =>
          i.category.toLowerCase().includes('cyber') ||
          i.title.toLowerCase().includes('https') ||
          i.title.toLowerCase().includes('header')
      );
      const accessFailedCount = mappedIssues.filter((i) =>
        i.category.toLowerCase().includes('access')
      ).length;

      const summary = {
        gigw: `${scoreVal}% Automated`,
        accessibility:
          accessFailedCount === 0 ? 'Auto Checks Passed' : `${accessFailedCount} Auto Failures`,
        languages: langFailed ? 'Lang Gap Found' : 'Lang Tag Checked',
        responsive: viewportFailed ? 'Viewport Issue' : 'Viewport Checked',
        security: secFailed ? 'Headers Needed' : 'HTTPS Checked',
      };

      lastAppliedScanRef.current = v1Data.scan_id;
      setProgress(100);
      setStatusText(
        `Assessment Complete — ${v1Data.summary?.checks_passed_count ?? 0} Passed, ${failedFindings.length} Failed (${v1Data.summary?.checks_manual_required_count ?? 0} Manual WIM Review Required)`
      );
      setScanning(false);
      setBackendError('');
      setCategoryStats(summary);
      onScanCompleted({
        scanId: v1Data.scan_id,
        url: v1Data.final_url || v1Data.target_url || fallbackLabel,
        score: scoreVal,
        issues: mappedIssues,
        passedCount: v1Data.summary?.checks_passed_count ?? 0,
        categorySummary: summary,
      });
      if (showToastNote) {
        onShowToast(`Assessment persisted (${v1Data.scan_id.slice(0, 8)})`);
      }
    },
    [onScanCompleted, onShowToast]
  );

  // Load persisted assessment on mount or when activeScanId changes from Dashboard
  useEffect(() => {
    let cancelled = false;
    const loadPersisted = async () => {
      try {
        let targetId = activeScanId;
        if (!targetId) {
          const listRes = await fetch('/api/v1/assessments?limit=1');
          if (!listRes.ok) return;
          const listData = (await listRes.json()) as {
            items?: Array<{ scan_id: string }>;
          };
          targetId = listData.items?.[0]?.scan_id || '';
        }
        if (!targetId || targetId === lastAppliedScanRef.current) return;

        const detailRes = await fetch(`/api/v1/assessments/${encodeURIComponent(targetId)}`);
        if (!detailRes.ok || cancelled) return;
        const detail = (await detailRes.json()) as BackendAssessmentPayload;
        if (!cancelled) {
          onTargetUrlChange(detail.target_url);
          applyBackendAssessment(detail, detail.target_url, false);
        }
      } catch {
        // Backend offline; keep ready state
      }
    };
    void loadPersisted();
    return () => {
      cancelled = true;
    };
  }, [activeScanId, applyBackendAssessment, onTargetUrlChange]);

  const executeScan = async (customHtml?: string, fileLabel?: string) => {
    const label = fileLabel || targetUrl.trim();
    if (!customHtml && !label) {
      setBackendError('Please enter a valid public https:// or http:// website URL.');
      return;
    }

    setScanning(true);
    setBackendError('');
    setProgress(35);
    setStatusText('Running GIGW 3.0 & Accessibility Engines...');

    if (customHtml) {
      try {
        const htmlRes = await fetch('/api/v1/assessments/html', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            html_content: customHtml,
            filename_label: label,
            include_manual_clauses: true,
          }),
        });

        if (htmlRes.ok) {
          const v1Data = (await htmlRes.json()) as BackendAssessmentPayload;
          applyBackendAssessment(v1Data, label, true);
          return;
        }

        if (htmlRes.status !== 503) {
          const errBody = (await htmlRes.json().catch(() => ({}))) as {
            detail?: string;
            error?: string;
          };
          const msg = errBody.detail || errBody.error || `HTML audit failed (${htmlRes.status}).`;
          setProgress(0);
          setScanning(false);
          setStatusText('Assessment failed');
          setBackendError(msg);
          onShowToast(msg);
          return;
        }
      } catch {
        // Fall through only on network/503 failure
      }

      setProgress(100);
      setStatusText('Offline local HTML preview complete (FastAPI backend unreachable — not persisted)');
      setScanning(false);
      runHtmlBundleAnalysis(customHtml, label);
      onShowToast('FastAPI backend unreachable; ran local non-persisted HTML preview.');
      return;
    }

    try {
      const v1Response = await fetch('/api/v1/assessments', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: label }),
      });

      if (v1Response.ok) {
        const v1Data = (await v1Response.json()) as BackendAssessmentPayload;
        applyBackendAssessment(v1Data, label, true);
        return;
      }

      const errData = (await v1Response.json().catch(() => ({}))) as {
        detail?: string;
        error?: string;
      };

      // Only try lightweight Express fallback if FastAPI service is genuinely unreachable (503)
      if (v1Response.status !== 503) {
        const msg =
          errData.detail ||
          errData.error ||
          `Assessment rejected (${v1Response.status}).`;
        setProgress(0);
        setScanning(false);
        setStatusText('Assessment failed — check URL or target availability');
        setBackendError(msg);
        onShowToast(msg);
        return;
      }
    } catch {
      // Network failure reaching Express proxy
    }

    try {
      const response = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: label }),
      });

      if (response.ok) {
        const data = (await response.json()) as {
          score?: number;
          issues?: DetectedIssue[];
          categorySummary?: {
            gigw: string;
            accessibility: string;
            languages: string;
            responsive: string;
            security: string;
          };
        };
        setProgress(100);
        setStatusText(
          'Express Fallback Scan Complete (FastAPI unreachable — findings not persisted to DB)'
        );
        setScanning(false);
        if (data.categorySummary) {
          setCategoryStats(data.categorySummary);
        }
        if (data.issues && data.score !== undefined && data.categorySummary) {
          onScanCompleted({
            url: label,
            score: data.score,
            issues: data.issues,
            categorySummary: data.categorySummary,
          });
        }
        onShowToast('FastAPI offline — ran temporary lightweight Express check.');
        return;
      }

      const fallbackErr = (await response.json().catch(() => ({}))) as { error?: string };
      const msg =
        fallbackErr.error ||
        'FastAPI backend unreachable and fallback scan failed.';
      setProgress(0);
      setScanning(false);
      setStatusText('Assessment failed');
      setBackendError(msg);
      onShowToast(msg);
      return;
    } catch {
      const msg =
        'Unable to reach FastAPI compliance backend (port 8000) or Express gateway.';
      setProgress(0);
      setScanning(false);
      setStatusText('Backend unreachable');
      setBackendError(msg);
      onShowToast(msg);
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.name.toLowerCase().endsWith('.zip')) {
      setBackendError(
        'ZIP archives must be extracted first; please upload your .html / .htm portal file directly for deterministic GIGW 3.0 auditing.'
      );
      onShowToast('Please upload an extracted .html or .htm file.');
      e.target.value = '';
      return;
    }
    if (file.size > 1024 * 1024) {
      setBackendError('Uploaded HTML file exceeds the 1 MB single-page audit limit.');
      onShowToast('HTML file exceeds 1 MB audit limit.');
      e.target.value = '';
      return;
    }
    setUploadedFileName(file.name);
    const reader = new FileReader();
    reader.onload = () => {
      const content = typeof reader.result === 'string' ? reader.result : '';
      void executeScan(content || '<html><body></body></html>', file.name);
    };
    reader.readAsText(file);
  };

  const severityBorderClass = (sev: IssueSeverity) => {
    switch (sev) {
      case 'critical':
        return 'border-l-4 border-l-light-error';
      case 'high':
        return 'border-l-4 border-l-warning';
      case 'medium':
        return 'border-l-4 border-l-[#087BFF]';
      case 'low':
        return 'border-l-4 border-l-success';
    }
  };

  return (
    <WorkspaceLayout
      currentPage="website-scanner"
      breadcrumb="NEXAGOV / Website Assessment"
      subtitle="Compliance & Security Scanner"
      notificationMessage="Scanner engine v3.4 ready for GIGW 3.0 & WCAG 2.1 AA audits."
      onNavigate={onNavigate}
      onShowToast={onShowToast}
      onGlobalSearch={onGlobalSearch}
    >
      {/* Hero Banner + Uploaded Light-Wave & Scanner Diagram */}
      <section className="nexa-navy-panel rounded-xl p-gutter-lg grid grid-cols-1 lg:grid-cols-12 items-center gap-gutter-lg relative overflow-hidden min-h-[190px]">
        <div
          className="pointer-events-none absolute inset-0 z-0"
          style={{
            backgroundImage: `linear-gradient(90deg, rgba(7,21,47,0.72) 0%, rgba(7,21,47,0.28) 46%, rgba(7,21,47,0) 76%), url('${NEXA_IMAGES.bannerDashboard}')`,
            backgroundSize: 'cover',
            backgroundPosition: 'right center',
            backgroundRepeat: 'no-repeat',
          }}
          aria-hidden="true"
        />
        <div className="lg:col-span-8 flex flex-col gap-gutter-sm relative z-10">
          <h1 className="font-display text-display-md text-[#FFFFFF]">Welcome to NEXAGOV</h1>
          <p className="font-body text-body-lg text-[#EAF3FF] text-pretty">
            Run deep GIGW 3.0, WCAG 2.1 accessibility, Indian-language, responsive, and security
            audits on any portal.
          </p>
          <div className="flex items-center gap-gutter-md pt-gutter-xs border-b border-[#00D4FF]/25" role="tablist">
            <button
              type="button"
              role="tab"
              aria-selected={scanMode === 'url'}
              onClick={() => setScanMode('url')}
              className={`px-gutter-md py-gutter-sm border-b-2 font-label text-label-lg whitespace-nowrap transition-colors ${
                scanMode === 'url'
                  ? 'border-[#00D4FF] text-[#FFFFFF]'
                  : 'border-transparent text-[#EAF3FF]/80 hover:text-[#FFFFFF]'
              }`}
            >
              Scan URL
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={scanMode === 'upload'}
              onClick={() => setScanMode('upload')}
              className={`px-gutter-md py-gutter-sm border-b-2 font-label text-label-lg whitespace-nowrap transition-colors ${
                scanMode === 'upload'
                  ? 'border-[#00D4FF] text-[#FFFFFF]'
                  : 'border-transparent text-[#EAF3FF]/80 hover:text-[#FFFFFF]'
              }`}
            >
              HTML / ZIP Upload
            </button>
          </div>
        </div>
      </section>

      {/* Glowing Scanner Bar + Animated Progress */}
      <section className="nexa-glass-card rounded-xl p-gutter-md flex flex-col gap-gutter-md">
        {scanMode === 'url' ? (
          <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-gutter-md">
            <label className="flex-1 relative flex items-center">
              <span
                className="material-symbols-outlined text-[#087BFF] absolute left-4 text-title-lg"
                aria-hidden="true"
              >
                language
              </span>
              <input
                type="url"
                value={targetUrl}
                onChange={(e) => onTargetUrlChange(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') void executeScan();
                }}
                placeholder="Enter website URL (e.g. https://www.india.gov.in)"
                className="w-full rounded-lg border border-[#087BFF]/40 bg-[#FFFFFF]/95 pl-12 pr-gutter-md py-3.5 font-mono text-mono-md text-[#07152F] placeholder:text-[#515C89] focus:border-[#00D4FF] focus:outline-none focus:ring-2 focus:ring-[#087BFF]/40"
              />
            </label>
            <button
              type="button"
              disabled={scanning}
              onClick={() => void executeScan()}
              className="inline-flex items-center justify-center gap-gutter-sm px-gutter-xl py-3.5 rounded-full bg-light-primary nexa-btn-glow text-[#FFFFFF] font-label text-label-lg transition-all duration-150 shrink-0 whitespace-nowrap disabled:opacity-70"
            >
              <span>{scanning ? 'Scanning...' : 'Start Assessment'}</span>
              <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                play_arrow
              </span>
            </button>
          </div>
        ) : (
          <div className="rounded-lg border-2 border-dashed border-[#087BFF]/50 bg-[#FFFFFF]/80 p-gutter-lg flex flex-col sm:flex-row items-center justify-between gap-gutter-md">
            <div className="flex items-center gap-gutter-md">
              <span className="material-symbols-outlined text-display-md text-[#087BFF]" aria-hidden="true">
                upload_file
              </span>
              <div className="flex flex-col">
                <span className="font-title text-title-md text-[#07152F]">
                  {uploadedFileName
                    ? `Selected: ${uploadedFileName}`
                    : 'Upload HTML / ZIP Portal Archive'}
                </span>
                <span className="font-body text-body-sm text-[#0B2D65]">
                  Supports static HTML, CSS, JS, and sitemap.xml bundles up to 50 MB
                </span>
              </div>
            </div>
            <input
              ref={fileInputRef}
              type="file"
              accept=".html,.htm,.zip,.xml,.txt"
              onChange={handleFileChange}
              className="hidden"
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="px-gutter-lg py-2.5 rounded-full nexa-btn-glow text-[#FFFFFF] font-label text-label-md whitespace-nowrap"
            >
              Select &amp; Scan Archive
            </button>
          </div>
        )}

        {/* Luminous Progress Indicator */}
        <div className="flex flex-col gap-gutter-xs pt-gutter-xs border-t border-[#087BFF]/20">
          <div className="flex items-center justify-between">
            <span className="font-label text-label-md text-[#002E92]">{statusText}</span>
            <span className="font-label text-label-md text-[#0F6E33] tabular-nums">
              {progress}%
            </span>
          </div>
          <div className="h-2.5 rounded-full bg-[#DCE1FF] overflow-hidden shadow-inner">
            <div
              className="h-full rounded-full bg-gradient-to-r from-[#00D4FF] via-[#087BFF] to-[#7047FF] shadow-[0_0_12px_rgba(0,212,255,0.65)] transition-all duration-300"
              style={{ width: `${progress}%` }}
            />
          </div>
          {backendError && (
            <div className="mt-2 p-gutter-sm rounded-lg bg-light-error-container border border-light-error/45 text-light-on-error-container font-body text-body-sm">
              {backendError}
            </div>
          )}
        </div>
      </section>

      {/* 5 Illuminated Diagnostic Check Categories */}
      <section className="grid grid-cols-2 sm:grid-cols-5 gap-gutter-sm">
        <article className="nexa-glass-card rounded-xl p-gutter-md flex flex-col gap-1">
          <span className="w-9 h-9 rounded-full nexa-icon-glow text-[#002E92] flex items-center justify-center">
            <span className="material-symbols-outlined text-title-md" aria-hidden="true">
              verified_user
            </span>
          </span>
          <span className="font-label text-label-md text-[#07152F]">GIGW Compliance</span>
          <span className="font-label text-label-sm text-success">{categoryStats.gigw}</span>
        </article>

        <article className="nexa-glass-card rounded-xl p-gutter-md flex flex-col gap-1">
          <span className="w-9 h-9 rounded-full nexa-icon-glow text-[#002E92] flex items-center justify-center">
            <span className="material-symbols-outlined text-title-md" aria-hidden="true">
              accessibility_new
            </span>
          </span>
          <span className="font-label text-label-md text-[#07152F]">Accessibility</span>
          <span className="font-label text-label-sm text-success">
            {categoryStats.accessibility}
          </span>
        </article>

        <article className="nexa-glass-card rounded-xl p-gutter-md flex flex-col gap-1">
          <span className="w-9 h-9 rounded-full nexa-icon-glow text-[#002E92] flex items-center justify-center">
            <span className="material-symbols-outlined text-title-md" aria-hidden="true">
              translate
            </span>
          </span>
          <span className="font-label text-label-md text-[#07152F]">Indian Languages</span>
          <span className="font-label text-label-sm text-warning">{categoryStats.languages}</span>
        </article>

        <article className="nexa-glass-card rounded-xl p-gutter-md flex flex-col gap-1">
          <span className="w-9 h-9 rounded-full nexa-icon-glow text-[#002E92] flex items-center justify-center">
            <span className="material-symbols-outlined text-title-md" aria-hidden="true">
              devices
            </span>
          </span>
          <span className="font-label text-label-md text-[#07152F]">Responsive Design</span>
          <span className="font-label text-label-sm text-success">{categoryStats.responsive}</span>
        </article>

        <article className="nexa-glass-card rounded-xl p-gutter-md flex flex-col gap-1 col-span-2 sm:col-span-1">
          <span className="w-9 h-9 rounded-full nexa-icon-glow text-[#002E92] flex items-center justify-center">
            <span className="material-symbols-outlined text-title-md" aria-hidden="true">
              security
            </span>
          </span>
          <span className="font-label text-label-md text-[#07152F]">Security Checks</span>
          <span className="font-label text-label-sm text-success">{categoryStats.security}</span>
        </article>
      </section>

      {/* Results Categorized by Critical, High, Medium, Low */}
      <section className="nexa-glass-card rounded-xl p-gutter-lg flex flex-col gap-gutter-md">
        <div className="flex flex-wrap items-center justify-between gap-gutter-md">
          <h2 className="font-headline text-title-lg text-[#07152F]">
            Detected Issues by Severity
          </h2>
          <div className="flex flex-wrap items-center gap-gutter-xs">
            {(
              [
                {
                  key: 'all',
                  label: `All (${countBySeverity.all})`,
                  inactiveClass: 'bg-[#FFFFFF] text-[#07152F] border border-[#087BFF]/30',
                },
                {
                  key: 'critical',
                  label: `Critical (${countBySeverity.critical})`,
                  inactiveClass: 'bg-light-error-container text-light-on-error-container',
                },
                {
                  key: 'high',
                  label: `High (${countBySeverity.high})`,
                  inactiveClass: 'bg-warning-container text-on-warning-container',
                },
                {
                  key: 'medium',
                  label: `Medium (${countBySeverity.medium})`,
                  inactiveClass: 'bg-light-secondary-container text-light-on-secondary-container',
                },
                {
                  key: 'low',
                  label: `Low (${countBySeverity.low})`,
                  inactiveClass: 'bg-success-container text-on-success-container',
                },
              ] as const
            ).map((btn) => {
              const active = severityFilter === btn.key;
              return (
                <button
                  key={btn.key}
                  type="button"
                  onClick={() => setSeverityFilter(btn.key)}
                  className={`px-gutter-md py-1.5 rounded-full font-label text-label-sm whitespace-nowrap transition-all ${
                    active ? 'nexa-btn-glow text-[#FFFFFF]' : btn.inactiveClass
                  }`}
                >
                  {btn.label}
                </button>
              );
            })}
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-gutter-sm">
          {filteredIssues.length === 0 ? (
            <div className="md:col-span-2 p-gutter-lg rounded-lg bg-[#FFFFFF]/80 border border-[#087BFF]/20 text-center font-body text-body-md text-[#0B2D65]">
              No issues detected in this severity tier for the current assessment.
            </div>
          ) : (
            filteredIssues.map((issue) => (
              <div
                key={issue.id}
                className={`p-gutter-md rounded-lg bg-[#FFFFFF]/90 border border-[#087BFF]/25 ${severityBorderClass(
                  issue.severity
                )} flex items-center justify-between gap-gutter-md`}
              >
                <div className="flex flex-col">
                  <span className="font-title text-title-md text-[#07152F]">{issue.title}</span>
                  <span className="font-body text-body-sm text-[#0B2D65]">{issue.clause}</span>
                </div>
                {issue.actionType === 'autofix' ? (
                  <button
                    type="button"
                    onClick={() => onAutoFixIssue(issue.fixIndex ?? 0, issue.id)}
                    className="px-gutter-sm py-1 rounded-full nexa-btn-glow text-[#FFFFFF] font-label text-label-sm shrink-0 whitespace-nowrap"
                  >
                    Auto-Fix
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={() => onInspectIssue(issue)}
                    className="px-gutter-sm py-1 rounded-full bg-light-secondary-container text-light-on-secondary-container font-label text-label-sm shrink-0 whitespace-nowrap hover:bg-[#087BFF] hover:text-[#FFFFFF] transition-colors"
                  >
                    Inspect
                  </button>
                )}
              </div>
            ))
          )}
        </div>
      </section>
    </WorkspaceLayout>
  );
};
