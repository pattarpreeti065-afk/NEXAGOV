import React, { useCallback, useEffect, useState } from 'react';
import { AutoFixItem, NEXA_IMAGES, NexaPage } from '../data/nexagovData';
import { WorkspaceLayout } from './WorkspaceLayout';

interface DiffLineItem {
  type: 'context' | 'remove' | 'add' | string;
  old_line?: number | null;
  new_line?: number | null;
  content: string;
}

interface BackendAutoFixPatch {
  patch_id: string;
  scan_id: string;
  finding_id: string;
  gigw_clause_code: string | null;
  clause_citation: string;
  model_name: string;
  original_snippet: string;
  patched_snippet: string;
  has_full_html_patch: boolean;
  diff_unified: string;
  diff_lines: DiffLineItem[];
  diff_stats: {
    lines_added: number;
    lines_removed: number;
    lines_unchanged: number;
  };
  explanation: string;
  expected_improvement: string;
  summary_points: string[];
  safeguard_status: string;
  safeguard_warnings: string[];
  validation_status:
    | 'fix_validated'
    | 'fix_generated_validation_failed'
    | 'manual_verification_required'
    | 'validation_not_possible'
    | string;
  validation_outcome: string | null;
  validation_details: string;
  manual_verification_required: boolean;
  approval_status: 'pending' | 'approved' | 'rejected' | string;
  applied: boolean;
  verified_after_apply: boolean;
  resolved_issue: boolean;
}

interface PrioritizedFinding {
  finding_id: string;
  gigw_clause_code: string | null;
  clause_citation: string;
  title: string;
  check_outcome: string;
  priority_rank: number;
}

interface AssessmentSummaryItem {
  scan_id: string;
  target_url: string;
}

interface RescanComparison {
  original_scan_id: string;
  remediated_scan_id: string;
  before_automated_score: number | null;
  after_automated_score: number | null;
  before_failed_count: number;
  after_failed_count: number;
  checks_passed_count: number;
  checks_manual_required_count: number;
}

interface VerificationSummary {
  verification_id: string;
  certificate_id: string;
  before_automated_score: number | null;
  after_automated_score: number | null;
  before_failed_count: number;
  after_failed_count: number;
  resolved_count: number;
  still_failing_count: number;
  regressions_count: number;
  manual_required_count: number;
  verification_status: string;
}

interface AutoFixStudioScreenProps {
  activeScanId?: string;
  activeFindingId?: string;
  fixes: AutoFixItem[];
  selectedFixIndex: number;
  onSelectFix: (idx: number) => void;
  onApplyFix: (idx: number) => void;
  onNavigate: (page: NexaPage) => void;
  onShowToast: (msg: string) => void;
  onGlobalSearch: (query: string) => void;
}

export const AutoFixStudioScreen: React.FC<AutoFixStudioScreenProps> = ({
  activeScanId,
  activeFindingId,
  fixes,
  selectedFixIndex,
  onSelectFix,
  onApplyFix,
  onNavigate,
  onShowToast,
  onGlobalSearch,
}) => {
  const currentFix = fixes[selectedFixIndex] ?? fixes[0];

  const [assessments, setAssessments] = useState<AssessmentSummaryItem[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string>(activeScanId || '');
  const [findings, setFindings] = useState<PrioritizedFinding[]>([]);
  const [selectedFindingId, setSelectedFindingId] = useState<string>('');
  const [patches, setPatches] = useState<BackendAutoFixPatch[]>([]);
  const [activePatch, setActivePatch] = useState<BackendAutoFixPatch | null>(null);
  const [showLineDiff, setShowLineDiff] = useState<boolean>(false);

  const [generating, setGenerating] = useState<boolean>(false);
  const [deciding, setDeciding] = useState<boolean>(false);
  const [validating, setValidating] = useState<boolean>(false);
  const [rescanning, setRescanning] = useState<boolean>(false);
  const [rescanResult, setRescanResult] = useState<RescanComparison | null>(null);
  const [verificationResult, setVerificationResult] = useState<VerificationSummary | null>(null);
  const [errorMsg, setErrorMsg] = useState<string>('');

  useEffect(() => {
    if (activeScanId) {
      setSelectedScanId(activeScanId);
    }
  }, [activeScanId]);

  // Load persisted assessments from backend
  useEffect(() => {
    let cancelled = false;
    const loadAssessments = async () => {
      try {
        const res = await fetch('/api/v1/assessments?limit=10');
        if (!res.ok) return;
        const data = (await res.json()) as { items?: AssessmentSummaryItem[] };
        const items = data.items || [];
        if (cancelled) return;
        setAssessments(items);
        if (!selectedScanId && items.length > 0) {
          setSelectedScanId(items[0].scan_id);
        }
      } catch {
        // Standalone fallback remains active
      }
    };
    void loadAssessments();
    return () => {
      cancelled = true;
    };
  }, [selectedScanId]);

  const loadScanFindingsAndPatches = useCallback(async (scanId: string) => {
    setErrorMsg('');
    setRescanResult(null);
    setVerificationResult(null);
    try {
      const [prioRes, patchRes] = await Promise.all([
        fetch(`/api/v1/assessments/${encodeURIComponent(scanId)}/prioritization`),
        fetch(`/api/v1/assessments/${encodeURIComponent(scanId)}/autofixes`),
      ]);

      let loadedFindings: PrioritizedFinding[] = [];
      if (prioRes.ok) {
        const prioData = (await prioRes.json()) as { priorities?: PrioritizedFinding[] };
        loadedFindings = prioData.priorities || [];
        setFindings(loadedFindings);
      }

      let loadedPatches: BackendAutoFixPatch[] = [];
      if (patchRes.ok) {
        const patchData = (await patchRes.json()) as { items?: BackendAutoFixPatch[] };
        loadedPatches = patchData.items || [];
        setPatches(loadedPatches);
      }

      if (loadedFindings.length > 0) {
        const preferred =
          activeFindingId && loadedFindings.some((f) => f.finding_id === activeFindingId)
            ? activeFindingId
            : loadedFindings[0].finding_id;
        setSelectedFindingId(preferred);
        const match = loadedPatches.find((p) => p.finding_id === preferred) || null;
        setActivePatch(match);
      } else {
        setSelectedFindingId('');
        setActivePatch(loadedPatches[0] || null);
      }
    } catch {
      setErrorMsg('Unable to load assessment findings or Auto-Fix patches from backend.');
    }
  }, [activeFindingId]);

  useEffect(() => {
    if (!selectedScanId) return;
    void loadScanFindingsAndPatches(selectedScanId);
  }, [selectedScanId, loadScanFindingsAndPatches]);

  useEffect(() => {
    if (activeFindingId && findings.some((f) => f.finding_id === activeFindingId)) {
      setSelectedFindingId(activeFindingId);
      const match = patches.find((p) => p.finding_id === activeFindingId) || null;
      setActivePatch(match);
    }
  }, [activeFindingId, findings, patches]);

  const handleSelectBackendFinding = (findingId: string) => {
    setSelectedFindingId(findingId);
    setErrorMsg('');
    const matched = patches.find((p) => p.finding_id === findingId) || null;
    setActivePatch(matched);
  };

  const handleGeneratePatch = async () => {
    if (!selectedScanId || !selectedFindingId || generating) return;
    setGenerating(true);
    setErrorMsg('');
    try {
      const res = await fetch(
        `/api/v1/assessments/${encodeURIComponent(selectedScanId)}/findings/${encodeURIComponent(
          selectedFindingId
        )}/autofix`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({}),
        }
      );
      const data = (await res.json()) as BackendAutoFixPatch & { detail?: string; error?: string };
      if (!res.ok) {
        const msg = data.detail || data.error || 'Failed to generate AI Auto-Fix patch.';
        setErrorMsg(msg);
        onShowToast(msg);
        return;
      }
      setActivePatch(data);
      setPatches((prev) => [data, ...prev.filter((p) => p.patch_id !== data.patch_id)]);
      onShowToast('Targeted Auto-Fix patch generated and checked.');
    } catch {
      setErrorMsg('Network error generating Auto-Fix patch.');
    } finally {
      setGenerating(false);
    }
  };

  const handleDecision = async (decision: 'approve' | 'reject') => {
    if (!activePatch) {
      if (decision === 'approve') onApplyFix(selectedFixIndex);
      return;
    }
    if (deciding) return;
    setDeciding(true);
    setErrorMsg('');
    try {
      const res = await fetch(
        `/api/v1/autofixes/${encodeURIComponent(activePatch.patch_id)}/decision`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ decision }),
        }
      );
      const data = (await res.json()) as BackendAutoFixPatch & { detail?: string; error?: string };
      if (!res.ok) {
        const msg = data.detail || data.error || `Failed to ${decision} patch.`;
        setErrorMsg(msg);
        onShowToast(msg);
        return;
      }
      setActivePatch(data);
      setPatches((prev) => prev.map((p) => (p.patch_id === data.patch_id ? data : p)));
      if (decision === 'approve') {
        onShowToast(
          data.resolved_issue
            ? 'Patch approved & applied to downloadable copy (issue resolved).'
            : 'Patch approved for downloadable copy (live site untouched).'
        );
      } else {
        onShowToast('Suggested fix rejected.');
      }
    } catch {
      setErrorMsg(`Network error updating patch decision (${decision}).`);
    } finally {
      setDeciding(false);
    }
  };

  const handleRevalidatePatch = async () => {
    if (!activePatch || validating) return;
    setValidating(true);
    setErrorMsg('');
    try {
      const res = await fetch(
        `/api/v1/autofixes/${encodeURIComponent(activePatch.patch_id)}/validate`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({}),
        }
      );
      const data = (await res.json()) as BackendAutoFixPatch & { detail?: string };
      if (!res.ok) {
        setErrorMsg(data.detail || 'Validation request failed.');
        return;
      }
      setActivePatch(data);
      setPatches((prev) => prev.map((p) => (p.patch_id === data.patch_id ? data : p)));
      onShowToast(`Validation complete: ${data.validation_status.replace(/_/g, ' ')}`);
    } catch {
      setErrorMsg('Network error re-validating patch.');
    } finally {
      setValidating(false);
    }
  };

  const handleDownloadCorrectedHtml = async () => {
    if (selectedScanId && activePatch) {
      try {
        const res = await fetch(
          `/api/v1/assessments/${encodeURIComponent(
            selectedScanId
          )}/autofix-download?patch_id=${encodeURIComponent(activePatch.patch_id)}`
        );
        if (res.ok) {
          const htmlText = await res.text();
          const blob = new Blob([htmlText], { type: 'text/html;charset=utf-8' });
          const url = URL.createObjectURL(blob);
          const a = document.createElement('a');
          a.href = url;
          a.download = `nexagov-remediated-${selectedScanId.slice(0, 8)}.html`;
          document.body.appendChild(a);
          a.click();
          document.body.removeChild(a);
          URL.revokeObjectURL(url);
          onShowToast('Corrected HTML package downloaded (live site untouched)!');
          return;
        }
        if (res.status !== 503) {
          const errData = (await res.json().catch(() => ({}))) as { detail?: string };
          const msg = errData.detail || `Unable to export corrected HTML (${res.status}).`;
          setErrorMsg(msg);
          onShowToast(msg);
          return;
        }
      } catch {
        setErrorMsg('Network error exporting corrected HTML from backend.');
        onShowToast('Network error exporting corrected HTML.');
        return;
      }
    }

    const htmlSnapshot = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>NEXAGOV Remediated Portal Export</title>
  </head>
  <body>
    <header>
      <img src="logo.png" alt="Government Logo" />
      <nav aria-label="Primary navigation">
        <button class="bg-light-primary text-light-on-primary">Portal Services</button>
      </nav>
    </header>
    <main>
      <h1>GIGW 3.0 &amp; WCAG 2.1 AA Remediated Markup</h1>
      <p>Patch preview: ${currentFix.pillLabel}</p>
    </main>
  </body>
</html>`;

    const blob = new Blob([htmlSnapshot], { type: 'text/html;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `nexagov-remediated-fix-${currentFix.id + 1}.html`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    onShowToast('Corrected HTML preview exported!');
  };

  const handleRescanCorrectedHtml = async () => {
    if (!selectedScanId || !activePatch) {
      onNavigate('website-scanner');
      return;
    }
    if (rescanning) return;
    setRescanning(true);
    setErrorMsg('');
    try {
      const approvedPatchIds = patches
        .filter((p) => p.approval_status === 'approved')
        .map((p) => p.patch_id);

      if (approvedPatchIds.length > 0) {
        const verRes = await fetch(
          `/api/v1/assessments/${encodeURIComponent(selectedScanId)}/verify`,
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ patch_ids: approvedPatchIds }),
          }
        );
        const verData = (await verRes.json()) as VerificationSummary & { detail?: string };
        if (!verRes.ok) {
          setErrorMsg(verData.detail || 'Verification re-scan failed.');
          return;
        }
        setVerificationResult(verData);
        setRescanResult(null);
        onShowToast(
          `Verification saved: ${verData.resolved_count} resolved, ${verData.still_failing_count} failing, ${verData.regressions_count} regressions.`
        );
        return;
      }

      const res = await fetch(
        `/api/v1/assessments/${encodeURIComponent(selectedScanId)}/autofix-rescan`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ patch_id: activePatch.patch_id }),
        }
      );
      const data = (await res.json()) as RescanComparison & { detail?: string };
      if (!res.ok) {
        setErrorMsg(data.detail || 'Corrected HTML re-scan failed.');
        return;
      }
      setRescanResult(data);
      onShowToast(
        `Preview re-scan: ${data.after_failed_count} failed (was ${data.before_failed_count}). Approve patch to persist verification.`
      );
    } catch {
      setErrorMsg('Network error re-scanning corrected HTML.');
    } finally {
      setRescanning(false);
    }
  };

  const validationBannerStyle = (statusVal?: string) => {
    switch (statusVal) {
      case 'fix_validated':
        return {
          box: 'bg-success-container border border-success/40',
          icon: 'check_circle',
          iconClass: 'text-success',
          textClass: 'text-on-success-container',
          label: 'Fix validated',
        };
      case 'fix_generated_validation_failed':
        return {
          box: 'bg-light-error-container border border-light-error/45',
          icon: 'error',
          iconClass: 'text-light-error',
          textClass: 'text-light-on-error-container',
          label: 'Fix generated, validation failed',
        };
      case 'manual_verification_required':
        return {
          box: 'bg-warning-container border border-warning/45',
          icon: 'fact_check',
          iconClass: 'text-warning',
          textClass: 'text-on-warning-container',
          label: 'Manual verification required',
        };
      default:
        return {
          box: 'bg-[#0B2D65]/75 border border-[#00D4FF]/40',
          icon: 'info',
          iconClass: 'text-[#00D4FF]',
          textClass: 'text-[#EAF3FF]',
          label: 'Validation not possible',
        };
    }
  };

  const hasBackendFindings = selectedScanId && findings.length > 0;
  const activeOriginalCode = activePatch ? activePatch.original_snippet : currentFix.orig;
  const activePatchedCode = activePatch ? activePatch.patched_snippet : currentFix.fixed;
  const activeClauseTitle = activePatch
    ? `Clause Reference: ${activePatch.clause_citation}`
    : currentFix.clauseTitle;
  const activeExplanation = activePatch ? activePatch.explanation : currentFix.explanation;
  const activeSummaryPoints =
    activePatch && activePatch.summary_points.length > 0
      ? activePatch.summary_points
      : currentFix.summaryPoints;

  const valBanner = activePatch
    ? validationBannerStyle(activePatch.validation_status)
    : validationBannerStyle(currentFix.applied ? 'fix_validated' : 'validation_not_possible');

  return (
    <WorkspaceLayout
      currentPage="auto-fix-studio"
      breadcrumb="NEXAGOV / Auto-Fix Studio"
      subtitle="AI Code Remediation Editor"
      notificationMessage={
        patches.length > 0
          ? `${patches.length} safeguarded Auto-Fix patch(es) persisted for this scan.`
          : 'Targeted HTML/CSS remediation with deterministic validation.'
      }
      onNavigate={onNavigate}
      onShowToast={onShowToast}
      onGlobalSearch={onGlobalSearch}
    >
      {/* Hero Banner + Uploaded Light-Wave & Remediation Diagram */}
      <section className="nexa-navy-panel rounded-xl p-gutter-lg grid grid-cols-1 lg:grid-cols-12 items-center gap-gutter-lg relative overflow-hidden min-h-[190px]">
        <div
          className="pointer-events-none absolute inset-0 z-0"
          style={{
            backgroundImage: `linear-gradient(90deg, rgba(7,21,47,0.72) 0%, rgba(7,21,47,0.28) 46%, rgba(7,21,47,0) 76%), url('${NEXA_IMAGES.bannerAutofix}')`,
            backgroundSize: 'cover',
            backgroundPosition: 'right center',
            backgroundRepeat: 'no-repeat',
          }}
          aria-hidden="true"
        />
        <div className="lg:col-span-10 flex flex-col gap-gutter-sm relative z-10">
          <h1 className="font-display text-display-md text-[#FFFFFF]">Auto-Fix Studio</h1>
          <p className="font-body text-body-lg text-[#EAF3FF] text-pretty">
            Inspect detected issues, compare before/after HTML differences, validate against GIGW
            3.0 checks, and export corrected HTML safely.
          </p>

          {assessments.length > 0 && (
            <div className="flex flex-wrap items-center gap-gutter-sm">
              <select
                value={selectedScanId}
                onChange={(e) => setSelectedScanId(e.target.value)}
                aria-label="Select assessment for Auto-Fix Studio"
                className="rounded-lg border border-[#00D4FF]/40 bg-[#07152F]/90 px-3 py-1.5 font-body text-body-sm text-[#FFFFFF] focus:border-[#00D4FF] focus:outline-none"
              >
                {assessments.map((a) => (
                  <option key={a.scan_id} value={a.scan_id}>
                    {a.target_url}
                  </option>
                ))}
              </select>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-gutter-sm">
            {hasBackendFindings
              ? findings.slice(0, 6).map((f) => {
                  const active = f.finding_id === selectedFindingId;
                  return (
                    <button
                      key={f.finding_id}
                      type="button"
                      onClick={() => handleSelectBackendFinding(f.finding_id)}
                      className={`px-gutter-md py-1.5 rounded-full font-label text-label-sm whitespace-nowrap transition-all ${
                        active
                          ? 'nexa-btn-glow text-[#FFFFFF]'
                          : 'bg-[#FFFFFF]/90 border border-[#087BFF]/35 text-[#07152F] hover:bg-[#FFFFFF]'
                      }`}
                    >
                      {f.priority_rank}. {f.title}
                    </button>
                  );
                })
              : fixes.map((fix, idx) => {
                  const active = idx === selectedFixIndex;
                  return (
                    <button
                      key={fix.id}
                      type="button"
                      onClick={() => onSelectFix(idx)}
                      className={`px-gutter-md py-1.5 rounded-full font-label text-label-sm whitespace-nowrap transition-all ${
                        active
                          ? 'nexa-btn-glow text-[#FFFFFF]'
                          : 'bg-[#FFFFFF]/90 border border-[#087BFF]/35 text-[#07152F] hover:bg-[#FFFFFF]'
                      }`}
                    >
                      {fix.pillLabel}
                    </button>
                  );
                })}
          </div>
        </div>
      </section>

      {errorMsg && (
        <div className="nexa-glass-card rounded-xl px-gutter-md py-3 bg-light-error-container border border-light-error/45 text-light-on-error-container font-body text-body-sm">
          {errorMsg}
        </div>
      )}

      {!hasBackendFindings && (
        <div className="nexa-glass-card rounded-xl px-gutter-md py-2.5 border border-[#087BFF]/30 text-[#07152F] font-body text-body-sm flex flex-wrap items-center justify-between gap-2">
          <span>
            No persisted assessment findings loaded — showing standalone HTML template examples only.
          </span>
          <button
            type="button"
            onClick={() => onNavigate('website-scanner')}
            className="px-3 py-1 rounded-full bg-[#07152F] text-[#FFFFFF] font-label text-label-sm"
          >
            Run Real Assessment
          </button>
        </div>
      )}

      {/* Dark Futuristic Code Editor Panels + Fix Summary */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-md items-stretch">
        <article className="lg:col-span-8 nexa-navy-panel rounded-xl p-gutter-lg flex flex-col justify-between gap-gutter-md text-[#FFFFFF]">
          <div className="flex flex-wrap items-center justify-between gap-gutter-sm">
            <span className="font-title text-title-md text-[#FFFFFF]">Before / After Code Diff</span>
            <div className="flex items-center gap-gutter-xs">
              {activePatch && (
                <button
                  type="button"
                  onClick={() => setShowLineDiff((prev) => !prev)}
                  className="px-gutter-sm py-1 rounded-full bg-[#07152F] border border-[#00D4FF]/40 text-[#EAF3FF] font-label text-label-sm hover:border-[#00D4FF]"
                >
                  {showLineDiff ? 'Side-by-Side View' : 'Line Diff View'}
                </button>
              )}
              <span className="px-gutter-sm py-1 rounded-full bg-[#087BFF]/30 border border-[#00D4FF]/50 text-[#00D4FF] font-label text-label-sm">
                {activePatch
                  ? `+${activePatch.diff_stats.lines_added} / -${activePatch.diff_stats.lines_removed} lines`
                  : 'HTML5 • Highlighted Diff'}
              </span>
            </div>
          </div>

          {showLineDiff && activePatch ? (
            <pre className="rounded-lg bg-[#040D1E] border border-[#087BFF]/60 p-gutter-md font-mono text-mono-md overflow-x-auto max-h-80 overflow-y-auto">
              <code>
                {activePatch.diff_lines.map((line, i) => (
                  <div
                    key={i}
                    className={
                      line.type === 'add'
                        ? 'text-[#86EFAC] bg-[#0F6E33]/20 px-1'
                        : line.type === 'remove'
                        ? 'text-[#FCA5A5] bg-light-error/15 px-1'
                        : 'text-[#CBD5E1] px-1'
                    }
                  >
                    {line.type === 'add' ? '+ ' : line.type === 'remove' ? '- ' : '  '}
                    {line.content}
                  </div>
                ))}
              </code>
            </pre>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-gutter-md">
              <div className="flex flex-col gap-gutter-xs">
                <span className="font-label text-label-md text-[#FCA5A5]">
                  − Original HTML (Untouched Copy)
                </span>
                <pre className="rounded-lg bg-[#040D1E] border border-light-error/60 p-gutter-md font-mono text-mono-md text-[#FCA5A5] overflow-x-auto max-h-72 overflow-y-auto">
                  <code>{activeOriginalCode}</code>
                </pre>
              </div>
              <div className="flex flex-col gap-gutter-xs">
                <span className="font-label text-label-md text-[#00D4FF]">
                  + Proposed AI-Corrected HTML
                </span>
                <pre className="rounded-lg bg-[#040D1E] border-2 border-[#00D4FF] shadow-[0_0_18px_rgba(0,212,255,0.25)] p-gutter-md font-mono text-mono-md text-[#86EFAC] overflow-x-auto max-h-72 overflow-y-auto">
                  <code>{activePatchedCode}</code>
                </pre>
              </div>
            </div>
          )}

          <div className="rounded-lg bg-[#0B2D65]/75 border border-[#087BFF]/45 p-gutter-md flex flex-col gap-1">
            <span className="font-label text-label-md text-[#00D4FF]">{activeClauseTitle}</span>
            <span className="font-body text-body-sm text-[#EAF3FF]">{activeExplanation}</span>
            {activePatch?.expected_improvement && (
              <span className="font-body text-[12px] text-[#86EFAC] pt-1">
                Expected Citizen Impact: {activePatch.expected_improvement}
              </span>
            )}
          </div>

          <div className={`rounded-lg px-gutter-md py-2.5 flex items-center gap-gutter-sm ${valBanner.box}`}>
            <span className={`material-symbols-outlined text-title-md ${valBanner.iconClass}`} aria-hidden="true">
              {valBanner.icon}
            </span>
            <span className={`font-label text-label-md ${valBanner.textClass}`}>
              {activePatch
                ? `${valBanner.label}: ${activePatch.validation_details}`
                : currentFix.applied
                ? 'Applied to local preview copy only (not validated against full scan).'
                : 'Select or generate a patch from an assessment to run deterministic validation.'}
            </span>
          </div>
        </article>

        {/* Right: Actions Panel */}
        <article className="lg:col-span-4 nexa-glass-card rounded-xl p-gutter-lg flex flex-col justify-between gap-gutter-md">
          <div className="flex flex-col gap-gutter-md">
            <div className="flex items-center justify-between gap-2">
              <h2 className="font-headline text-title-lg text-[#07152F]">Fix Summary</h2>
              {activePatch && (
                <span className="px-2.5 py-0.5 rounded-full bg-light-secondary-container text-light-on-secondary-container font-label text-label-sm">
                  {activePatch.approval_status.toUpperCase()}
                </span>
              )}
            </div>

            <div className="flex flex-col gap-gutter-sm">
              {activeSummaryPoints.map((pt) => (
                <div key={pt} className="flex items-center gap-gutter-sm">
                  <span
                    className="material-symbols-outlined text-success text-title-md shrink-0"
                    aria-hidden="true"
                  >
                    check_circle
                  </span>
                  <span className="font-body text-body-md text-[#07152F]">{pt}</span>
                </div>
              ))}
            </div>

            {verificationResult && (
              <div className="p-gutter-sm rounded-lg bg-[#FFFFFF]/90 border border-[#087BFF]/35 text-[12px] font-body text-[#07152F] flex flex-col gap-1">
                <div>
                  <strong>Verification ({verificationResult.certificate_id}):</strong> Score{' '}
                  {verificationResult.before_automated_score ?? 'N/A'}% →{' '}
                  {verificationResult.after_automated_score ?? 'N/A'}%
                </div>
                <div>
                  Resolved: <strong>{verificationResult.resolved_count}</strong> | Still Failing:{' '}
                  <strong>{verificationResult.still_failing_count}</strong> | Regressions:{' '}
                  <strong>{verificationResult.regressions_count}</strong>
                </div>
                <button
                  type="button"
                  onClick={() => onNavigate('reports-verification')}
                  className="self-start text-[#002E92] font-label text-label-sm hover:underline pt-0.5"
                >
                  Open Full Verification Report →
                </button>
              </div>
            )}

            {rescanResult && (
              <div className="p-gutter-sm rounded-lg bg-[#FFFFFF]/85 border border-[#087BFF]/30 text-[12px] font-body text-[#07152F]">
                <strong>Preview HTML Re-scan:</strong> Automated score{' '}
                {rescanResult.before_automated_score ?? 'N/A'}% →{' '}
                {rescanResult.after_automated_score ?? 'N/A'}% | Failed checks:{' '}
                {rescanResult.before_failed_count} → {rescanResult.after_failed_count}.
              </div>
            )}
          </div>

          <div className="flex flex-col gap-gutter-sm">
            {hasBackendFindings && (
              <button
                type="button"
                disabled={generating}
                onClick={() => void handleGeneratePatch()}
                className="inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-2.5 rounded-full bg-[#07152F] text-[#FFFFFF] font-label text-label-md hover:bg-[#0B2D65] transition-colors disabled:opacity-60 whitespace-nowrap"
              >
                <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                  auto_fix_high
                </span>
                <span>{generating ? 'Generating AI Fix...' : 'Generate AI Fix'}</span>
              </button>
            )}

            <button
              type="button"
              disabled={deciding}
              onClick={() => void handleDecision('approve')}
              className="inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-3 rounded-full bg-light-primary nexa-btn-glow text-[#FFFFFF] font-label text-label-md transition-all duration-150 whitespace-nowrap disabled:opacity-60"
            >
              <span>
                {activePatch?.approval_status === 'approved'
                  ? 'Approved for Download Copy'
                  : 'Approve & Apply to Copy'}
              </span>
              <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                check
              </span>
            </button>

            {activePatch && (
              <div className="grid grid-cols-2 gap-gutter-xs">
                <button
                  type="button"
                  disabled={deciding}
                  onClick={() => void handleDecision('reject')}
                  className="inline-flex items-center justify-center gap-1 px-3 py-2 rounded-full bg-light-error-container text-light-on-error-container font-label text-label-sm hover:opacity-90 disabled:opacity-60"
                >
                  <span className="material-symbols-outlined text-title-sm" aria-hidden="true">
                    close
                  </span>
                  <span>Reject</span>
                </button>
                <button
                  type="button"
                  disabled={validating}
                  onClick={() => void handleRevalidatePatch()}
                  className="inline-flex items-center justify-center gap-1 px-3 py-2 rounded-full bg-[#FFFFFF]/90 border border-[#087BFF]/35 text-[#002E92] font-label text-label-sm hover:bg-[#DCE1FF] disabled:opacity-60"
                >
                  <span className="material-symbols-outlined text-title-sm" aria-hidden="true">
                    verified
                  </span>
                  <span>{validating ? 'Checking...' : 'Validate'}</span>
                </button>
              </div>
            )}

            <button
              type="button"
              onClick={() => void handleDownloadCorrectedHtml()}
              className="inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-2.5 rounded-full bg-[#FFFFFF]/90 border border-[#087BFF]/40 text-[#002E92] font-label text-label-md hover:bg-[#DCE1FF] whitespace-nowrap"
            >
              <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                download
              </span>
              <span>Download Corrected HTML</span>
            </button>

            <button
              type="button"
              disabled={rescanning}
              onClick={() => void handleRescanCorrectedHtml()}
              className="inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-2.5 rounded-full bg-[#FFFFFF]/90 border border-[#087BFF]/30 text-[#07152F] font-label text-label-md hover:border-[#087BFF] whitespace-nowrap disabled:opacity-60"
            >
              <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                refresh
              </span>
              <span>
                {rescanning
                  ? 'Re-scanning HTML...'
                  : activePatch
                  ? 'Re-scan Corrected HTML'
                  : 'Re-scan Website'}
              </span>
            </button>
          </div>
        </article>
      </section>
    </WorkspaceLayout>
  );
};
