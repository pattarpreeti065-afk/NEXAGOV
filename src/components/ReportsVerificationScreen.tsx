import React, { useCallback, useEffect, useState } from 'react';
import { NexaPage, NEXA_IMAGES, ScanRecord } from '../data/nexagovData';
import { WorkspaceLayout } from './WorkspaceLayout';

interface VerificationComparisonItem {
  gigw_clause_code: string | null;
  clause_citation: string;
  title: string;
  check_classification: string;
  verification_status: string;
  regression_type?: string | null;
  before_outcome: string;
  after_outcome: string;
  before_evidence?: string | null;
  after_evidence?: string | null;
  patch_ids: string[];
  reason: string;
}

interface BackendVerificationRun {
  verification_id: string;
  original_scan_id: string;
  rescan_id: string;
  certificate_id: string;
  target_url: string;
  patch_ids: string[];
  comparison_scope_note: string;
  before_automated_score: number | null;
  after_automated_score: number | null;
  before_passed_count: number;
  after_passed_count: number;
  before_failed_count: number;
  after_failed_count: number;
  before_manual_count: number;
  after_manual_count: number;
  before_not_tested_count: number;
  after_not_tested_count: number;
  resolved_count: number;
  still_failing_count: number;
  manual_required_count: number;
  not_tested_count: number;
  validation_not_possible_count: number;
  regressions_count: number;
  verification_status: string;
  resolved_findings: VerificationComparisonItem[];
  unresolved_findings: VerificationComparisonItem[];
  regressions: VerificationComparisonItem[];
  manual_items: VerificationComparisonItem[];
  not_tested_items: VerificationComparisonItem[];
  score_explanation: string;
  certification_disclaimer: string;
  original_snapshot_sha256: string | null;
  corrected_html_sha256: string | null;
  created_at: string;
}

interface BackendAssessmentSummary {
  scan_id: string;
  target_url: string;
  source_type?: string;
  automated_score: number | null;
  checks_passed_count: number;
  checks_failed_count: number;
  checks_manual_required_count: number;
  created_at: string;
}

interface BackendAssessmentFindingDetail {
  finding_id: string;
  gigw_clause_code: string | null;
  clause_citation: string;
  title: string;
  category: string;
  check_outcome: string;
  severity: string;
  check_classification: string;
  evidence?: string | null;
  suggested_remediation: string;
  limitations: string;
}

interface BackendAssessmentDetail {
  scan_id: string;
  target_url: string;
  certification_notice: string;
  created_at: string;
  summary: {
    automated_score: number | null;
    checks_passed_count: number;
    checks_failed_count: number;
    checks_manual_required_count: number;
    checks_not_tested_count: number;
  };
  findings: BackendAssessmentFindingDetail[];
}

interface ReportsVerificationScreenProps {
  activeScanId?: string;
  overallScore: number;
  resolvedIssuesCount: number;
  remainingIssuesCount: number;
  scanRecords: ScanRecord[];
  onNavigate: (page: NexaPage) => void;
  onShowToast: (msg: string) => void;
  onGlobalSearch: (query: string) => void;
}

function formatVerificationStatus(status: string): string {
  switch (status) {
    case 'regressions_detected':
      return 'Regressions Detected';
    case 'partial_remediation':
      return 'Partial Remediation';
    case 'unresolved':
      return 'Unresolved Failures';
    case 'manual_verification_pending':
      return 'Manual Verification Pending';
    case 'all_automated_resolved':
      return 'Automated Checks Resolved';
    default:
      return status.replace(/_/g, ' ');
  }
}

export const ReportsVerificationScreen: React.FC<ReportsVerificationScreenProps> = ({
  activeScanId,
  onNavigate,
  onShowToast,
  onGlobalSearch,
}) => {
  const [verifications, setVerifications] = useState<BackendVerificationRun[]>([]);
  const [assessments, setAssessments] = useState<BackendAssessmentSummary[]>([]);
  const [selectedScanToVerify, setSelectedScanToVerify] = useState<string>(activeScanId || '');
  const [selectedVerification, setSelectedVerification] = useState<BackendVerificationRun | null>(
    null
  );
  const [selectedAssessmentDetail, setSelectedAssessmentDetail] =
    useState<BackendAssessmentDetail | null>(null);
  const [assessmentTab, setAssessmentTab] = useState<
    'failed' | 'passed' | 'manual' | 'not_tested'
  >('failed');
  const [modalTab, setModalTab] = useState<
    'regressions' | 'resolved' | 'unresolved' | 'manual' | 'not_tested'
  >('resolved');
  const [loading, setLoading] = useState<boolean>(true);
  const [loadingDetail, setLoadingDetail] = useState<boolean>(false);
  const [runningVerify, setRunningVerify] = useState<boolean>(false);
  const [downloadingPdf, setDownloadingPdf] = useState<boolean>(false);
  const [attestingClause, setAttestingClause] = useState<string>('');
  const [reviewerName, setReviewerName] = useState<string>('WIM Evaluator');
  const [errorMsg, setErrorMsg] = useState<string>('');

  const loadBackendData = useCallback(async () => {
    setLoading(true);
    setErrorMsg('');
    try {
      const [verRes, assessRes] = await Promise.all([
        fetch('/api/v1/verifications'),
        fetch('/api/v1/assessments?limit=20'),
      ]);

      if (verRes.ok) {
        const verData = (await verRes.json()) as { items?: BackendVerificationRun[] };
        setVerifications(verData.items || []);
      }

      if (assessRes.ok) {
        const assessData = (await assessRes.json()) as { items?: BackendAssessmentSummary[] };
        const urlAssessments = (assessData.items || []).filter(
          (a) => a.source_type !== 'remediated_html'
        );
        setAssessments(urlAssessments);
        if (!selectedScanToVerify && urlAssessments.length > 0) {
          setSelectedScanToVerify(urlAssessments[0].scan_id);
        }
      }
    } catch {
      setErrorMsg('Unable to reach backend verification service.');
    } finally {
      setLoading(false);
    }
  }, [selectedScanToVerify]);

  useEffect(() => {
    void loadBackendData();
  }, [loadBackendData]);

  useEffect(() => {
    if (activeScanId) {
      setSelectedScanToVerify(activeScanId);
    }
  }, [activeScanId]);

  const handleRunVerification = async (scanIdOverride?: string) => {
    const targetScanId = scanIdOverride || selectedScanToVerify || assessments[0]?.scan_id;
    if (!targetScanId) {
      onShowToast('Run a website assessment first before generating verification.');
      onNavigate('website-scanner');
      return;
    }
    if (runningVerify) return;
    setRunningVerify(true);
    setErrorMsg('');
    try {
      const res = await fetch(
        `/api/v1/assessments/${encodeURIComponent(targetScanId)}/verify`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({}),
        }
      );
      const data = (await res.json()) as BackendVerificationRun & { detail?: string; error?: string };
      if (!res.ok) {
        const msg = data.detail || data.error || 'Verification run failed.';
        setErrorMsg(msg);
        onShowToast(msg);
        return;
      }
      setVerifications((prev) => [data, ...prev]);
      setSelectedVerification(data);
      setModalTab(data.regressions_count > 0 ? 'regressions' : 'resolved');
      onShowToast(
        `Verification recorded (${data.resolved_count} resolved, ${data.regressions_count} regressions).`
      );
    } catch {
      setErrorMsg('Network error running verification.');
    } finally {
      setRunningVerify(false);
    }
  };

  const handleInspectVerification = async (v: BackendVerificationRun) => {
    setSelectedAssessmentDetail(null);
    setSelectedVerification(v);
    setModalTab(v.regressions_count > 0 ? 'regressions' : 'resolved');
    try {
      const res = await fetch(`/api/v1/verifications/${encodeURIComponent(v.verification_id)}`);
      if (res.ok) {
        const fresh = (await res.json()) as BackendVerificationRun;
        setSelectedVerification(fresh);
      }
    } catch {
      // Retain list payload if detail refresh fails
    }
  };

  const handleInspectAssessment = async (scanId: string) => {
    if (loadingDetail) return;
    setLoadingDetail(true);
    setSelectedVerification(null);
    setErrorMsg('');
    try {
      const res = await fetch(`/api/v1/assessments/${encodeURIComponent(scanId)}`);
      if (!res.ok) {
        onShowToast('Failed to load assessment details.');
        return;
      }
      const detail = (await res.json()) as BackendAssessmentDetail;
      setSelectedAssessmentDetail(detail);
      setAssessmentTab(detail.summary.checks_failed_count > 0 ? 'failed' : 'manual');
    } catch {
      onShowToast('Network error loading assessment details.');
    } finally {
      setLoadingDetail(false);
    }
  };

  const handleDownloadVerificationReport = async (v?: BackendVerificationRun) => {
    const target = v ?? verifications[0];
    if (!target) {
      onShowToast('No verification run available yet. Run verification on an assessment first.');
      return;
    }
    try {
      const res = await fetch(
        `/api/v1/verifications/${encodeURIComponent(target.verification_id)}/report`
      );
      if (!res.ok) {
        onShowToast('Failed to export backend verification report.');
        return;
      }
      const htmlText = await res.text();
      const blob = new Blob([htmlText], { type: 'text/html;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `nexagov-verification-report-${target.certificate_id}.html`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      onShowToast(`Verification Report (${target.certificate_id}) downloaded.`);
    } catch {
      onShowToast('Network error downloading verification report.');
    }
  };

  const handleDownloadPdfReport = async (
    v?: BackendVerificationRun,
    scanIdOverride?: string
  ) => {
    if (downloadingPdf) return;
    const verificationTarget = v;
    const scanTarget = scanIdOverride || selectedScanToVerify || assessments[0]?.scan_id;

    if (!verificationTarget && !scanTarget) {
      onShowToast('Run a website assessment first before generating a PDF report.');
      return;
    }

    setDownloadingPdf(true);
    setErrorMsg('');
    try {
      const endpoint = verificationTarget
        ? `/api/v1/verifications/${encodeURIComponent(verificationTarget.verification_id)}/pdf`
        : `/api/v1/assessments/${encodeURIComponent(scanTarget)}/pdf`;

      const res = await fetch(endpoint);
      if (!res.ok) {
        const errData = (await res.json().catch(() => ({}))) as {
          detail?: string;
          error?: string;
        };
        const msg =
          errData.detail || errData.error || `Failed to generate PDF report (${res.status}).`;
        setErrorMsg(msg);
        onShowToast(msg);
        return;
      }

      const pdfBlob = await res.blob();
      const url = URL.createObjectURL(pdfBlob);
      const a = document.createElement('a');
      a.href = url;
      const suffix = verificationTarget
        ? verificationTarget.certificate_id
        : scanTarget.slice(0, 8);
      a.download = `nexagov-gigw-assessment-${suffix}.pdf`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      onShowToast(`PDF Compliance Report (${suffix}) downloaded.`);
    } catch {
      const msg = 'Network error generating PDF assessment report.';
      setErrorMsg(msg);
      onShowToast(msg);
    } finally {
      setDownloadingPdf(false);
    }
  };

  const handleAttestManualClause = async (clauseCode: string) => {
    if (!selectedVerification || !clauseCode || attestingClause) return;
    setAttestingClause(clauseCode);
    try {
      const res = await fetch(
        `/api/v1/assessments/${encodeURIComponent(selectedVerification.original_scan_id)}/attestations`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            gigw_clause_code: clauseCode,
            status: 'verified',
            reviewer_name: reviewerName.trim() || 'WIM Evaluator',
            notes: 'Verified by authorized human reviewer inside Verification Report modal.',
          }),
        }
      );
      if (!res.ok) {
        onShowToast('Unable to record human attestation.');
        return;
      }
      onShowToast(`Human attestation saved for GIGW ${clauseCode}. Re-running verification...`);
      await handleRunVerification(selectedVerification.original_scan_id);
    } catch {
      onShowToast('Network error recording manual attestation.');
    } finally {
      setAttestingClause('');
    }
  };

  const latest = verifications[0] ?? null;
  const beforeScoreDisplay =
    latest?.before_automated_score !== null && latest?.before_automated_score !== undefined
      ? `${latest.before_automated_score.toFixed(1)}%`
      : assessments[0]?.automated_score !== null && assessments[0]?.automated_score !== undefined
      ? `${assessments[0].automated_score.toFixed(1)}%`
      : '—';
  const afterScoreDisplay =
    latest?.after_automated_score !== null && latest?.after_automated_score !== undefined
      ? `${latest.after_automated_score.toFixed(1)}%`
      : '—';

  const scoreDelta =
    latest?.before_automated_score !== null &&
    latest?.before_automated_score !== undefined &&
    latest?.after_automated_score !== null &&
    latest?.after_automated_score !== undefined
      ? Number((latest.after_automated_score - latest.before_automated_score).toFixed(1))
      : null;

  const activeTabItems: VerificationComparisonItem[] = selectedVerification
    ? modalTab === 'regressions'
      ? selectedVerification.regressions
      : modalTab === 'resolved'
      ? selectedVerification.resolved_findings
      : modalTab === 'unresolved'
      ? selectedVerification.unresolved_findings
      : modalTab === 'manual'
      ? selectedVerification.manual_items
      : selectedVerification.not_tested_items
    : [];

  return (
    <WorkspaceLayout
      currentPage="reports-verification"
      breadcrumb="NEXAGOV / Reports & Verification"
      subtitle="Verification Runs, Before/After Evidence & Audit Reports"
      notificationMessage={
        latest
          ? `Latest verification (${latest.certificate_id}): ${formatVerificationStatus(
              latest.verification_status
            )}`
          : 'Run deterministic verification against approved Auto-Fix patches.'
      }
      onNavigate={onNavigate}
      onShowToast={onShowToast}
      onGlobalSearch={onGlobalSearch}
    >
      {/* Hero Banner + Uploaded Light-Wave & Reports Verification Diagram */}
      <section className="nexa-navy-panel rounded-xl p-gutter-lg grid grid-cols-1 lg:grid-cols-12 items-center gap-gutter-lg relative overflow-hidden min-h-[190px]">
        <div
          className="pointer-events-none absolute inset-0 z-0"
          style={{
            backgroundImage: `linear-gradient(90deg, rgba(7,21,47,0.72) 0%, rgba(7,21,47,0.28) 46%, rgba(7,21,47,0) 76%), url('${NEXA_IMAGES.bannerReports}')`,
            backgroundSize: 'cover',
            backgroundPosition: 'right center',
            backgroundRepeat: 'no-repeat',
          }}
          aria-hidden="true"
        />
        <div className="lg:col-span-9 flex flex-col items-start gap-gutter-sm relative z-10">
          <h1 className="font-display text-display-md text-[#FFFFFF]">
            Reports &amp; Verification
          </h1>
          <p className="font-body text-body-lg text-[#EAF3FF] text-pretty">
            Compare untouched original snapshots against remediated HTML, detect regressions, and
            export auditable preliminary verification reports.
          </p>
          <div className="flex flex-wrap items-center gap-gutter-sm">
            {assessments.length > 0 && (
              <select
                value={selectedScanToVerify}
                onChange={(e) => setSelectedScanToVerify(e.target.value)}
                aria-label="Select assessment to verify"
                className="rounded-full border border-[#00D4FF]/45 bg-[#07152F]/90 px-4 py-2 font-body text-body-sm text-[#FFFFFF] focus:border-[#00D4FF] focus:outline-none"
              >
                {assessments.map((a) => (
                  <option key={a.scan_id} value={a.scan_id}>
                    {a.target_url} ({a.checks_failed_count} failed)
                  </option>
                ))}
              </select>
            )}
            <button
              type="button"
              disabled={runningVerify}
              onClick={() => void handleRunVerification()}
              className="inline-flex items-center gap-gutter-sm px-gutter-lg py-2.5 rounded-full bg-light-primary nexa-btn-glow text-[#FFFFFF] font-label text-label-md whitespace-nowrap disabled:opacity-60"
            >
              <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                fact_check
              </span>
              <span>{runningVerify ? 'Verifying...' : 'Run Verification'}</span>
            </button>
            <button
              type="button"
              disabled={downloadingPdf}
              onClick={() => void handleDownloadPdfReport(verifications[0], selectedScanToVerify)}
              className="inline-flex items-center gap-gutter-sm px-gutter-lg py-2.5 rounded-full bg-[#FFFFFF]/95 border border-[#00D4FF]/60 text-[#07152F] font-label text-label-md whitespace-nowrap hover:bg-[#FFFFFF] disabled:opacity-60"
            >
              <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                picture_as_pdf
              </span>
              <span>{downloadingPdf ? 'Generating PDF...' : 'Download PDF Report'}</span>
            </button>
            <button
              type="button"
              onClick={() => void handleDownloadVerificationReport()}
              className="inline-flex items-center gap-gutter-sm px-gutter-lg py-2.5 rounded-full bg-[#FFFFFF]/90 border border-[#00D4FF]/50 text-[#07152F] font-label text-label-md whitespace-nowrap hover:bg-[#FFFFFF]"
            >
              <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                download
              </span>
              <span>Export HTML Report</span>
            </button>
          </div>
        </div>
      </section>

      {errorMsg && (
        <div className="nexa-glass-card rounded-xl px-gutter-md py-3 bg-light-error-container border border-light-error/45 text-light-on-error-container font-body text-body-sm">
          {errorMsg}
        </div>
      )}

      {/* Real Before / After Score + Verification Summary */}
      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-gutter-md">
        <article className="nexa-glass-card rounded-xl p-gutter-md flex flex-col gap-1">
          <span className="font-label text-label-md text-[#0B2D65]">
            Automated Score (Before → After)
          </span>
          <span className="font-headline text-headline-md text-[#002E92] tabular-nums">
            {beforeScoreDisplay} → {afterScoreDisplay}
          </span>
          <span className="font-label text-label-sm text-[#0B2D65] tabular-nums">
            {scoreDelta === null
              ? 'Preliminary automated scope only'
              : scoreDelta >= 0
              ? `↑ +${scoreDelta}% deterministic change`
              : `↓ ${scoreDelta}% deterministic change`}
          </span>
        </article>

        <article className="nexa-glass-card rounded-xl p-gutter-md flex flex-col gap-1">
          <span className="font-label text-label-md text-[#0B2D65]">Verified Resolved</span>
          <span className="font-headline text-headline-md text-success tabular-nums">
            {latest ? latest.resolved_count : 0}
          </span>
          <span className="font-label text-label-sm text-[#0B2D65]">
            Proven by deterministic re-scan
          </span>
        </article>

        <article className="nexa-glass-card rounded-xl p-gutter-md flex flex-col gap-1">
          <span className="font-label text-label-md text-[#0B2D65]">
            Remaining / Regressions
          </span>
          <span
            className={`font-headline text-headline-md tabular-nums ${
              latest && latest.regressions_count > 0 ? 'text-light-error' : 'text-warning'
            }`}
          >
            {latest ? latest.still_failing_count : assessments[0]?.checks_failed_count ?? 0}
            {latest && latest.regressions_count > 0
              ? ` (${latest.regressions_count} new)`
              : ''}
          </span>
          <span className="font-label text-label-sm text-[#0B2D65]">
            Manual pending: {latest ? latest.manual_required_count : assessments[0]?.checks_manual_required_count ?? 0}
          </span>
        </article>

        <article className="nexa-navy-panel rounded-xl p-gutter-md flex flex-col gap-1 text-[#FFFFFF]">
          <span className="font-label text-label-md text-[#EAF3FF]">Verification Status</span>
          <span className="font-headline text-title-lg text-[#00D4FF]">
            {latest
              ? formatVerificationStatus(latest.verification_status)
              : 'Pending Verification'}
          </span>
          <span className="font-label text-label-sm text-[#EAF3FF]">
            {latest
              ? `Ref #${latest.certificate_id}`
              : 'No official GIGW certification implied'}
          </span>
        </article>
      </section>

      {latest && (
        <section className="nexa-glass-card rounded-xl px-gutter-lg py-gutter-sm border border-[#087BFF]/25 flex flex-col gap-1">
          <span className="font-label text-label-sm text-[#002E92]">
            Automated Score &amp; Certification Scope Notice
          </span>
          <p className="font-body text-body-sm text-[#0B2D65]">{latest.score_explanation}</p>
          <p className="font-body text-[12px] text-[#515C89]">{latest.certification_disclaimer}</p>
        </section>
      )}

      {/* Verification History Table */}
      <section className="nexa-glass-card rounded-xl p-gutter-lg">
        <div className="flex flex-wrap items-center justify-between gap-gutter-sm pb-gutter-md">
          <h2 className="font-headline text-title-lg text-[#07152F]">
            Verification &amp; Assessment History
          </h2>
          <button
            type="button"
            onClick={() => onNavigate('dashboard')}
            className="font-label text-label-md text-[#002E92] hover:underline whitespace-nowrap"
          >
            View Governance Overview →
          </button>
        </div>

        {loading ? (
          <p className="font-body text-body-md text-[#0B2D65] py-gutter-md">
            Loading persisted verification history...
          </p>
        ) : verifications.length === 0 && assessments.length === 0 ? (
          <div className="py-gutter-md flex flex-col items-start gap-gutter-sm">
            <p className="font-body text-body-md text-[#0B2D65]">
              No assessments or verification runs have been persisted yet.
            </p>
            <button
              type="button"
              onClick={() => onNavigate('website-scanner')}
              className="px-gutter-md py-2 rounded-full bg-light-primary text-[#FFFFFF] font-label text-label-md"
            >
              Start Website Assessment
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#087BFF]/25">
                  <th className="py-2.5 px-gutter-md font-label text-label-md text-[#0B2D65]">
                    Date &amp; Ref
                  </th>
                  <th className="py-2.5 px-gutter-md font-label text-label-md text-[#0B2D65]">
                    Website
                  </th>
                  <th className="py-2.5 px-gutter-md font-label text-label-md text-[#0B2D65]">
                    Before → After
                  </th>
                  <th className="py-2.5 px-gutter-md font-label text-label-md text-[#0B2D65]">
                    Status &amp; Counts
                  </th>
                  <th className="py-2.5 px-gutter-md font-label text-label-md text-[#0B2D65] text-right">
                    Actions
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#087BFF]/15">
                {verifications.map((rec) => {
                  const isError = rec.verification_status === 'regressions_detected';
                  const isSuccess = rec.verification_status === 'all_automated_resolved';
                  const formattedDate = new Date(rec.created_at).toLocaleString();
                  return (
                    <tr key={rec.verification_id} className="hover:bg-[#FFFFFF]/60">
                      <td className="py-3 px-gutter-md font-body text-body-sm text-[#07152F] whitespace-nowrap">
                        <div>{formattedDate}</div>
                        <div className="font-mono text-[11px] text-[#515C89]">
                          {rec.certificate_id}
                        </div>
                      </td>
                      <td className="py-3 px-gutter-md font-mono text-mono-md text-[#002E92]">
                        {rec.target_url}
                      </td>
                      <td className="py-3 px-gutter-md font-title text-title-md text-[#07152F] tabular-nums whitespace-nowrap">
                        {rec.before_automated_score ?? '—'}% → {rec.after_automated_score ?? '—'}%
                      </td>
                      <td className="py-3 px-gutter-md whitespace-nowrap">
                        <span
                          className={`px-gutter-sm py-1 rounded-full font-label text-label-sm ${
                            isError
                              ? 'bg-light-error-container text-light-on-error-container'
                              : isSuccess
                              ? 'bg-success-container text-on-success-container'
                              : 'bg-warning-container text-on-warning-container'
                          }`}
                        >
                          {formatVerificationStatus(rec.verification_status)}
                        </span>
                        <div className="font-body text-[11px] text-[#0B2D65] mt-1">
                          Resolved: {rec.resolved_count} • Failing: {rec.still_failing_count} •
                          Regressions: {rec.regressions_count}
                        </div>
                      </td>
                      <td className="py-3 px-gutter-md text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => void handleInspectVerification(rec)}
                          aria-label={`View verification report for ${rec.target_url}`}
                          className="inline-flex items-center justify-center w-8 h-8 rounded-full bg-[#DCE1FF] text-[#002E92] hover:bg-[#087BFF] hover:text-[#FFFFFF] transition-colors mr-1"
                        >
                          <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                            visibility
                          </span>
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleDownloadVerificationReport(rec)}
                          aria-label={`Download verification HTML report for ${rec.target_url}`}
                          className="inline-flex items-center justify-center w-8 h-8 rounded-full bg-[#DCE1FF] text-[#002E92] hover:bg-[#087BFF] hover:text-[#FFFFFF] transition-colors mr-1"
                        >
                          <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                            download
                          </span>
                        </button>
                        <button
                          type="button"
                          disabled={downloadingPdf}
                          onClick={() => void handleDownloadPdfReport(rec)}
                          aria-label={`Download PDF assessment report for ${rec.target_url}`}
                          className="inline-flex items-center justify-center w-8 h-8 rounded-full bg-[#DCE1FF] text-[#002E92] hover:bg-[#087BFF] hover:text-[#FFFFFF] transition-colors disabled:opacity-60"
                        >
                          <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                            picture_as_pdf
                          </span>
                        </button>
                      </td>
                    </tr>
                  );
                })}

                {assessments
                  .filter(
                    (a) => !verifications.some((v) => v.original_scan_id === a.scan_id)
                  )
                  .map((scan) => (
                    <tr key={scan.scan_id} className="hover:bg-[#FFFFFF]/60">
                      <td className="py-3 px-gutter-md font-body text-body-sm text-[#07152F] whitespace-nowrap">
                        {new Date(scan.created_at).toLocaleString()}
                      </td>
                      <td className="py-3 px-gutter-md font-mono text-mono-md text-[#002E92]">
                        {scan.target_url}
                      </td>
                      <td className="py-3 px-gutter-md font-title text-title-md text-[#07152F] tabular-nums whitespace-nowrap">
                        {scan.automated_score !== null ? `${scan.automated_score}%` : '—'} → Not
                        re-scanned
                      </td>
                      <td className="py-3 px-gutter-md whitespace-nowrap">
                        <span className="px-gutter-sm py-1 rounded-full font-label text-label-sm bg-light-secondary-container text-light-on-secondary-container">
                          Initial Scan Only
                        </span>
                      </td>
                      <td className="py-3 px-gutter-md text-right whitespace-nowrap">
                        <button
                          type="button"
                          disabled={loadingDetail}
                          onClick={() => void handleInspectAssessment(scan.scan_id)}
                          aria-label={`Inspect assessment findings for ${scan.target_url}`}
                          className="inline-flex items-center justify-center w-8 h-8 rounded-full bg-[#DCE1FF] text-[#002E92] hover:bg-[#087BFF] hover:text-[#FFFFFF] transition-colors mr-1 disabled:opacity-60"
                        >
                          <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                            visibility
                          </span>
                        </button>
                        <button
                          type="button"
                          disabled={downloadingPdf}
                          onClick={() => void handleDownloadPdfReport(undefined, scan.scan_id)}
                          aria-label={`Download PDF report for ${scan.target_url}`}
                          className="inline-flex items-center justify-center w-8 h-8 rounded-full bg-[#DCE1FF] text-[#002E92] hover:bg-[#087BFF] hover:text-[#FFFFFF] transition-colors mr-2 disabled:opacity-60"
                        >
                          <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                            picture_as_pdf
                          </span>
                        </button>
                        <button
                          type="button"
                          disabled={runningVerify}
                          onClick={() => void handleRunVerification(scan.scan_id)}
                          className="px-gutter-sm py-1 rounded-full bg-[#07152F] text-[#FFFFFF] font-label text-label-sm hover:bg-[#0B2D65] disabled:opacity-60"
                        >
                          Verify Now
                        </button>
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Verification Inspection Modal */}
      {selectedVerification && (
        <div
          className="fixed inset-0 z-50 bg-[#07152F]/70 backdrop-blur-sm flex items-center justify-center p-gutter-md"
          role="dialog"
          aria-modal="true"
          aria-label={`Verification Report for ${selectedVerification.target_url}`}
        >
          <div className="nexa-glass-card rounded-xl max-w-3xl w-full p-gutter-lg flex flex-col gap-gutter-md bg-[#FFFFFF] max-h-[88vh] overflow-y-auto">
            <div className="flex items-start justify-between gap-gutter-md border-b border-[#087BFF]/20 pb-gutter-sm">
              <div className="flex flex-col">
                <span className="font-label text-label-sm text-[#002E92]">
                  Verification Reference #{selectedVerification.certificate_id} •{' '}
                  {formatVerificationStatus(selectedVerification.verification_status)}
                </span>
                <h3 className="font-headline text-title-lg text-[#07152F]">
                  {selectedVerification.target_url}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setSelectedVerification(null)}
                aria-label="Close verification modal"
                className="w-8 h-8 rounded-full bg-[#DCE1FF] text-[#002E92] flex items-center justify-center hover:bg-[#087BFF] hover:text-[#FFFFFF]"
              >
                <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                  close
                </span>
              </button>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-gutter-sm">
              <div className="p-gutter-sm rounded-lg bg-[#FFFFFF] border border-[#087BFF]/20">
                <span className="font-label text-label-sm text-[#0B2D65] block">
                  Automated Score
                </span>
                <span className="font-headline text-title-lg text-[#002E92] tabular-nums">
                  {selectedVerification.before_automated_score ?? '—'}% →{' '}
                  {selectedVerification.after_automated_score ?? '—'}%
                </span>
              </div>
              <div className="p-gutter-sm rounded-lg bg-[#FFFFFF] border border-[#087BFF]/20">
                <span className="font-label text-label-sm text-[#0B2D65] block">Resolved</span>
                <span className="font-headline text-title-lg text-success tabular-nums">
                  {selectedVerification.resolved_count}
                </span>
              </div>
              <div className="p-gutter-sm rounded-lg bg-[#FFFFFF] border border-[#087BFF]/20">
                <span className="font-label text-label-sm text-[#0B2D65] block">
                  Still Failing
                </span>
                <span className="font-headline text-title-lg text-warning tabular-nums">
                  {selectedVerification.still_failing_count}
                </span>
              </div>
              <div className="p-gutter-sm rounded-lg bg-[#FFFFFF] border border-[#087BFF]/20">
                <span className="font-label text-label-sm text-[#0B2D65] block">
                  New Regressions
                </span>
                <span className="font-headline text-title-lg text-light-error tabular-nums">
                  {selectedVerification.regressions_count}
                </span>
              </div>
            </div>

            <div className="rounded-lg bg-warning-container/60 border border-warning/35 p-gutter-sm text-[12px] text-[#07152F]">
              <strong>Non-Certification Notice:</strong>{' '}
              {selectedVerification.certification_disclaimer}
              <div className="pt-1 text-[#0B2D65]">{selectedVerification.comparison_scope_note}</div>
            </div>

            {/* Category Tabs */}
            <div className="flex flex-wrap items-center gap-gutter-xs">
              {(
                [
                  ['regressions', `Regressions (${selectedVerification.regressions_count})`],
                  ['resolved', `Resolved (${selectedVerification.resolved_count})`],
                  ['unresolved', `Still Failing (${selectedVerification.still_failing_count})`],
                  ['manual', `Manual Review (${selectedVerification.manual_required_count})`],
                  [
                    'not_tested',
                    `Not Tested / Unverifiable (${
                      selectedVerification.not_tested_count +
                      selectedVerification.validation_not_possible_count
                    })`,
                  ],
                ] as const
              ).map(([tabKey, label]) => (
                <button
                  key={tabKey}
                  type="button"
                  onClick={() => setModalTab(tabKey)}
                  className={`px-3 py-1 rounded-full font-label text-label-sm transition-colors ${
                    modalTab === tabKey
                      ? 'bg-[#07152F] text-[#FFFFFF]'
                      : 'bg-[#EEF2FF] text-[#002E92] hover:bg-[#DCE1FF]'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            {modalTab === 'manual' && selectedVerification.manual_items.length > 0 && (
              <div className="flex flex-wrap items-center gap-gutter-xs text-[12px] text-[#0B2D65]">
                <span>Reviewer Sign-off Name:</span>
                <input
                  type="text"
                  value={reviewerName}
                  onChange={(e) => setReviewerName(e.target.value)}
                  className="rounded border border-[#087BFF]/35 px-2 py-1 text-[12px] text-[#07152F]"
                />
              </div>
            )}

            <div className="flex flex-col gap-gutter-xs max-h-60 overflow-y-auto pr-1">
              {activeTabItems.length === 0 ? (
                <p className="font-body text-body-sm text-[#515C89] py-2">
                  No findings in this category.
                </p>
              ) : (
                activeTabItems.map((item, idx) => (
                  <div
                    key={`${item.gigw_clause_code || item.title}-${idx}`}
                    className="p-gutter-sm rounded-lg border border-[#087BFF]/20 bg-[#F8FAFF] flex flex-col gap-1"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-label text-label-sm text-[#002E92]">
                        {item.clause_citation || item.gigw_clause_code || 'GIGW Check'} —{' '}
                        {item.title}
                      </span>
                      <span className="font-mono text-[11px] text-[#07152F]">
                        {item.before_outcome} → {item.after_outcome}
                      </span>
                    </div>
                    <p className="font-body text-[12px] text-[#0B2D65]">{item.reason}</p>
                    {modalTab === 'manual' && item.gigw_clause_code && (
                      <div className="pt-1">
                        <button
                          type="button"
                          disabled={attestingClause === item.gigw_clause_code}
                          onClick={() => void handleAttestManualClause(item.gigw_clause_code!)}
                          className="px-2.5 py-1 rounded-full bg-[#07152F] text-[#FFFFFF] font-label text-[11px] hover:bg-[#0B2D65] disabled:opacity-60"
                        >
                          {attestingClause === item.gigw_clause_code
                            ? 'Recording...'
                            : 'Record Human Verification Sign-Off'}
                        </button>
                      </div>
                    )}
                  </div>
                ))
              )}
            </div>

            <div className="flex items-center justify-between gap-gutter-sm pt-gutter-xs border-t border-[#087BFF]/15">
              <span className="font-mono text-[11px] text-[#515C89] truncate">
                Original SHA-256: {selectedVerification.original_snapshot_sha256?.slice(0, 12) || 'N/A'}
              </span>
              <div className="flex items-center gap-gutter-sm">
                <button
                  type="button"
                  onClick={() => setSelectedVerification(null)}
                  className="px-gutter-md py-2 rounded-full bg-[#FFFFFF] border border-[#087BFF]/30 text-[#07152F] font-label text-label-md"
                >
                  Close
                </button>
                <button
                  type="button"
                  disabled={downloadingPdf}
                  onClick={() => void handleDownloadPdfReport(selectedVerification)}
                  className="inline-flex items-center gap-gutter-xs px-gutter-md py-2 rounded-full bg-[#07152F] text-[#FFFFFF] font-label text-label-md hover:bg-[#0B2D65] disabled:opacity-60"
                >
                  <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                    picture_as_pdf
                  </span>
                  <span>{downloadingPdf ? 'Generating...' : 'Download PDF Report'}</span>
                </button>
                <button
                  type="button"
                  onClick={() => void handleDownloadVerificationReport(selectedVerification)}
                  className="inline-flex items-center gap-gutter-xs px-gutter-md py-2 rounded-full nexa-btn-glow text-[#FFFFFF] font-label text-label-md"
                >
                  <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                    download
                  </span>
                  <span>Download HTML Report</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Individual Initial Assessment Inspection Modal */}
      {selectedAssessmentDetail && (
        <div
          className="fixed inset-0 z-50 bg-[#07152F]/70 backdrop-blur-sm flex items-center justify-center p-gutter-md"
          role="dialog"
          aria-modal="true"
          aria-label={`Assessment Findings for ${selectedAssessmentDetail.target_url}`}
        >
          <div className="nexa-glass-card rounded-xl max-w-3xl w-full p-gutter-lg flex flex-col gap-gutter-md bg-[#FFFFFF] max-h-[88vh] overflow-y-auto">
            <div className="flex items-start justify-between gap-gutter-md border-b border-[#087BFF]/20 pb-gutter-sm">
              <div className="flex flex-col">
                <span className="font-label text-label-sm text-[#002E92]">
                  Assessment #{selectedAssessmentDetail.scan_id.slice(0, 8).toUpperCase()} •{' '}
                  {new Date(selectedAssessmentDetail.created_at).toLocaleString()}
                </span>
                <h3 className="font-headline text-title-lg text-[#07152F]">
                  {selectedAssessmentDetail.target_url}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setSelectedAssessmentDetail(null)}
                aria-label="Close assessment modal"
                className="w-8 h-8 rounded-full bg-[#DCE1FF] text-[#002E92] flex items-center justify-center hover:bg-[#087BFF] hover:text-[#FFFFFF]"
              >
                <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                  close
                </span>
              </button>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-gutter-sm">
              <div className="p-gutter-sm rounded-lg bg-[#FFFFFF] border border-[#087BFF]/20">
                <span className="font-label text-label-sm text-[#0B2D65] block">
                  Automated Score
                </span>
                <span className="font-headline text-title-lg text-[#002E92] tabular-nums">
                  {selectedAssessmentDetail.summary.automated_score ?? '—'}%
                </span>
              </div>
              <div className="p-gutter-sm rounded-lg bg-[#FFFFFF] border border-[#087BFF]/20">
                <span className="font-label text-label-sm text-[#0B2D65] block">Failed</span>
                <span className="font-headline text-title-lg text-light-error tabular-nums">
                  {selectedAssessmentDetail.summary.checks_failed_count}
                </span>
              </div>
              <div className="p-gutter-sm rounded-lg bg-[#FFFFFF] border border-[#087BFF]/20">
                <span className="font-label text-label-sm text-[#0B2D65] block">Passed</span>
                <span className="font-headline text-title-lg text-success tabular-nums">
                  {selectedAssessmentDetail.summary.checks_passed_count}
                </span>
              </div>
              <div className="p-gutter-sm rounded-lg bg-[#FFFFFF] border border-[#087BFF]/20">
                <span className="font-label text-label-sm text-[#0B2D65] block">
                  Manual / Not Tested
                </span>
                <span className="font-headline text-title-lg text-warning tabular-nums">
                  {selectedAssessmentDetail.summary.checks_manual_required_count +
                    selectedAssessmentDetail.summary.checks_not_tested_count}
                </span>
              </div>
            </div>

            <div className="rounded-lg bg-warning-container/60 border border-warning/35 p-gutter-sm text-[12px] text-[#07152F]">
              <strong>Scope &amp; Non-Certification Notice:</strong>{' '}
              {selectedAssessmentDetail.certification_notice}
            </div>

            <div className="flex flex-wrap items-center gap-gutter-xs">
              {(
                [
                  ['failed', `Failed (${selectedAssessmentDetail.summary.checks_failed_count})`],
                  ['passed', `Passed (${selectedAssessmentDetail.summary.checks_passed_count})`],
                  [
                    'manual',
                    `Manual Review (${selectedAssessmentDetail.summary.checks_manual_required_count})`,
                  ],
                  [
                    'not_tested',
                    `Not Tested (${selectedAssessmentDetail.summary.checks_not_tested_count})`,
                  ],
                ] as const
              ).map(([tabKey, label]) => (
                <button
                  key={tabKey}
                  type="button"
                  onClick={() => setAssessmentTab(tabKey)}
                  className={`px-3 py-1 rounded-full font-label text-label-sm transition-colors ${
                    assessmentTab === tabKey
                      ? 'bg-[#07152F] text-[#FFFFFF]'
                      : 'bg-[#EEF2FF] text-[#002E92] hover:bg-[#DCE1FF]'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            <div className="flex flex-col gap-gutter-xs max-h-60 overflow-y-auto pr-1">
              {(() => {
                const outcomeMap = {
                  failed: 'failed',
                  passed: 'passed',
                  manual: 'manual_verification_required',
                  not_tested: 'not_tested',
                } as const;
                const filtered = selectedAssessmentDetail.findings.filter(
                  (f) => f.check_outcome === outcomeMap[assessmentTab]
                );
                if (filtered.length === 0) {
                  return (
                    <p className="font-body text-body-sm text-[#515C89] py-2">
                      No findings in this category.
                    </p>
                  );
                }
                return filtered.map((f) => (
                  <div
                    key={f.finding_id}
                    className="p-gutter-sm rounded-lg border border-[#087BFF]/20 bg-[#F8FAFF] flex flex-col gap-1"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-label text-label-sm text-[#002E92]">
                        {f.clause_citation} — {f.title}
                      </span>
                      <span className="font-mono text-[11px] text-[#07152F]">
                        {f.severity.toUpperCase()} • {f.check_classification}
                      </span>
                    </div>
                    {f.evidence && (
                      <p className="font-body text-[12px] text-[#0B2D65]">
                        <strong>Evidence:</strong> {f.evidence}
                      </p>
                    )}
                    {f.limitations && (
                      <p className="font-body text-[11px] text-[#515C89]">
                        <strong>Scope / Boundary:</strong> {f.limitations}
                      </p>
                    )}
                  </div>
                ));
              })()}
            </div>

            <div className="flex items-center justify-end gap-gutter-sm pt-gutter-xs border-t border-[#087BFF]/15">
              <button
                type="button"
                onClick={() => setSelectedAssessmentDetail(null)}
                className="px-gutter-md py-2 rounded-full bg-[#FFFFFF] border border-[#087BFF]/30 text-[#07152F] font-label text-label-md"
              >
                Close
              </button>
              <button
                type="button"
                disabled={downloadingPdf}
                onClick={() =>
                  void handleDownloadPdfReport(undefined, selectedAssessmentDetail.scan_id)
                }
                className="inline-flex items-center gap-gutter-xs px-gutter-md py-2 rounded-full bg-[#07152F] text-[#FFFFFF] font-label text-label-md hover:bg-[#0B2D65] disabled:opacity-60"
              >
                <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                  picture_as_pdf
                </span>
                <span>{downloadingPdf ? 'Generating...' : 'Download PDF Report'}</span>
              </button>
              <button
                type="button"
                disabled={runningVerify}
                onClick={() => {
                  const id = selectedAssessmentDetail.scan_id;
                  setSelectedAssessmentDetail(null);
                  void handleRunVerification(id);
                }}
                className="inline-flex items-center gap-gutter-xs px-gutter-md py-2 rounded-full nexa-btn-glow text-[#FFFFFF] font-label text-label-md disabled:opacity-60"
              >
                <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                  fact_check
                </span>
                <span>Run Verification</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </WorkspaceLayout>
  );
};
