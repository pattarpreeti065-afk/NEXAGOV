import React, { useEffect, useState } from 'react';
import { NEXA_IMAGES, NexaPage, SIMULATION_MODES } from '../data/nexagovData';
import { WorkspaceLayout } from './WorkspaceLayout';

interface CitizenLabModeEval {
  mode_id: string;
  clauses_checked: Array<string | null>;
  passed_count: number;
  failed_count: number;
  manual_count: number;
  status_label: string;
  tone: string;
  insight: string;
}

interface CitizenLabResponse {
  scan_id: string;
  target_url: string;
  html_kilobytes: number;
  profiles: CitizenLabModeEval[];
  certification_disclaimer: string;
}

interface AssessmentOption {
  scan_id: string;
  target_url: string;
}

interface CitizenExperienceLabScreenProps {
  activeScanId?: string;
  onNavigate: (page: NexaPage) => void;
  onShowToast: (msg: string) => void;
  onGlobalSearch: (query: string) => void;
}

export const CitizenExperienceLabScreen: React.FC<CitizenExperienceLabScreenProps> = ({
  activeScanId,
  onNavigate,
  onShowToast,
  onGlobalSearch,
}) => {
  const [selectedModeId, setSelectedModeId] = useState<string>('low-vision');
  const [zoom, setZoom] = useState<number>(100);
  const [assessments, setAssessments] = useState<AssessmentOption[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string>(activeScanId || '');
  const [labData, setLabData] = useState<CitizenLabResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string>('');

  useEffect(() => {
    if (activeScanId) {
      setSelectedScanId(activeScanId);
    }
  }, [activeScanId]);

  useEffect(() => {
    let cancelled = false;
    const loadAssessments = async () => {
      try {
        const res = await fetch('/api/v1/assessments?limit=10');
        if (!res.ok) {
          if (!cancelled) {
            setErrorMsg('FastAPI compliance backend unreachable for Citizen Lab telemetry.');
          }
          return;
        }
        const data = (await res.json()) as { items?: AssessmentOption[] };
        const items = data.items || [];
        if (cancelled) return;
        setAssessments(items);
        if (!selectedScanId && items.length > 0) {
          setSelectedScanId(items[0].scan_id);
        }
      } catch {
        if (!cancelled) {
          setErrorMsg('Unable to reach backend Citizen Experience Lab service.');
        }
      }
    };
    void loadAssessments();
    return () => {
      cancelled = true;
    };
  }, [selectedScanId]);

  useEffect(() => {
    if (!selectedScanId) return;
    let cancelled = false;
    const loadLab = async () => {
      setLoading(true);
      setErrorMsg('');
      try {
        const res = await fetch(
          `/api/v1/assessments/${encodeURIComponent(selectedScanId)}/citizen-lab`
        );
        if (!res.ok) {
          if (!cancelled) {
            setErrorMsg('Failed to evaluate Citizen Experience Lab profile for this scan.');
          }
          return;
        }
        const payload = (await res.json()) as CitizenLabResponse;
        if (!cancelled) {
          setLabData(payload);
        }
      } catch {
        if (!cancelled) {
          setErrorMsg('Network error retrieving Citizen Experience Lab metrics.');
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    };
    void loadLab();
    return () => {
      cancelled = true;
    };
  }, [selectedScanId]);

  const activeMode =
    SIMULATION_MODES.find((m) => m.id === selectedModeId) ?? SIMULATION_MODES[0];
  const backendEval = labData?.profiles.find((p) => p.mode_id === selectedModeId) ?? null;

  const adjustZoom = (delta: number) => {
    setZoom((prev) => Math.min(150, Math.max(80, prev + delta)));
  };

  const getPreviewFilterStyle = (): React.CSSProperties => {
    if (selectedModeId === 'low-vision') {
      return { filter: 'blur(0.45px) contrast(1.06)' };
    }
    if (selectedModeId === 'color-blindness') {
      return { filter: 'saturate(0.42) hue-rotate(18deg)' };
    }
    if (selectedModeId === 'low-bandwidth') {
      return { filter: 'grayscale(0.35)' };
    }
    return {};
  };

  const toneBoxClass = (tone?: string) => {
    if (tone === 'error') {
      return 'bg-light-error-container/80 border border-light-error/35 text-light-on-error-container';
    }
    if (tone === 'warning') {
      return 'bg-warning-container/80 border border-warning/35 text-on-warning-container';
    }
    return 'bg-success-container/75 border border-success/30 text-on-success-container';
  };

  const toneIconName = (tone?: string) => {
    if (tone === 'error') return 'error';
    if (tone === 'warning') return 'fact_check';
    return 'check_circle';
  };

  return (
    <WorkspaceLayout
      currentPage="citizen-experience-lab"
      breadcrumb="NEXAGOV / Citizen Experience Lab"
      subtitle="Interactive Accessibility Simulator"
      notificationMessage={
        labData
          ? `Evaluating ${labData.target_url} across 6 citizen accessibility profiles.`
          : 'Select or run an assessment to inspect real citizen experience barriers.'
      }
      onNavigate={onNavigate}
      onShowToast={onShowToast}
      onGlobalSearch={onGlobalSearch}
    >
      {/* Hero Banner + Uploaded Light-Wave & Citizen Accessibility Diagram */}
      <section className="nexa-navy-panel rounded-xl p-gutter-lg grid grid-cols-1 lg:grid-cols-12 items-center gap-gutter-lg relative overflow-hidden min-h-[190px]">
        <div
          className="pointer-events-none absolute inset-0 z-0"
          style={{
            backgroundImage: `linear-gradient(90deg, rgba(7,21,47,0.72) 0%, rgba(7,21,47,0.28) 46%, rgba(7,21,47,0) 76%), url('${NEXA_IMAGES.bannerCitizen}')`,
            backgroundSize: 'cover',
            backgroundPosition: 'right center',
            backgroundRepeat: 'no-repeat',
          }}
          aria-hidden="true"
        />
        <div className="lg:col-span-9 flex flex-col gap-gutter-sm relative z-10">
          <h1 className="font-display text-display-md text-[#FFFFFF]">
            Citizen Experience Lab
          </h1>
          <p className="font-body text-body-lg text-[#EAF3FF] text-pretty">
            Evaluate how your government website performs across 6 real-world citizen accessibility
            and network conditions using persisted GIGW 3.0 audit findings.
          </p>
          {assessments.length > 0 && (
            <div className="flex flex-wrap items-center gap-gutter-sm pt-1">
              <label className="font-label text-label-sm text-[#EAF3FF]">
                Assessed Portal:
              </label>
              <select
                value={selectedScanId}
                onChange={(e) => setSelectedScanId(e.target.value)}
                aria-label="Select assessed website for Citizen Experience Lab"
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
        </div>
      </section>

      {errorMsg && (
        <div className="nexa-glass-card rounded-xl px-gutter-md py-3 bg-light-error-container border border-light-error/45 text-light-on-error-container font-body text-body-sm">
          {errorMsg}
        </div>
      )}

      {/* 6 Simulation Modes */}
      <section className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-gutter-sm">
        {SIMULATION_MODES.map((mode) => {
          const isSelected = mode.id === selectedModeId;
          const modeEval = labData?.profiles.find((p) => p.mode_id === mode.id);
          return (
            <button
              key={mode.id}
              type="button"
              onClick={() => setSelectedModeId(mode.id)}
              className={`cursor-pointer rounded-xl p-gutter-md flex flex-col items-center text-center gap-gutter-xs transition-all ${
                isSelected ? 'nexa-sim-active' : 'nexa-glass-card'
              }`}
            >
              <span
                className={`w-9 h-9 rounded-full flex items-center justify-center ${mode.iconBgClass}`}
              >
                <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                  {mode.icon}
                </span>
              </span>
              <span className="font-label text-label-md text-[#07152F]">{mode.label}</span>
              <span className="font-body text-body-sm text-[#0B2D65]">
                {modeEval ? modeEval.status_label : mode.sublabel}
              </span>
            </button>
          );
        })}
      </section>

      {/* Luminous Website Preview Frame + Citizen-Impact Insights */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-md items-stretch">
        <article className="lg:col-span-7 nexa-glass-card rounded-xl p-gutter-lg flex flex-col gap-gutter-md">
          <div className="flex flex-wrap items-center justify-between gap-gutter-sm">
            <span className="font-title text-title-md text-[#07152F]">
              Preview ({activeMode.previewTitle})
            </span>
            <div className="flex items-center gap-gutter-xs">
              <button
                type="button"
                onClick={() => adjustZoom(-10)}
                className="px-2 py-0.5 rounded bg-[#FFFFFF] border border-[#087BFF]/30 font-label text-label-sm text-[#002E92] hover:bg-[#DCE1FF]"
              >
                A-
              </button>
              <span className="font-label text-label-sm text-[#07152F] tabular-nums w-11 text-center">
                {zoom}%
              </span>
              <button
                type="button"
                onClick={() => adjustZoom(10)}
                className="px-2 py-0.5 rounded bg-[#FFFFFF] border border-[#087BFF]/30 font-label text-label-sm text-[#002E92] hover:bg-[#DCE1FF]"
              >
                A+
              </button>
            </div>
          </div>

          <div
            className={`relative rounded-xl overflow-hidden nexa-navy-panel text-[#FFFFFF] p-gutter-xl transition-all duration-200 ${
              selectedModeId === 'mobile' ? 'max-w-[390px] mx-auto w-full' : 'w-full'
            }`}
            style={getPreviewFilterStyle()}
          >
            {selectedModeId !== 'low-bandwidth' && (
              <img
                src={NEXA_IMAGES.dashboardBannerParliament}
                alt="Digital India portal preview"
                referrerPolicy="no-referrer"
                className="absolute inset-0 w-full h-full object-cover opacity-35"
              />
            )}
            <div className="absolute inset-0 bg-gradient-to-r from-[#07152F]/90 via-[#0B2D65]/75 to-[#07152F]/55" />

            <div
              className="relative z-10 flex flex-col gap-gutter-xs transition-transform duration-150 origin-left"
              style={{ transform: `scale(${zoom / 100})` }}
            >
              {selectedModeId === 'screen-reader' && (
                <div className="flex flex-wrap gap-1.5 mb-1">
                  <span className="px-2 py-0.5 rounded bg-[#00D4FF]/20 border border-[#00D4FF]/50 font-mono text-[11px] text-[#00D4FF]">
                    GIGW 5.2.1 • 5.2.38 • ARIA
                  </span>
                  <span className="px-2 py-0.5 rounded bg-[#00D4FF]/20 border border-[#00D4FF]/50 font-mono text-[11px] text-[#00D4FF]">
                    {backendEval
                      ? `${backendEval.passed_count} Passed / ${backendEval.failed_count} Failed`
                      : 'Awaiting scan'}
                  </span>
                </div>
              )}

              <span
                className={`font-headline text-headline-md text-[#FFFFFF] ${
                  selectedModeId === 'keyboard-only'
                    ? 'ring-2 ring-[#00D4FF] rounded px-1.5 w-fit'
                    : ''
                }`}
              >
                {labData?.target_url || 'No Portal Selected'}
              </span>
              <span className="font-body text-body-md text-[#00D4FF]">
                Citizen Accessibility Simulation ({activeMode.label})
              </span>

              {selectedModeId === 'keyboard-only' && (
                <div className="flex items-center gap-2 pt-2">
                  <span className="px-2.5 py-1 rounded bg-[#087BFF]/30 ring-2 ring-[#00D4FF] font-label text-label-sm text-[#FFFFFF]">
                    Tab Order &amp; Focus Rings (GIGW 5.2.15)
                  </span>
                  <span className="px-2.5 py-1 rounded bg-[#087BFF]/20 border border-[#00D4FF]/40 font-label text-label-sm text-[#EAF3FF]">
                    {backendEval
                      ? `${backendEval.manual_count} Manual Focus Check(s)`
                      : 'Keyboard Audit'}
                  </span>
                </div>
              )}

              {selectedModeId === 'low-bandwidth' && (
                <span className="font-mono text-[11px] text-[#86EFAC] pt-1">
                  {labData
                    ? `Measured HTML payload: ${labData.html_kilobytes} KB`
                    : 'Run a portal scan to measure HTML payload size'}
                </span>
              )}
            </div>
          </div>
        </article>

        <article className="lg:col-span-5 nexa-glass-card rounded-xl p-gutter-lg flex flex-col justify-between gap-gutter-md">
          <div className="flex flex-col gap-gutter-sm">
            <h2 className="font-headline text-title-lg text-[#07152F]">Citizen-Impact Insights</h2>
            {loading ? (
              <p className="font-body text-body-md text-[#0B2D65]">
                Loading real GIGW 3.0 simulation profile...
              </p>
            ) : backendEval ? (
              <>
                <p className="font-body text-body-md text-[#0B2D65]">{backendEval.insight}</p>
                {backendEval.clauses_checked.length > 0 && (
                  <div className="flex flex-wrap gap-1.5">
                    {backendEval.clauses_checked.map((code) => (
                      <span
                        key={code}
                        className="px-2 py-0.5 rounded bg-[#087BFF]/10 text-[#002E92] font-mono text-[11px]"
                      >
                        GIGW {code}
                      </span>
                    ))}
                  </div>
                )}
                <div
                  className={`flex items-center gap-gutter-sm p-gutter-sm rounded-lg ${toneBoxClass(
                    backendEval.tone
                  )}`}
                >
                  <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                    {toneIconName(backendEval.tone)}
                  </span>
                  <span className="font-label text-label-md">
                    {backendEval.status_label} — {backendEval.passed_count} passed,{' '}
                    {backendEval.failed_count} failed, {backendEval.manual_count} manual review
                  </span>
                </div>
                <span className="font-body text-[11px] text-[#515C89]">
                  {labData?.certification_disclaimer}
                </span>
              </>
            ) : (
              <div className="flex flex-col gap-2">
                <p className="font-body text-body-md text-[#0B2D65]">
                  No persisted website assessment selected yet. Run a scan in Website Assessment to
                  evaluate real citizen experience barriers.
                </p>
                <button
                  type="button"
                  onClick={() => onNavigate('website-scanner')}
                  className="self-start px-gutter-md py-1.5 rounded-full bg-[#07152F] text-[#FFFFFF] font-label text-label-sm"
                >
                  Start Assessment
                </button>
              </div>
            )}
          </div>

          <button
            type="button"
            onClick={() => {
              onShowToast(`Opening Reports & Verification for ${activeMode.previewTitle}.`);
              onNavigate('reports-verification');
            }}
            className="inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-2.5 rounded-full nexa-btn-glow text-[#FFFFFF] font-label text-label-md whitespace-nowrap"
          >
            <span>Open Verification &amp; PDF Reports</span>
            <span className="material-symbols-outlined text-title-md" aria-hidden="true">
              arrow_forward
            </span>
          </button>
        </article>
      </section>
    </WorkspaceLayout>
  );
};
