import React, { useCallback, useEffect, useRef, useState } from 'react';
import { AiIntelligenceScreen } from './components/AiIntelligenceScreen';
import { AutoFixStudioScreen } from './components/AutoFixStudioScreen';
import { CitizenExperienceLabScreen } from './components/CitizenExperienceLabScreen';
import { DashboardScreen } from './components/DashboardScreen';
import { HomeScreen } from './components/HomeScreen';
import { ReportsVerificationScreen } from './components/ReportsVerificationScreen';
import { WebsiteScannerScreen } from './components/WebsiteScannerScreen';
import {
  AutoFixItem,
  DetectedIssue,
  INITIAL_FIXES,
  NexaPage,
  ScanRecord,
} from './data/nexagovData';

const VALID_PAGES: NexaPage[] = [
  'home',
  'dashboard',
  'website-scanner',
  'ai-intelligence',
  'auto-fix-studio',
  'citizen-experience-lab',
  'reports-verification',
];

function getInitialPage(): NexaPage {
  const hash = window.location.hash.replace('#', '') as NexaPage;
  return VALID_PAGES.includes(hash) ? hash : 'home';
}

export default function App() {
  const [currentPage, setCurrentPage] = useState<NexaPage>(getInitialPage);
  const [overallScore, setOverallScore] = useState<number>(0);
  const [websitesScannedCount, setWebsitesScannedCount] = useState<number>(0);
  const [passedChecksCount, setPassedChecksCount] = useState<number>(0);
  const [issuesDetectedCount, setIssuesDetectedCount] = useState<number>(0);
  const [resolvedIssuesCount, setResolvedIssuesCount] = useState<number>(0);
  const [remainingIssuesCount, setRemainingIssuesCount] = useState<number>(0);

  const [targetUrl, setTargetUrl] = useState<string>('https://www.india.gov.in');
  const [activeScanId, setActiveScanId] = useState<string>('');
  const [activeFindingId, setActiveFindingId] = useState<string>('');
  const [issues, setIssues] = useState<DetectedIssue[]>([]);
  const [fixes, setFixes] = useState<AutoFixItem[]>(INITIAL_FIXES);
  const [selectedFixIndex, setSelectedFixIndex] = useState<number>(0);
  const [scanRecords, setScanRecords] = useState<ScanRecord[]>([]);
  const [aiInitialPrompt, setAiInitialPrompt] = useState<string>('');
  const [toastMsg, setToastMsg] = useState<string>('');
  const toastTimerRef = useRef<number | null>(null);

  const showToast = useCallback((msg: string) => {
    setToastMsg(msg);
    if (toastTimerRef.current) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => {
      setToastMsg('');
    }, 3000);
  }, []);

  const navigate = useCallback((page: NexaPage) => {
    setCurrentPage(page);
    if (window.location.hash !== `#${page}`) {
      window.history.pushState(null, '', `#${page}`);
    }
    window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
  }, []);

  useEffect(() => {
    const handleHashChange = () => {
      const hash = window.location.hash.replace('#', '') as NexaPage;
      if (VALID_PAGES.includes(hash)) {
        setCurrentPage(hash);
      }
    };
    window.addEventListener('hashchange', handleHashChange);
    return () => window.removeEventListener('hashchange', handleHashChange);
  }, []);

  const handleGlobalSearch = useCallback(
    (query: string) => {
      if (query.startsWith('http://') || query.startsWith('https://')) {
        setTargetUrl(query);
      }
      navigate('website-scanner');
      showToast(`Filtering assessment results for "${query}"`);
    },
    [navigate, showToast]
  );

  const handleSelectPortalToScan = useCallback(
    (url: string, scanId?: string) => {
      setTargetUrl(url);
      if (scanId) {
        setActiveScanId(scanId);
      }
      navigate('website-scanner');
    },
    [navigate]
  );

  const handleScanCompleted = useCallback(
    (payload: {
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
    }) => {
      if (payload.scanId) {
        setActiveScanId(payload.scanId);
      }
      setActiveFindingId(payload.issues[0]?.id || '');
      setIssues(payload.issues);
      setWebsitesScannedCount((c) => c + 1);
      setPassedChecksCount(payload.passedCount ?? 0);
      setIssuesDetectedCount(payload.issues.length);
      setOverallScore(payload.score);

      const newRecord: ScanRecord = {
        id: payload.scanId || `scan-${Date.now()}`,
        dateTime: 'Just now',
        url: payload.url,
        beforeScore: payload.score,
        afterScore: payload.score,
        status: payload.issues.length === 0 ? 'Needs Review' : 'Pending Re-scan',
        certificateId: payload.scanId ? `NX-${payload.scanId.slice(0, 8).toUpperCase()}` : 'LOCAL',
        resolvedCount: 0,
        remainingCount: payload.issues.length,
      };
      setScanRecords((prev) => [
        newRecord,
        ...prev.filter((item) => item.id !== newRecord.id),
      ]);
    },
    []
  );

  const handleAutoFixIssue = useCallback(
    (fixIndex: number, findingId?: string) => {
      setSelectedFixIndex(fixIndex);
      if (findingId) {
        setActiveFindingId(findingId);
      }
      navigate('auto-fix-studio');
    },
    [navigate]
  );

  const handleInspectIssue = useCallback(
    (issue: DetectedIssue) => {
      setAiInitialPrompt(`How should we remediate "${issue.title}" (${issue.clause})?`);
      navigate('ai-intelligence');
    },
    [navigate]
  );

  const handleApplyFix = useCallback(
    (idx: number) => {
      const target = fixes[idx];
      if (!target) return;
      if (target.applied) {
        showToast('Fix is already applied to the local preview.');
        return;
      }
      setFixes((prev) =>
        prev.map((item, i) => (i === idx ? { ...item, applied: true } : item))
      );
      setResolvedIssuesCount((c) => c + 1);
      setRemainingIssuesCount((c) => Math.max(0, c - 1));
      showToast('Preview fix applied locally (run a persisted scan for backend verification).');
    },
    [fixes, showToast]
  );

  return (
    <>
      {currentPage === 'home' && <HomeScreen onNavigate={navigate} />}

      {currentPage === 'dashboard' && (
        <DashboardScreen
          overallScore={overallScore}
          websitesScannedCount={websitesScannedCount}
          passedChecksCount={passedChecksCount}
          issuesDetectedCount={issuesDetectedCount}
          recentScans={scanRecords}
          onNavigate={navigate}
          onSelectPortalToScan={handleSelectPortalToScan}
          onShowToast={showToast}
          onGlobalSearch={handleGlobalSearch}
        />
      )}

      {currentPage === 'website-scanner' && (
        <WebsiteScannerScreen
          activeScanId={activeScanId}
          targetUrl={targetUrl}
          issues={issues}
          onTargetUrlChange={setTargetUrl}
          onScanCompleted={handleScanCompleted}
          onAutoFixIssue={handleAutoFixIssue}
          onInspectIssue={handleInspectIssue}
          onNavigate={navigate}
          onShowToast={showToast}
          onGlobalSearch={handleGlobalSearch}
        />
      )}

      {currentPage === 'ai-intelligence' && (
        <AiIntelligenceScreen
          activeScanId={activeScanId}
          initialPrompt={aiInitialPrompt}
          onClearInitialPrompt={() => setAiInitialPrompt('')}
          onSelectFixFromAi={handleAutoFixIssue}
          onNavigate={navigate}
          onShowToast={showToast}
          onGlobalSearch={handleGlobalSearch}
        />
      )}

      {currentPage === 'auto-fix-studio' && (
        <AutoFixStudioScreen
          activeScanId={activeScanId}
          activeFindingId={activeFindingId}
          fixes={fixes}
          selectedFixIndex={selectedFixIndex}
          onSelectFix={setSelectedFixIndex}
          onApplyFix={handleApplyFix}
          onNavigate={navigate}
          onShowToast={showToast}
          onGlobalSearch={handleGlobalSearch}
        />
      )}

      {currentPage === 'citizen-experience-lab' && (
        <CitizenExperienceLabScreen
          activeScanId={activeScanId}
          onNavigate={navigate}
          onShowToast={showToast}
          onGlobalSearch={handleGlobalSearch}
        />
      )}

      {currentPage === 'reports-verification' && (
        <ReportsVerificationScreen
          activeScanId={activeScanId}
          overallScore={overallScore}
          resolvedIssuesCount={resolvedIssuesCount}
          remainingIssuesCount={remainingIssuesCount}
          scanRecords={scanRecords}
          onNavigate={navigate}
          onShowToast={showToast}
          onGlobalSearch={handleGlobalSearch}
        />
      )}

      {toastMsg && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-6 right-6 z-50 px-gutter-lg py-3 rounded-xl nexa-navy-panel text-[#FFFFFF] font-label text-label-md shadow-2xl"
        >
          {toastMsg}
        </div>
      )}
    </>
  );
}
