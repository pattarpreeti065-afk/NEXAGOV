import React, { useCallback, useEffect, useRef, useState } from 'react';
import { NEXA_IMAGES, NexaPage } from '../data/nexagovData';
import { WorkspaceLayout } from './WorkspaceLayout';

interface VerifiedReference {
  clause_code: string;
  title: string;
  citation: string;
  source_page?: number | null;
  wcag_reference?: string | null;
  requirement_text?: string;
  gov_org_action?: string;
  developer_action?: string;
  evaluator_action?: string;
  match_kind?: 'exact' | 'semantic_related' | string;
}

interface ChatMessage {
  id: string;
  role: 'assistant' | 'user' | 'error';
  text: string;
  citedClauses?: VerifiedReference[];
  unsupportedClauses?: string[];
  isAiGenerated?: boolean;
}

interface AssessmentListItem {
  scan_id: string;
  target_url: string;
  status: string;
  summary: {
    automated_score: number | null;
    checks_failed_count: number;
    checks_manual_required_count: number;
  };
  created_at: string;
}

interface CitizenImpactItem {
  finding_id: string;
  scan_id: string;
  gigw_clause_code: string | null;
  clause_citation: string;
  title: string;
  category: string;
  check_outcome: string;
  check_classification: string;
  deterministic_severity: string;
  priority_rank: number;
  priority_score: number;
  priority_tier: string;
  blocks_essential_service: boolean;
  affected_citizen_groups: string[];
  score_breakdown: {
    accessibility_impact: number;
    citizen_reach: number;
    severity_weight: number;
    gigw_importance: number;
    service_blocking: number;
  };
  priority_explanation: string;
}

interface FindingRagEvidence {
  retrieval_mode: string;
  exact_matches: VerifiedReference[];
  semantic_related: VerifiedReference[];
  unsupported_clauses: string[];
}

interface FindingAiAnalysis {
  finding_id: string;
  model_name: string;
  is_ai_generated: boolean;
  deterministic_outcome: string;
  deterministic_severity: string;
  check_classification: string;
  plain_language_explanation: string;
  why_this_matters: string;
  who_is_affected: string;
  recommended_correction: string;
  relevant_gigw_references: VerifiedReference[];
  manual_verification_required: boolean;
  manual_verification_note: string;
  certification_disclaimer: string;
}

interface AiIntelligenceScreenProps {
  activeScanId?: string;
  initialPrompt?: string;
  onClearInitialPrompt?: () => void;
  onSelectFixFromAi: (fixIndex: number, findingId?: string) => void;
  onNavigate: (page: NexaPage) => void;
  onShowToast: (msg: string) => void;
  onGlobalSearch: (query: string) => void;
}

const WELCOME_MESSAGE: ChatMessage = {
  id: 'welcome-rag',
  role: 'assistant',
  text: 'Ask anything about GIGW 3.0 clauses (5.1.x–5.4.x), citizen impact priorities, or evidence-grounded remediation steps.',
};

export const AiIntelligenceScreen: React.FC<AiIntelligenceScreenProps> = ({
  activeScanId,
  initialPrompt,
  onClearInitialPrompt,
  onSelectFixFromAi,
  onNavigate,
  onShowToast,
  onGlobalSearch,
}) => {
  const [messages, setMessages] = useState<ChatMessage[]>([WELCOME_MESSAGE]);
  const [input, setInput] = useState('');
  const [loadingChat, setLoadingChat] = useState(false);

  const [assessments, setAssessments] = useState<AssessmentListItem[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string>(activeScanId || '');
  const [chatSessionId, setChatSessionId] = useState<string | null>(null);

  const [priorities, setPriorities] = useState<CitizenImpactItem[]>([]);
  const [loadingPriorities, setLoadingPriorities] = useState(false);
  const [selectedFindingId, setSelectedFindingId] = useState<string>('');

  const [ragEvidence, setRagEvidence] = useState<FindingRagEvidence | null>(null);
  const [findingAnalysis, setFindingAnalysis] = useState<FindingAiAnalysis | null>(null);
  const [loadingAnalysis, setLoadingAnalysis] = useState(false);
  const [backendStatusNote, setBackendStatusNote] = useState<string>('');
  const [aiErrorNote, setAiErrorNote] = useState<string>('');

  const chatEndRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (activeScanId) {
      setSelectedScanId(activeScanId);
    }
  }, [activeScanId]);

  useEffect(() => {
    if (initialPrompt) {
      setInput(initialPrompt);
      onClearInitialPrompt?.();
    }
  }, [initialPrompt, onClearInitialPrompt]);

  useEffect(() => {
    chatEndRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }, [messages]);

  // Load persisted assessments & fallback catalog RAG references on mount
  useEffect(() => {
    let cancelled = false;

    const bootstrap = async () => {
      try {
        const res = await fetch('/api/v1/assessments?limit=10');
        if (!res.ok) {
          if (!cancelled) {
            setBackendStatusNote(
              'FastAPI compliance backend unavailable; general GIGW guidance active.'
            );
          }
          return;
        }
        const data = (await res.json()) as { items?: AssessmentListItem[] };
        const items = data.items || [];
        if (cancelled) return;
        setAssessments(items);
        setBackendStatusNote('');

        if (!selectedScanId && items.length > 0) {
          setSelectedScanId(items[0].scan_id);
        } else if (items.length === 0) {
          // Load general GIGW 3.0 RAG references from authoritative DB
          const ragRes = await fetch(
            '/api/v1/rag/search?q=5.2.38+5.2.1+5.2.14+language+contrast&top_k=4'
          );
          if (ragRes.ok && !cancelled) {
            const ragData = (await ragRes.json()) as {
              retrieval_mode?: string;
              exact_matches?: VerifiedReference[];
              semantic_related?: VerifiedReference[];
              results?: VerifiedReference[];
            };
            setRagEvidence({
              retrieval_mode: ragData.retrieval_mode || 'clause_aware_lexical',
              exact_matches: ragData.exact_matches || ragData.results || [],
              semantic_related: ragData.semantic_related || [],
              unsupported_clauses: [],
            });
          }
        }
      } catch {
        if (!cancelled) {
          setBackendStatusNote(
            'FastAPI compliance backend unavailable; general GIGW guidance active.'
          );
        }
      }
    };

    void bootstrap();
    return () => {
      cancelled = true;
    };
  }, [selectedScanId]);

  const loadFindingEvidenceAndAnalysis = useCallback(
    async (scanId: string, findingId: string) => {
      setRagEvidence(null);
      setFindingAnalysis(null);
      setAiErrorNote('');

      try {
        const ragRes = await fetch(
          `/api/v1/assessments/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(
            findingId
          )}/rag?top_k=5`
        );
        if (ragRes.ok) {
          const ragJson = (await ragRes.json()) as FindingRagEvidence;
          setRagEvidence(ragJson);
        }

        const aiRes = await fetch(
          `/api/v1/assessments/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(
            findingId
          )}/ai-analysis`
        );
        if (aiRes.ok) {
          const aiJson = (await aiRes.json()) as FindingAiAnalysis;
          setFindingAnalysis(aiJson);
        }
      } catch {
        // Handled cleanly in UI
      }
    },
    []
  );

  // Load prioritization + persisted chat history whenever selectedScanId changes
  useEffect(() => {
    if (!selectedScanId) return;
    let cancelled = false;

    const loadAssessmentContext = async () => {
      setLoadingPriorities(true);
      setAiErrorNote('');
      setChatSessionId(null);

      try {
        const [prioRes, chatRes] = await Promise.all([
          fetch(`/api/v1/assessments/${encodeURIComponent(selectedScanId)}/prioritization`),
          fetch(`/api/v1/assessments/${encodeURIComponent(selectedScanId)}/chat`),
        ]);

        if (prioRes.ok && !cancelled) {
          const prioData = (await prioRes.json()) as { priorities?: CitizenImpactItem[] };
          const list = prioData.priorities || [];
          setPriorities(list);
          if (list.length > 0) {
            setSelectedFindingId(list[0].finding_id);
            void loadFindingEvidenceAndAnalysis(selectedScanId, list[0].finding_id);
          } else {
            setSelectedFindingId('');
            setRagEvidence(null);
            setFindingAnalysis(null);
          }
        }

        if (chatRes.ok && !cancelled) {
          const chatData = (await chatRes.json()) as {
            session_id?: string | null;
            messages?: Array<{
              id: string;
              role: string;
              content: string;
              cited_clauses?: VerifiedReference[];
            }>;
          };
          setChatSessionId(chatData.session_id || null);
          if (chatData.messages && chatData.messages.length > 0) {
            setMessages(
              chatData.messages.map((m) => ({
                id: m.id,
                role: m.role === 'user' ? 'user' : 'assistant',
                text: m.content,
                citedClauses: m.cited_clauses || [],
                isAiGenerated: m.role !== 'user',
              }))
            );
          } else {
            setMessages([WELCOME_MESSAGE]);
          }
        }
      } catch {
        if (!cancelled) {
          setAiErrorNote('Unable to load assessment prioritization from backend.');
        }
      } finally {
        if (!cancelled) {
          setLoadingPriorities(false);
        }
      }
    };

    void loadAssessmentContext();
    return () => {
      cancelled = true;
    };
  }, [selectedScanId, loadFindingEvidenceAndAnalysis]);

  const handleRunGeminiAnalysis = async (findingId?: string) => {
    if (!selectedScanId || loadingAnalysis) return;
    setLoadingAnalysis(true);
    setAiErrorNote('');

    try {
      const res = await fetch(
        `/api/v1/assessments/${encodeURIComponent(selectedScanId)}/ai-analyze`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            finding_ids: findingId ? [findingId] : undefined,
            max_findings: findingId ? 1 : 3,
          }),
        }
      );

      const data = (await res.json()) as {
        detail?: string;
        error?: string;
        analyses?: FindingAiAnalysis[];
      };

      if (!res.ok) {
        const msg =
          data.detail ||
          data.error ||
          'Gemini analysis failed. Verify GEMINI_API_KEY configuration.';
        setAiErrorNote(msg);
        onShowToast(msg);
        return;
      }

      const targetId = findingId || selectedFindingId;
      const matched = data.analyses?.find((a) => a.finding_id === targetId) || data.analyses?.[0];
      if (matched) {
        setFindingAnalysis(matched);
        onShowToast('Gemini + RAG explanation generated.');
      }
    } catch {
      setAiErrorNote('Network error running Gemini finding analysis.');
    } finally {
      setLoadingAnalysis(false);
    }
  };

  const sendMessage = async (overrideText?: string) => {
    const question = (overrideText ?? input).trim();
    if (!question || loadingChat) return;

    const userMsg: ChatMessage = {
      id: `u-${Date.now()}`,
      role: 'user',
      text: question,
    };
    setMessages((prev) => [...prev, userMsg]);
    if (!overrideText) setInput('');
    setLoadingChat(true);

    try {
      const endpoint = selectedScanId
        ? `/api/v1/assessments/${encodeURIComponent(selectedScanId)}/chat`
        : '/api/v1/ai/chat';

      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          message: question,
          session_id: chatSessionId || undefined,
          scan_id: selectedScanId || undefined,
        }),
      });

      // Fallback only when Python FastAPI server is unreachable (503 from Express proxy)
      if (res.status === 503) {
        const proxyBody = (await res.json().catch(() => ({}))) as {
          fastapi_base_url?: string;
          detail?: string;
          error?: string;
        };
        if (proxyBody.fastapi_base_url) {
          const fallbackRes = await fetch('/api/ai-chat', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ message: question }),
          });
          const fallbackData = (await fallbackRes.json()) as {
            reply?: string;
            error?: string;
          };
          if (!fallbackRes.ok || !fallbackData.reply) {
            setMessages((prev) => [
              ...prev,
              {
                id: `err-${Date.now()}`,
                role: 'error',
                text:
                  fallbackData.error ||
                  'Unable to reach Gemini AI service. Verify GEMINI_API_KEY in Settings > Secrets.',
              },
            ]);
          } else {
            setMessages((prev) => [
              ...prev,
              {
                id: `a-${Date.now()}`,
                role: 'assistant',
                text: fallbackData.reply!,
                isAiGenerated: true,
              },
            ]);
          }
          return;
        }
        setMessages((prev) => [
          ...prev,
          {
            id: `err-${Date.now()}`,
            role: 'error',
            text:
              proxyBody.detail ||
              proxyBody.error ||
              'GEMINI_API_KEY is not configured on the backend.',
          },
        ]);
        return;
      }

      const data = (await res.json()) as {
        session_id?: string;
        reply?: string;
        detail?: string;
        error?: string;
        cited_clauses?: VerifiedReference[];
        unsupported_clauses?: string[];
        is_ai_generated?: boolean;
      };

      if (!res.ok || !data.reply) {
        setMessages((prev) => [
          ...prev,
          {
            id: `err-${Date.now()}`,
            role: 'error',
            text:
              data.detail ||
              data.error ||
              'Unable to complete Gemini RAG request. Please verify configuration.',
          },
        ]);
      } else {
        if (data.session_id) setChatSessionId(data.session_id);
        setMessages((prev) => [
          ...prev,
          {
            id: `a-${Date.now()}`,
            role: 'assistant',
            text: data.reply!,
            citedClauses: data.cited_clauses || [],
            unsupportedClauses: data.unsupported_clauses || [],
            isAiGenerated: data.is_ai_generated !== false,
          },
        ]);
      }
    } catch {
      setMessages((prev) => [
        ...prev,
        {
          id: `err-${Date.now()}`,
          role: 'error',
          text: 'Network error communicating with the AI Intelligence endpoint.',
        },
      ]);
    } finally {
      setLoadingChat(false);
    }
  };

  const selectedPriority = priorities.find((p) => p.finding_id === selectedFindingId) || null;
  const topPriorityBadge = priorities[0]?.priority_tier
    ? `${priorities[0].priority_tier} Priority`
    : 'Citizen Impact';

  const mapFindingToAutoFixIndex = (finding: CitizenImpactItem | null): number => {
    if (!finding) return 0;
    const text = `${finding.title} ${finding.gigw_clause_code || ''}`.toLowerCase();
    if (text.includes('lang') || text.includes('5.2.38') || text.includes('5.1.2')) return 1;
    if (text.includes('contrast') || text.includes('5.2.14')) return 2;
    return 0;
  };

  const tierBadgeClass = (tier: string) => {
    switch (tier) {
      case 'Urgent':
        return 'bg-light-error-container text-light-on-error-container';
      case 'High':
        return 'bg-warning-container text-on-warning-container';
      default:
        return 'nexa-icon-glow text-[#002E92]';
    }
  };

  const tierTextClass = (tier: string) => {
    switch (tier) {
      case 'Urgent':
        return 'text-light-error';
      case 'High':
        return 'text-warning';
      default:
        return 'text-[#0B2D65]';
    }
  };

  return (
    <WorkspaceLayout
      currentPage="ai-intelligence"
      breadcrumb="NEXAGOV / AI Intelligence"
      subtitle="Gemini & RAG Guideline Engine"
      notificationMessage={
        priorities.length > 0
          ? `Citizen-impact engine ranked ${priorities.length} prioritized GIGW 3.0 findings.`
          : 'Evidence-based GIGW 3.0 RAG & Gemini analysis ready.'
      }
      onNavigate={onNavigate}
      onShowToast={onShowToast}
      onGlobalSearch={onGlobalSearch}
    >
      {/* Hero + Uploaded Light-Wave & AI Chip Diagram */}
      <section className="nexa-navy-panel rounded-xl p-gutter-lg grid grid-cols-1 lg:grid-cols-12 items-center gap-gutter-lg relative overflow-hidden min-h-[190px]">
        <div
          className="pointer-events-none absolute inset-0 z-0"
          style={{
            backgroundImage: `linear-gradient(90deg, rgba(7,21,47,0.72) 0%, rgba(7,21,47,0.28) 46%, rgba(7,21,47,0) 76%), url('${NEXA_IMAGES.bannerAi}')`,
            backgroundSize: 'cover',
            backgroundPosition: 'right center',
            backgroundRepeat: 'no-repeat',
          }}
          aria-hidden="true"
        />
        <div className="lg:col-span-8 flex flex-col gap-gutter-sm relative z-10">
          <div className="inline-flex items-center gap-gutter-xs self-start px-gutter-md py-1 rounded-full bg-[#087BFF]/25 border border-[#00D4FF]/50">
            <span className="material-symbols-outlined text-[#00D4FF] text-title-md" aria-hidden="true">
              auto_awesome
            </span>
            <span className="font-label text-label-md text-[#00D4FF]">
              Gemini AI Analysis • RAG-Powered GIGW 3.0
            </span>
          </div>
          <h1 className="font-display text-display-md text-[#FFFFFF]">AI Intelligence</h1>
          <p className="font-body text-body-lg text-[#FFFFFF] text-pretty">
            Context-aware recommendations, RAG-verified GIGW guideline citations, and citizen-impact
            prioritization.
          </p>
          {assessments.length > 0 && (
            <div className="flex flex-wrap items-center gap-gutter-sm pt-1">
              <label className="font-label text-label-sm text-[#EAF3FF]">
                Assessment Context:
              </label>
              <select
                value={selectedScanId}
                onChange={(e) => setSelectedScanId(e.target.value)}
                aria-label="Select website assessment context"
                className="rounded-lg border border-[#00D4FF]/40 bg-[#07152F]/90 px-3 py-1.5 font-body text-body-sm text-[#FFFFFF] focus:border-[#00D4FF] focus:outline-none"
              >
                {assessments.map((a) => (
                  <option key={a.scan_id} value={a.scan_id}>
                    {a.target_url} ({a.summary.checks_failed_count} failed)
                  </option>
                ))}
              </select>
            </div>
          )}
        </div>
      </section>

      {backendStatusNote && (
        <div className="nexa-glass-card rounded-xl px-gutter-md py-2.5 border border-warning/40 text-[#07152F] font-body text-body-sm">
          {backendStatusNote}
        </div>
      )}

      {/* 3-Column Glowing AI Grid */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-md items-stretch">
        {/* Left: AI Assistant Chat Interface */}
        <article className="lg:col-span-4 nexa-glass-card rounded-xl p-gutter-lg flex flex-col justify-between gap-gutter-md">
          <div className="flex items-center gap-gutter-sm pb-gutter-sm border-b border-[#087BFF]/20">
            <div className="w-10 h-10 rounded-xl nexa-icon-glow text-[#002E92] flex items-center justify-center shrink-0">
              <span className="material-symbols-outlined text-title-lg" aria-hidden="true">
                smart_toy
              </span>
            </div>
            <div className="flex flex-col">
              <h2 className="font-headline text-title-md text-[#07152F]">NEXA AI Assistant</h2>
              <span className="font-body text-body-sm text-success">
                ● {selectedScanId ? 'Assessment RAG Active' : 'GIGW 3.0 RAG Active'}
              </span>
            </div>
          </div>

          <div className="flex flex-col gap-gutter-sm text-body-sm max-h-72 overflow-y-auto pr-1">
            {messages.map((msg) => {
              if (msg.role === 'user') {
                return (
                  <div
                    key={msg.id}
                    className="p-gutter-sm rounded-lg bg-[#07152F] text-[#FFFFFF] self-end border border-[#00D4FF]/40 font-body text-body-sm max-w-[90%]"
                  >
                    {msg.text}
                  </div>
                );
              }
              if (msg.role === 'error') {
                return (
                  <div
                    key={msg.id}
                    className="p-gutter-sm rounded-lg bg-light-error-container border border-light-error/35 text-light-on-error-container font-body text-body-sm"
                  >
                    {msg.text}
                  </div>
                );
              }
              return (
                <div
                  key={msg.id}
                  className="p-gutter-sm rounded-lg bg-[#FFFFFF]/85 border border-[#087BFF]/25 text-[#07152F] font-body text-body-sm flex flex-col gap-1.5"
                >
                  <div className="whitespace-pre-wrap">{msg.text}</div>
                  {msg.citedClauses && msg.citedClauses.length > 0 && (
                    <div className="flex flex-wrap gap-1 pt-1 border-t border-[#087BFF]/15">
                      {msg.citedClauses.slice(0, 3).map((ref) => (
                        <span
                          key={ref.clause_code}
                          className="px-2 py-0.5 rounded bg-[#087BFF]/10 text-[#002E92] font-mono text-[11px]"
                        >
                          {ref.citation}
                        </span>
                      ))}
                    </div>
                  )}
                  {msg.isAiGenerated && (
                    <span className="font-body text-[11px] text-[#515C89]">
                      AI-generated • Does not alter audit outcomes or certify compliance
                    </span>
                  )}
                </div>
              );
            })}
            {loadingChat && (
              <div className="p-gutter-sm rounded-lg bg-[#FFFFFF]/85 border border-[#087BFF]/25 text-[#002E92] font-body text-body-sm">
                Retrieving authoritative GIGW 3.0 clauses &amp; analyzing evidence...
              </div>
            )}
            <div ref={chatEndRef} />
          </div>

          <div className="flex items-center gap-gutter-sm pt-gutter-xs">
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') void sendMessage();
              }}
              placeholder="Ask Gemini AI about findings or GIGW..."
              className="flex-1 rounded-full border border-[#087BFF]/35 bg-[#FFFFFF]/95 px-gutter-md py-2 font-body text-body-md text-[#07152F] placeholder:text-[#515C89] focus:border-[#00D4FF] focus:outline-none focus:ring-2 focus:ring-[#087BFF]/40"
            />
            <button
              type="button"
              disabled={loadingChat || !input.trim()}
              onClick={() => void sendMessage()}
              aria-label="Send message"
              className="w-10 h-10 rounded-full nexa-btn-glow text-[#FFFFFF] flex items-center justify-center shrink-0 disabled:opacity-60"
            >
              <span className="material-symbols-outlined text-title-md" aria-hidden="true">
                send
              </span>
            </button>
          </div>
        </article>

        {/* Middle: Citizen-Impact-Based Issue Prioritization */}
        <article className="lg:col-span-4 nexa-glass-card rounded-xl p-gutter-md flex flex-col gap-gutter-md">
          <div className="flex items-center justify-between gap-gutter-xs">
            <h2 className="font-headline text-title-md text-[#07152F]">Citizen Impact Priority</h2>
            <span className="shrink-0 px-gutter-sm py-1 rounded-full bg-light-error-container text-light-on-error-container font-label text-label-sm">
              {topPriorityBadge}
            </span>
          </div>

          {loadingPriorities ? (
            <div className="p-gutter-md rounded-xl bg-[#FFFFFF]/85 border border-[#087BFF]/20 font-body text-body-sm text-[#0B2D65]">
              Computing 5-factor citizen impact ranking...
            </div>
          ) : priorities.length === 0 ? (
            <div className="flex flex-col gap-gutter-sm p-gutter-md rounded-xl bg-[#FFFFFF]/85 border border-[#087BFF]/20">
              <span className="font-label text-label-md text-[#07152F]">
                No persisted assessment findings yet
              </span>
              <span className="font-body text-body-sm text-[#0B2D65]">
                Run a portal scan in Website Assessment to rank failed and partially verified GIGW
                3.0 issues by citizen impact.
              </span>
              <button
                type="button"
                onClick={() => onNavigate('website-scanner')}
                className="self-start px-gutter-md py-1.5 rounded-full nexa-btn-glow text-[#FFFFFF] font-label text-label-sm"
              >
                Open Website Assessment
              </button>
            </div>
          ) : (
            <div className="flex flex-col gap-gutter-sm max-h-[320px] overflow-y-auto pr-1">
              {priorities.slice(0, 6).map((item) => {
                const isSelected = item.finding_id === selectedFindingId;
                return (
                  <button
                    key={item.finding_id}
                    type="button"
                    onClick={() => {
                      setSelectedFindingId(item.finding_id);
                      if (selectedScanId) {
                        void loadFindingEvidenceAndAnalysis(selectedScanId, item.finding_id);
                      }
                    }}
                    className={`text-left p-gutter-sm rounded-xl bg-[#FFFFFF]/85 border transition-colors flex items-start gap-gutter-sm ${
                      isSelected
                        ? 'border-[#087BFF] ring-1 ring-[#00D4FF]/50'
                        : 'border-[#087BFF]/20 hover:border-[#087BFF]/60'
                    }`}
                  >
                    <span
                      className={`w-7 h-7 rounded-full ${tierBadgeClass(
                        item.priority_tier
                      )} flex items-center justify-center font-label text-label-sm shrink-0`}
                    >
                      {item.priority_rank}
                    </span>
                    <div className="flex flex-col gap-0.5 min-w-0">
                      <span className="font-label text-label-lg text-[#07152F]">
                        {item.title}
                      </span>
                      <span className={`font-body text-body-sm ${tierTextClass(item.priority_tier)}`}>
                        {item.priority_tier} ({item.priority_score}/100) • Sev:{' '}
                        {item.deterministic_severity.toUpperCase()}
                      </span>
                      <span className="font-body text-[12px] text-[#0B2D65]">
                        {item.affected_citizen_groups.slice(0, 2).join(', ')}
                        {item.blocks_essential_service ? ' • Blocks service' : ''}
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>
          )}

          {selectedPriority && (
            <div className="p-gutter-sm rounded-lg bg-[#FFFFFF]/75 border border-[#087BFF]/20 text-[12px] font-body text-[#0B2D65]">
              {selectedPriority.priority_explanation}
            </div>
          )}
        </article>

        {/* Right: RAG Guideline References + Solutions */}
        <article className="lg:col-span-4 nexa-glass-card rounded-xl p-gutter-lg flex flex-col justify-between gap-gutter-md">
          <div className="flex flex-col gap-gutter-sm">
            <div className="flex items-center justify-between gap-gutter-xs">
              <h2 className="font-headline text-title-md text-[#07152F]">
                RAG Guideline References
              </h2>
              {selectedScanId && selectedFindingId && (
                <button
                  type="button"
                  disabled={loadingAnalysis}
                  onClick={() => void handleRunGeminiAnalysis(selectedFindingId)}
                  className="px-3 py-1 rounded-full bg-light-secondary-container text-light-on-secondary-container hover:bg-[#087BFF] hover:text-[#FFFFFF] font-label text-label-sm transition-colors disabled:opacity-60"
                >
                  {loadingAnalysis ? 'Analyzing...' : 'Explain with Gemini'}
                </button>
              )}
            </div>

            {aiErrorNote && (
              <div className="p-gutter-sm rounded-lg bg-light-error-container border border-light-error/35 text-light-on-error-container font-body text-body-sm">
                {aiErrorNote}
              </div>
            )}

            {findingAnalysis && (
              <div className="p-gutter-sm rounded-lg bg-[#FFFFFF]/90 border border-[#087BFF]/35 flex flex-col gap-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-label text-label-sm text-[#002E92]">
                    Gemini Explanation ({findingAnalysis.model_name})
                  </span>
                  <span className="font-mono text-[11px] text-[#515C89]">
                    Outcome: {findingAnalysis.deterministic_outcome}
                  </span>
                </div>
                <p className="font-body text-body-sm text-[#07152F]">
                  {findingAnalysis.plain_language_explanation}
                </p>
                <p className="font-body text-[12px] text-[#0B2D65]">
                  <strong>Who is affected:</strong> {findingAnalysis.who_is_affected}
                </p>
                <p className="font-body text-[12px] text-success">
                  <strong>Recommended fix:</strong> {findingAnalysis.recommended_correction}
                </p>
                {findingAnalysis.manual_verification_required && (
                  <p className="font-body text-[12px] text-warning">
                    <strong>Manual verification required:</strong>{' '}
                    {findingAnalysis.manual_verification_note}
                  </p>
                )}
              </div>
            )}

            <div className="flex flex-col gap-gutter-sm max-h-64 overflow-y-auto pr-1">
              {(ragEvidence?.exact_matches || []).map((ref) => (
                <button
                  key={`exact-${ref.clause_code}`}
                  type="button"
                  onClick={() =>
                    void sendMessage(
                      `Explain ${ref.citation} ("${ref.title}") and required remediation steps.`
                    )
                  }
                  className="text-left p-gutter-sm rounded-lg bg-[#FFFFFF]/85 border border-[#087BFF]/30 hover:border-[#087BFF]/70 flex flex-col gap-1 transition-colors"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-label text-label-md text-[#002E92]">{ref.citation}</span>
                    <span className="px-2 py-0.5 rounded bg-[#087BFF]/15 text-[#002E92] font-label text-[11px] shrink-0">
                      Exact Match
                    </span>
                  </div>
                  <span className="font-body text-body-sm text-[#07152F]">{ref.title}</span>
                  {ref.developer_action && (
                    <span className="font-body text-[12px] text-success">
                      Developer Action: {ref.developer_action}
                    </span>
                  )}
                </button>
              ))}

              {(ragEvidence?.semantic_related || []).slice(0, 2).map((ref) => (
                <button
                  key={`sem-${ref.clause_code}`}
                  type="button"
                  onClick={() =>
                    void sendMessage(
                      `How does ${ref.citation} ("${ref.title}") relate to this finding?`
                    )
                  }
                  className="text-left p-gutter-sm rounded-lg bg-[#FFFFFF]/80 border border-[#087BFF]/20 hover:border-[#087BFF]/60 flex flex-col gap-1 transition-colors"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-label text-label-md text-[#002E92]">{ref.citation}</span>
                    <span className="px-2 py-0.5 rounded bg-light-secondary-container text-light-on-secondary-container font-label text-[11px] shrink-0">
                      Semantic Related
                    </span>
                  </div>
                  <span className="font-body text-body-sm text-[#0B2D65]">{ref.title}</span>
                </button>
              ))}

              {(!ragEvidence ||
                (ragEvidence.exact_matches.length === 0 &&
                  ragEvidence.semantic_related.length === 0)) && (
                <div className="p-gutter-sm rounded-lg bg-[#FFFFFF]/85 border border-[#087BFF]/20 font-body text-body-sm text-[#0B2D65]">
                  Select a prioritized finding or ask the NEXA AI Assistant to retrieve verified
                  GIGW 3.0 clauses from the manual database.
                </div>
              )}
            </div>
          </div>

          <button
            type="button"
            onClick={() => {
              if (selectedPriority) {
                onSelectFixFromAi(
                  mapFindingToAutoFixIndex(selectedPriority),
                  selectedPriority.finding_id
                );
              } else {
                onNavigate('auto-fix-studio');
              }
            }}
            className="inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-2.5 rounded-full nexa-btn-glow text-[#FFFFFF] font-label text-label-md whitespace-nowrap"
          >
            <span>Send to Auto-Fix Studio</span>
            <span className="material-symbols-outlined text-title-md" aria-hidden="true">
              arrow_forward
            </span>
          </button>
        </article>
      </section>
    </WorkspaceLayout>
  );
};
