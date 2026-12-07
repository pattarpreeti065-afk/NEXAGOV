# NEXAGOV Python FastAPI Backend

Independent GIGW 3.0 compliance assessment, clause-aware RAG, Gemini AI analysis, safeguarded Auto-Fix, verification, and 17-section PDF reporting backend for **NEXAGOV – Digital Governance Intelligence**.

## Windows PowerShell Quick Start

Run the two servers in separate Windows PowerShell terminals from the project root.

### Terminal 1: Python FastAPI Backend (`http://localhost:8000`)

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
# Edit backend\.env or set in PowerShell:
$env:GEMINI_API_KEY = "YOUR_GEMINI_API_KEY"
$env:CORS_ORIGINS = "http://localhost:3000,http://127.0.0.1:3000"
python scripts/seed_gigw_db.py
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

### Terminal 2: Express API Gateway + Vite Frontend (`http://localhost:3000`)

```powershell
npm install
$env:FASTAPI_BASE_URL = "http://127.0.0.1:8000"
npm run dev
```

Open **http://localhost:3000** in your browser. All frontend `/api/v1/*` requests route through Express on port `3000` to FastAPI on port `8000`.

## Linux / macOS Setup

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Set GEMINI_API_KEY in .env
python3 scripts/seed_gigw_db.py
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

## Required Environment Variables

| Variable | Side | Purpose |
| --- | --- | --- |
| `GEMINI_API_KEY` | Python FastAPI (server-only) | Official Google GenAI SDK key for Gemini analysis, RAG embeddings, chat, and Auto-Fix |
| `DATABASE_URL` | Python FastAPI | SQLite / SQLModel path (`sqlite:///./data/nexagov.db` default) |
| `FASTAPI_BASE_URL` | Node Express Gateway | Upstream FastAPI base URL (`http://127.0.0.1:8000` default) |
| `CORS_ORIGINS` | Python FastAPI | Comma-separated allowed origins (`http://localhost:3000,http://127.0.0.1:3000`) |
| `APP_URL` | Node Express Gateway | Optional external application URL injected by hosting platform |

## Complete Backend API Reference

### Health & Authoritative GIGW 3.0 Rules
- `GET /health`, `GET /api/v1/health` — Service, database, Gemini readiness, and GIGW catalog counts
- `GET /api/v1/rules` — List and filter all 88 official GIGW 3.0 clauses
- `GET /api/v1/rules/summary` — Clause breakdown by chapter, verification type, and risk factors
- `GET /api/v1/rules/risks` — List all 34 Chapter 4 risk factors (`Q1–Q10`, `A1–A9`, `S1–S15`)
- `GET /api/v1/rules/{clause_code}` — Authoritative specification, stakeholder actions, and linked risks
- `GET /api/v1/rag/search?q=...` — Clause-aware RAG retrieval with exact GIGW 3.0 citations
- `POST /api/v1/rag/ingest` — Refresh rules catalog and compute embeddings

### Deterministic Website Assessment & Citizen Lab
- `POST /api/v1/assessments` — Audit a public URL safely (`{ "url": "https://..." }`)
- `POST /api/v1/assessments/html` — Audit uploaded HTML markup safely and persist findings
- `GET /api/v1/assessments` — List persisted assessment runs ordered by recency
- `GET /api/v1/assessments/{scan_id}` — Detailed findings, evidence, outcomes, and limitations
- `GET /api/v1/assessments/{scan_id}/citizen-lab` — Real GIGW 3.0 citizen experience profiles across 6 accessibility/network modes
- `GET /api/v1/assessments/{scan_id}/pdf` — Download 17-section PDF Compliance & Verification Report

### AI Intelligence & Citizen-Impact Prioritisation
- `GET /api/v1/assessments/{scan_id}/prioritization` — Transparent 5-factor citizen-impact priority ranking
- `GET /api/v1/assessments/{scan_id}/findings/{finding_id}/rag` — Evidence-based exact vs semantic GIGW clause lookup
- `POST /api/v1/assessments/{scan_id}/ai-analyze` — Run Gemini + RAG grounded analysis and persist results
- `GET /api/v1/assessments/{scan_id}/findings/{finding_id}/ai-analysis` — Retrieve persisted Gemini explanation
- `POST /api/v1/assessments/{scan_id}/chat`, `GET /api/v1/assessments/{scan_id}/chat` — Assessment-grounded NEXA AI Assistant
- `POST /api/v1/ai/chat` — General GIGW 3.0 RAG-grounded AI chat

### Safeguarded AI Auto-Fix Studio
- `POST /api/v1/assessments/{scan_id}/findings/{finding_id}/autofix` — Generate targeted, deterministically validated fix
- `GET /api/v1/assessments/{scan_id}/autofixes`, `GET /api/v1/autofixes/{patch_id}` — Retrieve persisted patches and diffs
- `POST /api/v1/autofixes/{patch_id}/decision` — Approve (for downloadable copy only) or reject a patch
- `POST /api/v1/autofixes/{patch_id}/validate` — Re-run deterministic GIGW check validation against patched HTML
- `GET /api/v1/assessments/{scan_id}/autofix-download` — Download corrected HTML export without modifying original snapshot
- `POST /api/v1/assessments/{scan_id}/autofix-rescan` — Re-scan corrected HTML deterministically

### Verification, Regressions, Attestations, Dashboard & Reports
- `POST /api/v1/assessments/{scan_id}/verify` — Run before/after verification, classify outcomes, detect regressions
- `GET /api/v1/assessments/{scan_id}/verifications`, `GET /api/v1/verifications` — List verification history
- `GET /api/v1/verifications/{verification_id}` — Full before/after comparison, resolved/unresolved items, regressions
- `GET /api/v1/verifications/{verification_id}/report` — Downloadable HTML verification report
- `GET /api/v1/verifications/{verification_id}/pdf` — Downloadable 17-section PDF verification & assessment report
- `POST /api/v1/assessments/{scan_id}/attestations` — Record human evaluator manual verification sign-off
- `GET /api/v1/dashboard/overview` — Aggregated persisted metrics, chapter breakdowns, and recent runs

## Automated Verification Suites

```bash
python3 backend/scripts/seed_gigw_db.py
python3 backend/tests/test_audit_engine.py
python3 backend/tests/test_milestone3_rag_ai.py
python3 backend/tests/test_milestone4_autofix.py
python3 backend/tests/test_milestone5_verification.py
python3 backend/tests/test_milestone6_production.py
```
