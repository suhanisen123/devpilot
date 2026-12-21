# DevPilot — AI-Powered Code Review, Security & Complexity Platform

DevPilot is a full-stack Python static analysis and Responsible AI code review platform built with **FastAPI**, **SQLAlchemy 2.0**, **Ruff**, **Bandit**, and **Radon**.

It runs read-only static analysis inside an isolated temporary directory (submitted code is never executed), computes a deterministic **Quality Score (0–100)**, redacts hardcoded secrets before constructing any LLM prompt, and verifies that every AI explanation explicitly cites the exact `rule_id` and `line` number.

---

## Architecture at a Glance

```text
Browser / CI CLI
   │  Authorization: Bearer <HS256 JWT>  OR  X-API-Key: dp_...
   ▼
FastAPI REST API (/api/v1)
   ├── auth.py      Register, Login (PBKDF2-HMAC-SHA256 + JWT), SHA-256 API Keys
   ├── projects.py  Project CRUD & /projects/{id}/analyze
   └── reports.py   Report retrieval & /reports/{id}/explain
         │
         ├── services/analyzer.py      Ruff + Bandit + Radon (tempdir, no exec)
         ├── services/ai_explainer.py  Secret redactor -> Grounded prompt -> Citation gate
         └── database.py               SQLAlchemy 2.0 (SQLite local / PostgreSQL 16 Docker)
```

---

## Quick Start (Local — 1 Command)

```bash
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open `http://127.0.0.1:8000` for the built-in zero-build HTML5/CSS3/Vanilla JS dashboard, or `http://127.0.0.1:8000/docs` for interactive OpenAPI docs.

### Docker Compose (API + PostgreSQL 16)

```bash
docker compose up --build
```

---

## Verified Benchmark Results (`scripts/run_benchmark.py`)

Measured locally on Python 3.13.5 with `ruff 0.17.8`, `bandit 1.9.4`, and `radon 6.0.1`:

| Fixture | Quality Score | Maintainability Index | Avg CC | Issues (H / M / C / L) | Secrets Redacted | Grounding | Scan Latency |
|---|---:|---:|---:|---|---:|---:|---:|
| `clean_service.py` | 99 / 100 | 62.16 | 1.33 | 0 (0 / 0 / 0 / 0) | 0 | 1.00 | 2499.14 ms |
| `insecure_api.py` | 20 / 100 | 66.74 | 1.00 | 9 (4 / 1 / 0 / 4) | 3 | 1.00 | 2289.01 ms |
| `complex_engine.py` | 85 / 100 | 46.68 | 16.00 | 2 (0 / 0 / 2 / 0) | 0 | 1.00 | 2034.26 ms |

- **Median scan latency:** `2289.01 ms`
- **Secret redaction probes caught:** `5/5 (100%)`
- **Citation grounding pass rate:** `11/11 (100%)`

---

## Security & Responsible AI Design

- **Dual Authentication:** HMAC-SHA256 JWT Bearer tokens for interactive sessions (`POST /api/v1/auth/login`) and scoped SHA-256 hashed `X-API-Key` credentials (`dp_...`) for CI/CD automation.
- **No Plaintext Secrets Stored:** Passwords use salted `PBKDF2-HMAC-SHA256` (120,000 iterations); API keys store only a prefix and SHA-256 hash.
- **Safe Static Scanning:** Submitted Python files are written to an isolated `tempfile.TemporaryDirectory` with read-only permissions and analyzed exclusively via `ruff`, `bandit`, and `radon`.
- **Pre-LLM Secret Redactor:** Masks AWS keys, OpenAI/GitHub/Google keys, JWTs, database URI passwords, and hardcoded secret assignments with `[REDACTED_SECRET]` before building any LLM prompt.
- **Citation Verification Gate:** Checks that every generated explanation explicitly cites the exact `rule_id` and `line` number (`grounded: true/false`, `grounding_score`). Supports live Gemini (`GEMINI_API_KEY`) or OpenAI (`OPENAI_API_KEY`) with a deterministic rule-grounded fallback when offline.

---

## Running Tests & Lint

```bash
pytest -q
ruff check app tests scripts
python scripts/run_benchmark.py
```

---

## API Endpoints

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `GET` | `/healthz` | Public | Health check |
| `POST` | `/api/v1/auth/register` | Public | Create user account & return JWT |
| `POST` | `/api/v1/auth/login` | Public | Authenticate & return JWT |
| `GET` | `/api/v1/auth/me` | JWT / API Key | Current authenticated user |
| `POST` | `/api/v1/auth/api-keys` | JWT / API Key | Create scoped `X-API-Key` (shown once) |
| `GET` | `/api/v1/auth/api-keys` | JWT / API Key | List API key metadata (hashes hidden) |
| `DELETE` | `/api/v1/auth/api-keys/{id}` | JWT / API Key | Revoke an API key |
| `GET/POST` | `/api/v1/projects` | JWT / API Key | List / create projects |
| `GET/PATCH/DELETE` | `/api/v1/projects/{id}` | JWT / API Key | Manage owned project |
| `POST` | `/api/v1/projects/{id}/analyze` | JWT / API Key | Run Ruff + Bandit + Radon scan |
| `GET` | `/api/v1/projects/{id}/reports` | JWT / API Key | List scan history for project |
| `GET` | `/api/v1/reports/{id}` | JWT / API Key | Full report with issues & AI notes |
| `POST` | `/api/v1/reports/{id}/explain` | JWT / API Key | Generate secret-redacted, grounded explanations |
