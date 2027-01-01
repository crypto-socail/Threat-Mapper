# ThreatMapper v2

ThreatMapper v2 is a multi-tenant Threat Intelligence, Continuous IOC Monitoring, Static File Malware Inspection, and SIEM Orchestration platform built with **FastAPI**, **SQLAlchemy (PostgreSQL / SQLite)**, and **React 19**.

---

## Features

- **5 Parallel OSINT Threat Intelligence Connectors**: Concurrent asynchronous enrichment across **VirusTotal v3**, **AbuseIPDB v2**, **URLhaus (abuse.ch)**, **MISP**, and **Have I Been Pwned (HIBP) v3** for IPv4/IPv6, domains, URLs, MD5/SHA-1/SHA-256 hashes, and emails.
  - **URLhaus** routes 32-char MD5 (`md5_hash`) and 64-char SHA-256 (`sha256_hash`) payloads cleanly and skips unsupported SHA-1 hashes as `not_applicable`.
  - **MISP** queries `/attributes/restSearch` with dynamic hash attribute typing (`md5`, `sha1`, `sha256`).
- **Per-Provider Rate Limiting & 429 Backoff**: Configurable async rate limiters (`VT_RPM`, `ABUSEIPDB_RPM`, `URLHAUS_RPM`, `MISP_RPM`, `HIBP_RPM`) with bounded exponential backoff and `Retry-After` honoring on `429` / `5xx` / transient network errors (no retries on `400`/`401`/`403`/`404`).
- **Resilient Weighted Risk Scoring & Unknown Verdict Handling**:
  - Dynamically normalizes risk scores (`0–100`) across applicable, error-free feeds with a **strong-signal floor** (`max_flagged_score * 0.85`) so clean feeds never mask a high-confidence detection.
  - Returns `verdict: "unknown"` (`confidence_score: 0.0`) if all applicable feeds fail or time out—never falsely reporting `"benign"`, never caching `"unknown"` results, and never exporting `"unknown"` indicators to Wazuh.
- **Tenant-Isolated IOC Cache & Plain-English Summaries**: Scopes `IOCRecord` cache rows by `(org_id, ioc_value)` (default `IOC_CACHE_TTL_MINUTES=60`, with `force_refresh` override) so private MISP events and uploaded file metadata never leak across organizations.
- **Static File Malware Inspection & Optional VT Sandbox Upload**: Streams uploaded files in **64 KB chunks up to 32 MB** (rejecting empty files with `400` and oversized payloads early with `413`, releasing spool handles immediately) to compute MD5/SHA-1/SHA-256, detect magic-byte file types (PE, ELF, PDF, ZIP/Office/APK, PNG, JPEG), measure Shannon entropy (`>= 7.2` flags likely packed/encrypted binaries), and optionally submit unknown samples to VirusTotal. Raw file contents are discarded immediately and never saved to application storage or the database (FastAPI/Starlette multipart parsing may use OS temporary spooling for payloads above Starlette's spool threshold).
- **Per-Company Watchlist Monitoring & Escalation-Only Alerting**:
  - Tracks `last_verdict` and `last_score` independently per organization on `WatchlistRecord`, with per-record and per-connector exception isolation in `scan_watchlist()`.
  - Raises `AlertRecord`s and pushes SIEM alerts **only when severity escalates** (preserving existing verdicts during transient `"unknown"` feed outages), with analyst alert acknowledgment (`PATCH /api/alerts/{id}/acknowledge`).
- **Standalone Worker & Splunk HEC Delivery Retries**:
  - Supports running background scans embedded in FastAPI (`ENABLE_EMBEDDED_SCHEDULER=true` for single-process local dev) or decoupled via `python backend/worker.py` (daemon or `--once` cron mode with `ENABLE_EMBEDDED_SCHEDULER=false` on web workers).
  - Retries transient Splunk HEC failures (`429`, `5xx`, timeouts, connection errors) with exponential backoff while failing fast on `400`/`401`/`403`.
- **90-Day Automated Data Retention**: Daily midnight cleanup job purges stale `ioc_records` and `alert_records` older than 90 days while retaining organizations, users, SIEM configs, and active watchlists.
- **SIEM Integrations (Splunk Push & Wazuh Pull)**:
  - **Splunk Push**: Pushes escalated detections to Splunk HEC, with opt-in `APPROVED_SIEM_HOSTS` / `APPROVED_SIEM_CIDRS` allowlists for approved internal Splunk servers while unconditionally blocking cloud metadata / link-local IPs (`169.254.0.0/16`, `fe80::/10`, `metadata.google.internal`).
  - **Wazuh Pull**: Exposes `GET /api/feed` authenticated via **revocable long-term Feed API Keys** (`X-API-Key`, stored as SHA-256 hashes via `/api/organizations/{org_id}/feed-keys`) or Bearer JWT.
- **Threat Intelligence Exports**: Generates escaped **STIX 2.1 JSON** bundles (supporting IPv4 `ipv4-addr:value`, IPv6 `ipv6-addr:value`, and quoted `file:hashes.'SHA-256'` / `'SHA-1'` / `MD5`) and downloadable **CSV** watchlist reports.
- **Multi-Tenant Security & Invite/Approval Onboarding**:
  - **Fail-Fast Secrets**: Startup validates `JWT_SECRET_KEY` and distinct `SIEM_ENCRYPTION_KEY` (>= 32 chars, no placeholders).
  - **Fail-Closed Org Creation**: `POST /api/organizations` requires a configured `ORG_CREATION_SECRET` (>= 16 chars) via constant-time `X-Admin-Key` check (`503` if unconfigured, `403` if invalid) and returns a 7-day single-use `initial_admin_invite_token`.
  - **Invite-Only / Admin-Approval Registration**: Registering with an invite token activates the user immediately with the invite's role; self-registering without an invite creates an inactive `analyst` (`202 pending_approval`, no JWT) until an org admin approves via `PATCH /api/users/{user_id}/approve`.
  - **Encryption & Auth**: **bcrypt** password hashing, **HS256 JWT** Bearer auth, **Fernet** encryption at rest for SIEM tokens, and configurable **CORS** origin allowlisting.
- **React 19 SOC Web Dashboard**: Dark-themed frontend built with TanStack Router, TanStack Query, Tailwind CSS v4, Radix UI, and Recharts.

---

## Project Structure

```text
Threat-Mapper/
├── backend/
│   ├── main.py           # FastAPI app, CORS, lifespan hook, and all 25 REST endpoints
│   ├── worker.py         # Standalone background worker (daemon & --once modes)
│   ├── engine.py         # IOC validation, weighted scoring + floor, file inspection, context & summary
│   ├── connectors.py     # Async OSINT connectors + ProviderRateLimiter + 429 retry backoff
│   ├── jobs.py           # APScheduler 3-min watchlist scanner & daily 90-day retention cleanup
│   ├── siem.py           # SSRF-validated Splunk HEC push client with exponential-backoff retries
│   ├── auth.py           # Fail-fast secret validation, bcrypt, JWT, Feed API keys, Fernet, SSRF allowlist
│   ├── models.py         # SQLAlchemy ORM models (organizations, users, organization_invites, feed_api_keys, siem_configs, ioc_records, watchlist_records, alert_records)
│   └── database.py       # SQLAlchemy engine & session factory (PostgreSQL / SQLite)
├── frontend/
│   ├── src/
│   │   ├── lib/          # API client (api.ts), JWT AuthProvider (auth.tsx), TanStack Query hook (use-api.ts)
│   │   ├── components/   # AppShell sidebar/layout, IocTypeSelect, shadcn/ui primitives
│   │   └── routes/       # File-based routes: /, /lookup, /watchlist, /alerts, /settings, /login
│   └── package.json
├── conftest.py           # Offline pytest defaults (sqlite:///:memory: + test secrets)
├── requirements.txt
├── .env.example
├── test_server_verification.py
├── test_security_upgrades.py
├── test_sprint1_sprint2_regressions.py
├── test_sprint3_regressions.py
└── test_live_http.py
```

---

## Getting Started

### Prerequisites

- **Python 3.12+**
- **Node.js 20+** (or **Bun**) for the web frontend
- **PostgreSQL** (optional — falls back to local SQLite if `DATABASE_URL` is omitted or set to SQLite)

### 1. Backend Setup

1. Clone the repository and create a virtual environment:
   ```bash
   git clone https://github.com/crypto-socail/Threat-Mapper.git
   cd Threat-Mapper
   python -m venv .venv
   ```
   Activate it:
   - Windows (PowerShell): `.\.venv\Scripts\Activate.ps1`
   - macOS / Linux: `source .venv/bin/activate`

2. Install Python dependencies:
   ```bash
   pip install -r requirements.txt
   ```

3. Configure `backend/.env` (see `.env.example` for all variables). Required security keys must be unique, non-placeholder random strings:
   ```env
   DATABASE_URL=sqlite:///./threat_mapper.db
   JWT_SECRET_KEY=<random-32+-char-secret>
   SIEM_ENCRYPTION_KEY=<distinct-random-32+-char-secret>
   ORG_CREATION_SECRET=<random-16+-char-admin-secret>
   CORS_ORIGINS=http://localhost:8080,http://127.0.0.1:8080,http://localhost:5173
   ENABLE_EMBEDDED_SCHEDULER=true
   ```

4. Start the FastAPI server from inside `backend/`:
   ```bash
   cd backend
   uvicorn main:app --host 127.0.0.1 --port 8000 --reload
   ```
   - Health check: `http://127.0.0.1:8000/api/health`
   - Interactive Swagger UI: `http://127.0.0.1:8000/docs`

### 2. Multi-Worker Production Deployment (Standalone Worker)

When running multiple Uvicorn/Gunicorn web workers, disable the embedded scheduler on web processes and run `backend/worker.py` separately to prevent duplicate scans and duplicate alerts:

```bash
# Web tier
ENABLE_EMBEDDED_SCHEDULER=false uvicorn main:app --app-dir backend --host 0.0.0.0 --port 8000 --workers 4

# Background worker (continuous daemon)
python backend/worker.py

# Or one-shot execution (e.g., cron / Render Cron Job)
python backend/worker.py --once
```

### 3. Frontend Setup

```bash
cd frontend
npm install
# Set VITE_API_BASE_URL=http://127.0.0.1:8000 in frontend/.env.local
npm run dev
```
Open `http://localhost:8080` in your browser.

---

## Running Verification Tests

- **Offline Test Suite** (uses `sqlite:///:memory:` and deterministic test secrets via `conftest.py`—no running PostgreSQL server required):
  ```bash
  pytest -v
  ```
- **Live HTTP End-to-End Smoke Test** (against a running backend server):
  ```bash
  RUN_LIVE_TESTS=1 pytest test_live_http.py -v
  ```

---

## API Overview

| Method | Endpoint | Description | Auth Required |
|---|---|---|---|
| `GET` | `/api/health` | Service health status check | No |
| `POST` | `/api/organizations` | Create tenant organization & return `initial_admin_invite_token` | `X-Admin-Key` (`ORG_CREATION_SECRET`) |
| `POST` | `/api/organizations/{org_id}/invites` | Create single-use invite token (`analyst` or `admin`) | Yes (Org Admin) |
| `GET` | `/api/organizations/{org_id}/users/pending` | List pending inactive users awaiting approval | Yes (Org Admin) |
| `PATCH` | `/api/users/{user_id}/approve` | Approve a pending user in caller's organization | Yes (Org Admin) |
| `POST` | `/api/auth/register` | Register via `invite_token` (`200` + JWT) or request approval (`202`) | No |
| `POST` | `/api/auth/login` | Authenticate active user via JSON credentials & return JWT | No |
| `POST` | `/api/auth/token` | OAuth2 password form login for Swagger UI | No |
| `GET` | `/api/auth/me` | Fetch active user profile, role, and organization | Yes (Bearer) |
| `POST` | `/api/lookup` | Tenant-isolated, cache-aware multi-source OSINT lookup | Yes (Bearer) |
| `POST` | `/api/lookup/file` | Chunked upload (<=32 MB) for static inspection, hash OSINT & optional VT upload | Yes (Bearer) |
| `POST` | `/api/watchlist` | Validate and add IOC to tenant watchlist | Yes (Bearer + Tenant) |
| `GET` | `/api/organizations/{org_id}/watchlist` | List monitored IOCs (`last_verdict`, `last_score`, timestamps) | Yes (Bearer + Tenant) |
| `DELETE` | `/api/watchlist/{watchlist_id}` | Remove IOC from tenant watchlist | Yes (Bearer + Tenant) |
| `POST` | `/api/organizations/{org_id}/siem/config` | Create/update encrypted, SSRF-validated SIEM config | Yes (Bearer + Tenant) |
| `GET` | `/api/organizations/{org_id}/siem/config` | Retrieve tenant SIEM configs (tokens omitted) | Yes (Bearer + Tenant) |
| `POST` | `/api/organizations/{org_id}/feed-keys` | Create revocable Wazuh feed API key (`tm_feed_...`) | Yes (Org Admin) |
| `GET` | `/api/organizations/{org_id}/feed-keys` | List organization feed API keys (metadata only) | Yes (Org Admin) |
| `DELETE` | `/api/organizations/{org_id}/feed-keys/{key_id}` | Revoke a feed API key | Yes (Org Admin) |
| `GET` | `/api/export/stix21/{watchlist_id}` | Export watchlisted IOC as a STIX 2.1 JSON bundle (IPv4/IPv6/hashes) | Yes (Bearer + Tenant) |
| `GET` | `/api/export/csv` | Download tenant watchlist & cached verdicts as CSV | Yes (Bearer) |
| `GET` | `/api/feed` | Live pull-mode threat feed (`malicious`/`suspicious` watched IOCs) | `X-API-Key` or Bearer |
| `GET` | `/api/correlation` | Monitored IOC totals & type distribution for dashboard charts | Yes (Bearer) |
| `GET` | `/api/alerts` | Fetch chronological escalation alerts for organization | Yes (Bearer) |
| `PATCH` | `/api/alerts/{alert_id}/acknowledge` | Mark an organization alert as acknowledged | Yes (Bearer + Tenant) |
