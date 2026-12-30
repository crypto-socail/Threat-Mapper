# ThreatMapper v2

ThreatMapper v2 is a multi-tenant Threat Intelligence, Continuous IOC Monitoring, Static File Malware Inspection, and SIEM Orchestration platform built with **FastAPI**, **SQLAlchemy (PostgreSQL / SQLite)**, and **React 19**.

---

## Features

- **5 Parallel OSINT Threat Intelligence Connectors**: Concurrent asynchronous enrichment across **VirusTotal v3**, **AbuseIPDB v2**, **URLhaus (abuse.ch)**, **MISP**, and **Have I Been Pwned (HIBP) v3** for IPv4/IPv6, domains, URLs, MD5/SHA-1/SHA-256 hashes, and emails.
- **Weighted Confidence Scoring & Plain-English Summaries**: Dynamically normalizes risk scores (`0–100`) across applicable, error-free feeds (preventing rate limits or unconfigured keys from deflating scores), assigns `benign`, `suspicious`, or `malicious` verdicts, aggregates rich context (geolocation, ASN/ISP, Tor status, TLS certificate metadata, breach records), and produces an analyst-ready summary.
- **60-Minute Smart IOC Caching**: Serves recent lookup results from the database cache (`IOC_CACHE_TTL_MINUTES`, default 60 min) with an optional `force_refresh` flag to conserve external API quotas.
- **Static File Malware Inspection & Optional VT Sandbox Upload**: Streams uploaded files up to **32 MB** in memory to calculate MD5/SHA-1/SHA-256 hashes, detect true file types via magic bytes (PE, ELF, PDF, ZIP/Office/APK, PNG, JPEG), measure Shannon entropy (`>= 7.2` flags likely packed/encrypted binaries), query OSINT feeds, and optionally submit unknown samples to VirusTotal.
- **Continuous Watchlist Monitoring & Escalation-Only Alerting**: Automated APScheduler background job re-scans all watchlisted IOCs every **3 minutes**, updates global threat records, and raises alerts only when severity escalates (preventing alert spam), with full analyst alert acknowledgment support.
- **90-Day Automated Data Retention**: Daily midnight cleanup job purges stale IOC cache records and alerts older than 90 days while retaining organizations, user accounts, SIEM configurations, and active watchlists.
- **SIEM Integrations (Push & Pull)**: Automatically pushes escalated detections to **Splunk HTTP Event Collector (HEC)** and exposes an authenticated live JSON threat feed (`GET /api/feed`) for **Wazuh** or other SIEMs in pull mode.
- **Threat Intelligence Exports**: Generates escaped **STIX 2.1 JSON** indicator bundles and downloadable **CSV** watchlist reports enriched with latest verdicts and confidence scores.
- **Multi-Tenant Security Hardening**:
  - Strict organization isolation (`org_id`) with least-privilege `analyst` default on public registration and optional `X-Admin-Key` gating (`ORG_CREATION_SECRET`) for organization creation.
  - **bcrypt** password hashing and **HS256 JWT** Bearer authentication.
  - **Fernet (AES-128-CBC + HMAC-SHA256)** encryption at rest for stored SIEM collector tokens.
  - **SSRF protection** blocking loopback, private RFC1918, link-local/cloud metadata IPs, DNS rebinding, and HTTP redirects on outbound SIEM URLs.
  - Configurable **CORS** origin allowlisting.
- **React 19 SOC Web Dashboard**: Dark-themed frontend built with TanStack Router, TanStack Query, Tailwind CSS v4, Radix UI, and Recharts (Dashboard analytics, Manual IOC Scanner, Watchlist, Alerts Inbox, SIEM Settings, and Login/Register).

---

## Project Structure

```text
Threat-Mapper/
├── backend/
│   ├── main.py           # FastAPI app, CORS, lifespan scheduler, and all 19 REST endpoints
│   ├── engine.py         # IOC validation, weighted scoring, file inspection, context & summary builder
│   ├── connectors.py     # Async OSINT connectors (VirusTotal, AbuseIPDB, URLhaus, MISP, HIBP)
│   ├── jobs.py           # APScheduler 3-min watchlist scanner & daily 90-day retention cleanup
│   ├── siem.py           # SSRF-validated Splunk HEC push client
│   ├── auth.py           # bcrypt, JWT auth, multi-tenant guard, Fernet encryption, SSRF validator
│   ├── models.py         # SQLAlchemy ORM models (organizations, users, siem_configs, ioc_records, watchlist_records, alert_records)
│   └── database.py       # SQLAlchemy engine & session factory (PostgreSQL / SQLite)
├── frontend/
│   ├── src/
│   │   ├── lib/          # API client (api.ts), JWT AuthProvider (auth.tsx), TanStack Query hook (use-api.ts)
│   │   ├── components/   # AppShell sidebar/layout, IocTypeSelect, shadcn/ui primitives
│   │   └── routes/       # File-based routes: /, /lookup, /watchlist, /alerts, /settings, /login
│   └── package.json
├── requirements.txt
├── test_server_verification.py
├── test_security_upgrades.py
└── test_live_http.py
```

---

## Getting Started

### Prerequisites

- **Python 3.10+**
- **Node.js 20+** (or **Bun**) for the web frontend
- **PostgreSQL** (optional — automatically falls back to local SQLite if `DATABASE_URL` is omitted or set to SQLite)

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

3. Configure environment variables in `backend/.env`:
   ```env
   # --- Database Configuration ---
   POSTGRES_USER=postgres
   POSTGRES_PASSWORD=your_local_password
   POSTGRES_DB=threatmapper
   POSTGRES_HOST=localhost
   POSTGRES_PORT=5432

   # --- Security ---
   # Secret key for JWT Bearer Authentication
   JWT_SECRET_KEY=generate_a_random_secure_string_here
   
   # --- External OSINT APIs ---
   VIRUSTOTAL_API_KEY=your_virustotal_api_key
   ABUSEIPDB_API_KEY=your_abuseipdb_api_key
   URLHAUS_API_KEY=your_urlhaus_api_key
   MISP_URL=https://your-misp-instance.com
   MISP_AUTH_KEY=your_misp_auth_key
   HIBP_API_KEY=your_haveibeenpwned_key
  
   DATABASE_URL=postgresql+psycopg2://postgres:your_local_password@localhost:5432/threatmapper
  
   # --- SIEM Outbound (Splunk Push Mode) ---
   SPLUNK_HEC_URL=https://your-splunk-instance:8088/services/collector
   SPLUNK_HEC_TOKEN=your_splunk_hec_token
   
   CORS_ORIGINS=http://localhost:8080,http://127.0.0.1:8080,http://localhost:5173,http://127.0.0.1:5173

   ```

4. Start the FastAPI server from inside `backend/`:
   ```bash
   cd backend
   uvicorn main:app --host 127.0.0.1 --port 8000 --reload
   ```
   - Health check: `http://127.0.0.1:8000/api/health`
   - Interactive Swagger UI: `http://127.0.0.1:8000/docs`
   *(If port `8000` is occupied locally—e.g., by Splunk Web—use `--port 8001` and update `frontend/.env.local` accordingly.)*

### 2. Frontend Setup

1. Navigate to `frontend/` and install dependencies:
   ```bash
   cd frontend
   npm install
   ```

2. Point the frontend to your backend in `frontend/.env.local`:
   ```env
   VITE_API_BASE_URL=http://127.0.0.1:8000
   ```

3. Start the Vite dev server (runs on port `8080`):
   ```bash
   npm run dev
   ```
   Open `http://localhost:8080` in your browser.

---

## Running Verification Tests

- **Offline API & Multi-Tenant Verification Suite** (in-memory SQLite + mocked OSINT feeds):
  ```bash
  python test_server_verification.py
  ```
- **Security Hardening & Regression Tests**:
  ```bash
  python test_security_upgrades.py
  ```
- **Live HTTP End-to-End Smoke Test** (against a running backend server):
  ```bash
  python test_live_http.py
  ```

---

## API Overview

| Method | Endpoint | Description | Auth Required |
|---|---|---|---|
| `GET` | `/api/health` | Service health status check | No |
| `POST` | `/api/organizations` | Create tenant organization | Optional (`X-Admin-Key`) |
| `POST` | `/api/auth/register` | Register tenant user (`analyst` role) and return JWT | No |
| `POST` | `/api/auth/login` | Authenticate via JSON credentials and return JWT | No |
| `POST` | `/api/auth/token` | OAuth2 password form login for Swagger UI | No |
| `GET` | `/api/auth/me` | Fetch active user profile, role, and organization | Yes (Bearer) |
| `POST` | `/api/lookup` | Cache-aware multi-source OSINT lookup & risk scoring | Yes (Bearer) |
| `POST` | `/api/lookup/file` | Upload file (<=32 MB) for static inspection, hash OSINT & optional VT upload | Yes (Bearer) |
| `POST` | `/api/watchlist` | Validate and add IOC to tenant watchlist | Yes (Bearer + Tenant) |
| `GET` | `/api/organizations/{org_id}/watchlist` | List monitored IOCs for organization | Yes (Bearer + Tenant) |
| `DELETE` | `/api/watchlist/{watchlist_id}` | Remove IOC from tenant watchlist | Yes (Bearer + Tenant) |
| `POST` | `/api/organizations/{org_id}/siem/config` | Create/update encrypted, SSRF-validated SIEM config | Yes (Bearer + Tenant) |
| `GET` | `/api/organizations/{org_id}/siem/config` | Retrieve tenant SIEM configs (tokens omitted) | Yes (Bearer + Tenant) |
| `GET` | `/api/export/stix21/{watchlist_id}` | Export watchlisted IOC as a STIX 2.1 JSON bundle | Yes (Bearer + Tenant) |
| `GET` | `/api/export/csv` | Download tenant watchlist & verdicts as CSV | Yes (Bearer) |
| `GET` | `/api/feed` | Live pull-mode threat feed of active suspicious/malicious IOCs (Wazuh) | Yes (Bearer) |
| `GET` | `/api/correlation` | Monitored IOC totals & type distribution for dashboard charts | Yes (Bearer) |
| `GET` | `/api/alerts` | Fetch chronological escalation alerts for organization | Yes (Bearer) |
| `PATCH` | `/api/alerts/{alert_id}/acknowledge` | Mark an organization alert as acknowledged | Yes (Bearer + Tenant) |
