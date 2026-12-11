# TrustVault

A security-first, verifiable document-sharing platform built with **FastAPI**, **PostgreSQL**, **SQLAlchemy**, **Alembic**, and **React + TypeScript**.

---

## Problem Statement

Conventional file-sharing tools frequently rely on long-lived pre-signed URLs, permissive static file servers, or cached authorization tokens—creating residual access windows after revocation, IDOR/BOLA leaks, and mutable audit logs. **TrustVault** enforces live, database-backed authorization on every request, isolates uploaded files in private non-web storage, separates `VIEW` (inline) from `DOWNLOAD` (attachment) semantics, and records every security-relevant action in a tamper-evident HMAC-SHA256 hash-chained PostgreSQL audit log.

---

## Key Features

- **Authentication & Session Security**: Email verification before sign-in using a single-use, 24-hour token, Argon2id password hashing, constant-time dummy verification, PostgreSQL-backed atomic rate limiting, `HttpOnly`/`SameSite` session cookies (stored only as HMAC-SHA256 digests), and `X-CSRF-Token` verification on state-changing requests.
- **Private Document Storage**: Extension allowlist (`.pdf`, `.png`, `.jpg`, `.jpeg`, `.txt`), filename traversal/control-character rejection, declared MIME consistency check, magic-byte / UTF-8 validation, 10 MiB size cap, random 32-hex UUIDv4 storage keys, `Path.is_relative_to` containment, and transactional rollback cleanup.
- **Owner-Controlled Sharing & Immediate Revocation (G1–G4)**:
  - Separate `/documents/{id}/view` (`Content-Disposition: inline`) and `/documents/{id}/download` (`Content-Disposition: attachment`) streaming endpoints.
  - Live PostgreSQL authorization check on every request (zero authorization caching, zero pre-signed URLs).
  - Atomic conditional revocation (`UPDATE ... WHERE revoked_at IS NULL`) preserving historical share records.
  - Uniform `404 Document not found.` for unauthorized, private, revoked, and nonexistent documents.
- **Tamper-Evident Audit Trail (G5)**:
  - Append-only, HMAC-SHA256 hash-chained `audit_logs` (`REGISTER`, `LOGIN`, `LOGOUT`, `UPLOAD`, `SHARE`, `SHARE_UPDATE`, `REVOKE`, `VIEW`, `DOWNLOAD`, `UPDATE`, `DELETE`, plus `denied`/`failure` events).
  - Serialized chain writes (`pg_advisory_xact_lock`), PostgreSQL `BEFORE UPDATE OR DELETE` immutability trigger, separate non-owner runtime DB role (`SELECT, INSERT` only on `audit_logs`), admin API verification (`GET /api/v1/audit-logs/verify`), and independent CLI verification (`python -m app.verify_audit`).
- **React + TypeScript Frontend (10 Pages)**: Registration, Login, Dashboard, My Documents, Shared With Me, Upload Document, Document Viewer, Sharing Management, Audit Logs, and Profile.

---

## Architecture

```mermaid
flowchart LR
    Browser["React + TypeScript SPA<br/>(Nginx / Vite)"] -->|"HTTPS + HttpOnly Session Cookie<br/>+ X-CSRF-Token"| API["FastAPI Backend<br/>(Uvicorn)"]
    API -->|"Live AuthZ + Transactions"| AuthZ["AuthorizationService<br/>(No Caching / No Pre-signed URLs)"]
    AuthZ -->|"trustvault_app role<br/>(Least Privilege)"| PG[("PostgreSQL 16<br/>audit_logs trigger + pg_advisory_xact_lock")]
    API -->|"UUIDv4 Keys + Path Containment"| Storage[("Private Local Storage<br/>/var/lib/trustvault/private_storage")]
    Migrator["Alembic Migrator<br/>(trustvault_migrator role)"] -->|"Schema & Trigger Owner"| PG
```

### Sharing & Revocation Workflow (G2 / G3)

```mermaid
sequenceDiagram
    participant A as User A (Owner)
    participant API as FastAPI + AuthZ
    participant DB as PostgreSQL
    participant B as User B (Recipient)

    A->>API: POST /documents (Upload)
    API->>DB: Insert Document + UPLOAD Audit (HMAC chain)
    A->>API: POST /documents/{id}/shares (VIEW)
    API->>DB: Insert DocumentShare + SHARE Audit
    B->>API: GET /documents/{id}/view
    API->>DB: Live Share Check (revoked_at IS NULL)
    API-->>B: 200 OK (Content-Disposition: inline) + VIEW Audit
    B->>API: GET /documents/{id}/download
    API->>DB: Live Share Check (permission == VIEW)
    API-->>B: 403 Forbidden + denied Audit
    A->>API: DELETE /documents/{id}/shares/{share_id}
    API->>DB: Atomic UPDATE revoked_at + REVOKE Audit
    B->>API: GET /documents/{id}/view (existing session)
    API->>DB: Live Share Check (None)
    API-->>B: 404 Document not found. + denied Audit
```

---

## Technology Stack

| Layer | Technology |
| :--- | :--- |
| **Backend API** | Python 3.11, FastAPI 0.166.0, Starlette 1.10.0, Pydantic v2, Uvicorn |
| **Database & Migrations** | PostgreSQL 16, SQLAlchemy 2.0, Alembic 1.14, Psycopg 3 |
| **Security & Auth** | Argon2id (`argon2-cffi`), HMAC-SHA256 sessions/CSRF/audit chain |
| **Frontend** | React 18, TypeScript 5.7, Vite 6, Nginx 1.27 (production) |
| **Testing & Auditing** | Pytest 9.2, HTTPX, Bandit, pip-audit, Ruff, Mypy, npm audit |

---

## Database Design & Role Separation

- **Tables**: `users`, `sessions`, `documents`, `document_shares`, `audit_logs`, `login_rate_limits`.
- **Role Separation**:
  - `trustvault_migrator`: Owns `public` schema, tables, and the `trg_audit_logs_immutable` trigger; used exclusively by Alembic migrations.
  - `trustvault_app`: Non-superuser runtime role used by FastAPI; holds `SELECT, INSERT, UPDATE, DELETE` on application tables and **only `SELECT, INSERT`** on `audit_logs` (cannot `UPDATE`, `DELETE`, `ALTER`, or disable triggers).

---

## Local Setup & Execution

### 1. Environment Configuration
```powershell
Copy-Item .env.example .env
```
Replace all `CHANGE_ME_*` passwords, `SECRET_KEY`, and `AUDIT_HMAC_SECRET` with unique 32+ byte random values (`python -c "import secrets; print(secrets.token_urlsafe(48))"`).
Configure `RESEND_API_KEY`, `EMAIL_FROM_ADDRESS`, and `PUBLIC_APP_URL`. Create a Resend API key and verify a sender domain in the [Resend dashboard](https://resend.com/domains); the sender address must use that verified domain. Resend's test sender can only deliver to the account owner's email address. Registration returns an error until the API key and sender address are configured. In production, `PUBLIC_APP_URL` must be the HTTPS frontend origin. Store the API key only in environment-variable/secret settings, never in Git.

### 2. Docker Compose (Development Stack)
```powershell
docker compose up --build
```
Starts PostgreSQL (`5433`), runs `alembic upgrade head`, starts FastAPI (`http://localhost:8000`), and starts Vite (`http://localhost:5173`).

### 3. Production Docker Stack
```powershell
docker compose -f docker-compose.prod.yml up --build -d
```
Builds the static React bundle into `nginx:1.27-alpine` (`frontend/Dockerfile.prod`), enforces `ENVIRONMENT=production`, `COOKIE_SECURE=true`, `TRUST_PROXY_HEADERS=true`, `DEBUG=false`, and proxies `/api/` to FastAPI. Place a TLS-terminating reverse proxy (e.g., Caddy, Nginx + Certbot, or cloud load balancer) in front of port `80`.

### 4. Manual Local Backend & Frontend
```powershell
# Backend
cd backend
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
alembic upgrade head
uvicorn app.main:app --reload --port 8000

# Frontend
cd frontend
npm ci
npm run dev
```

---

## Audit Verification & Test Execution

### Independent Audit Chain Verification CLI
```powershell
cd backend
.\.venv\Scripts\python.exe -m app.verify_audit
# Or JSON output:
.\.venv\Scripts\python.exe -m app.verify_audit --json
```
Exits `0` if sequence continuity, `previous_hash` linkage, and all HMAC-SHA256 signatures are valid; exits `1` on any mismatch.

### Automated Tests & Security Scans
```powershell
# Backend test suite (PostgreSQL test DB)
cd backend
.\.venv\Scripts\pytest.exe -v

# Static analysis, type checking, and CVE scanning
.\.venv\Scripts\bandit.exe -r app -ll -q
.\.venv\Scripts\pip-audit.exe -r requirements.txt
.\.venv\Scripts\mypy.exe app --ignore-missing-imports
.\.venv\Scripts\ruff.exe check app --select F,S,B --ignore B008

# Frontend build & dependency audit
cd frontend
npm run build
npm audit --omit=dev
```

---

## Security Limitations (Honest Assessment)

1. **Privileged DBA + Secret Compromise**: If an attacker simultaneously holds PostgreSQL superuser/owner access *and* `AUDIT_HMAC_SECRET`, they could disable `trg_audit_logs_immutable` and recompute the HMAC chain. External WORM log shipping or periodic external hash anchoring is recommended for high-assurance compliance.
2. **Inline Viewing vs. DRM**: `VIEW` permission enforces `Content-Disposition: inline` and blocks `/download` (`403`), but any browser rendering a document receives its bytes in memory.
3. **Local Private Storage**: `LocalPrivateStorage` stores files on a persistent Docker volume; multi-replica horizontal scaling requires a shared POSIX volume or an S3-compatible private bucket.
4. **Public Cloud Deployment**: This repository includes production Docker/Nginx configurations (`docker-compose.prod.yml`, `frontend/Dockerfile.prod`), while external cloud hosting/TLS termination depends on the target deployment environment.

---

## Documentation

- [Security Architecture, Database & API Design](docs/SECURITY_ARCHITECTURE.md)
- [Comprehensive Threat Model & Test Matrix](docs/THREATS.md)
- [AI Development & Security Review Log](docs/PROMPTS.md)
- [Live Demonstration Script & API Guide](docs/DEMO_GUIDE.md)
- [Zero-Cost Production Deployment Report](docs/PRODUCTION_DEPLOYMENT_REPORT.md)
