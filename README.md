# TrustVault

A security-first, production-oriented document-sharing platform built with **FastAPI**, **PostgreSQL**, **SQLAlchemy**, **Alembic**, and **React + TypeScript**.

## Implemented Features (Phase 1 & Phase 2)

- **Authentication & Sessions**: Registration (always `user` role), Argon2id password hashing, timing-safe login, PostgreSQL-backed login rate limiting, `HttpOnly`/`SameSite` session cookies, CSRF double-submit verification, session expiration, and recipient search (`/users/search` without sensitive fields).
- **Private Document Storage**: Authenticated upload with extension allowlist (`.pdf`, `.png`, `.jpg`, `.jpeg`, `.txt`), declared MIME consistency check, magic-byte/UTF-8 validation, size limits, UUIDv4 storage keys, path-traversal prevention, and transactional rollback cleanup.
- **Owner-Controlled Sharing & Immediate Revocation (G1–G4)**:
  - Separate `/view` (`Content-Disposition: inline`) and `/download` (`Content-Disposition: attachment`) streaming endpoints.
  - Granular `VIEW` vs `DOWNLOAD` permissions enforced live against PostgreSQL on every request.
  - Immediate atomic revocation (`DELETE /documents/{id}/shares/{share_id}`) preserving historical share rows.
  - Owner-only controls for sharing, permission updates, revocation, metadata updates, and deletion.
- **Tamper-Evident Audit Trail (G5)**:
  - Append-only, HMAC-SHA256 hash-chained `audit_logs` (`LOGIN`, `LOGOUT`, `REGISTER`, `UPLOAD`, `SHARE`, `SHARE_UPDATE`, `REVOKE`, `VIEW`, `DOWNLOAD`, `UPDATE`, `DELETE`, plus `denied`/`failure` events).
  - Serialized chain writes (`pg_advisory_xact_lock`), PostgreSQL `BEFORE UPDATE OR DELETE` immutability trigger, scoped audit log viewing/filtering, and admin chain verification (`GET /api/v1/audit-logs/verify`).
- **React + TypeScript Frontend (10 Pages)**:
  - Registration, Login, Dashboard, My Documents, Shared With Me, Upload Document, Document Viewer, Sharing Management, Audit Logs, and Profile.

## Quick Start (Docker Compose)

1. Copy the environment template and replace the password/secret placeholders with strong URL-safe random values:
   ```powershell
   Copy-Item .env.example .env
   ```
   Set `SECRET_KEY`, `AUDIT_HMAC_SECRET`, `POSTGRES_ADMIN_PASSWORD`, and `APP_DB_PASSWORD` to unique random values.

2. Start services (PostgreSQL + Backend + Frontend):
   ```bash
   docker compose up --build
   ```

## Local Development Setup

### Backend

```powershell
cd backend
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
alembic upgrade head
uvicorn app.main:app --reload --port 8000
```

### Frontend

```bash
cd frontend
npm ci
npm run dev
```
The Vite dev server proxies `/api` to `http://localhost:8000`.

### Running the Security Test Suite

With PostgreSQL configured in `.env` (`TEST_DATABASE_URL`):
```powershell
cd backend
.\.venv\Scripts\pytest.exe -v
```

With isolated in-memory SQLite (when PostgreSQL is unavailable):
```powershell
cd backend
$env:DATABASE_URL="sqlite+pysqlite:///./dev_unused.db"
$env:TEST_DATABASE_URL="sqlite+pysqlite:///:memory:"
.\.venv\Scripts\pytest.exe -v
```

## Manual End-to-End Testing Guide

1. Start backend (`uvicorn app.main:app --port 8000`) and frontend (`npm run dev` on `http://localhost:5173`).
2. Register **User A** (`alice@example.com`) and **User B** (`bob@example.com`).
3. Sign in as **User A**, go to **Upload**, and upload a `.txt`, `.png`, or `.pdf` file. Verify it appears in **My Documents** as `Private`.
4. Attempt to access User A's document URL directly while signed in as **User B** (`GET /api/v1/documents/{id}/view`) — verify `403 Forbidden`.
5. As **User A**, open **Share** on the document, search for **User B**, and grant **VIEW** permission.
6. Sign in as **User B**, open **Shared With Me**: verify `VIEW` badge, open **Document Viewer** (succeeds), and verify Download is restricted (`403` if `/download` is called directly).
7. As **User A**, switch **User B**'s share to **DOWNLOAD**, then verify **User B** can both view and download.
8. As **User A**, click **Revoke** and confirm. Immediately refresh **User B**'s **Shared With Me** and retry `/view` and `/download` — both return `403`.
9. Open **Audit Logs** to inspect hash-chained `UPLOAD`, `SHARE`, `SHARE_UPDATE`, `VIEW`, `DOWNLOAD`, `REVOKE`, and `LOGIN` entries.

## Documentation

- [Security Architecture, Database & API Design](docs/SECURITY_ARCHITECTURE.md)
- [Threat Model & Test Mapping](docs/THREATS.md)
- [AI Development & Review Log](docs/PROMPTS.md)
