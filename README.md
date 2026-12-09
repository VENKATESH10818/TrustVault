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
   Set every `*_PASSWORD`, `SECRET_KEY`, and `AUDIT_HMAC_SECRET` to unique cryptographically random values. Use URL-safe password values because the credentials are included in PostgreSQL URLs.

2. Start services (PostgreSQL + a one-shot migration service + runtime backend + Frontend):
   ```bash
   docker compose up --build
   ```

The migration container uses `MIGRATION_DATABASE_URL`; the long-running API receives only `DATABASE_URL`. PostgreSQL bootstrap creates separate migration/runtime roles for development and tests. The runtime role is not the owner of the schema or audit table.

For an existing Phase 2 database created before this role split, use a DBA account to run `postgres/transfer-legacy-ownership.sql` once per database before upgrading. Set `EXPECTED_DATABASE_NAME` to the exact database selected by `psql`; the script stops on a mismatch. Set `LEGACY_APP_DB_USER` to the old combined application/migration role. It reassigns that database's objects to `MIGRATION_DB_USER`; then run Alembic with the migration URL. Do not run this bootstrap transfer against a production database without a reviewed backup and change window.

## Local Development Setup

### Backend

```powershell
cd backend
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
alembic upgrade head  # requires MIGRATION_DATABASE_URL and AUDIT_HMAC_SECRET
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

With PostgreSQL configured in `.env` (`TEST_DATABASE_URL` and a distinct `TEST_MIGRATION_DATABASE_URL`):
```powershell
cd backend
.\.venv\Scripts\pytest.exe -v
```

PostgreSQL tests use `TEST_DATABASE_URL` (runtime identity) for application sessions and `TEST_MIGRATION_DATABASE_URL` only for migrations and fixture cleanup. Both must point to a dedicated database whose name contains `test`; production/development targets are rejected by safety guards.

With isolated in-memory SQLite (when PostgreSQL is unavailable):
```powershell
cd backend
$env:DATABASE_URL="sqlite+pysqlite:///./dev_unused.db"
$env:TEST_DATABASE_URL="sqlite+pysqlite:///:memory:"
$env:AUDIT_HMAC_SECRET="local-test-audit-key-with-at-least-32-bytes"
.\.venv\Scripts\pytest.exe -v
```

## Manual End-to-End Testing Guide

1. Start backend (`uvicorn app.main:app --port 8000`) and frontend (`npm run dev` on `http://localhost:5173`).
2. Register **User A** (`alice@example.com`) and **User B** (`bob@example.com`).
3. Sign in as **User A**, go to **Upload**, and upload a `.txt`, `.png`, or `.pdf` file. Verify it appears in **My Documents** as `Private`.
4. Attempt to access User A's document URL directly while signed in as **User B** (`GET /api/v1/documents/{id}/view`) — verify the same generic `404 Document not found` response as a nonexistent document ID.
5. As **User A**, open **Share** on the document, search for **User B**, and grant **VIEW** permission.
6. Sign in as **User B**, open **Shared With Me**: verify `VIEW` badge, open **Document Viewer** (succeeds), and verify Download is restricted (`403` if `/download` is called directly).
7. As **User A**, switch **User B**'s share to **DOWNLOAD**, then verify **User B** can both view and download.
8. As **User A**, click **Revoke** and confirm. Immediately refresh **User B**'s **Shared With Me** and retry metadata, `/view`, and `/download` — each returns the same generic `404` as a nonexistent document.
9. Open **Audit Logs** to inspect hash-chained `UPLOAD`, `SHARE`, `SHARE_UPDATE`, `VIEW`, `DOWNLOAD`, `REVOKE`, and `LOGIN` entries.

## Documentation

- [Security Architecture, Database & API Design](docs/SECURITY_ARCHITECTURE.md)
- [Threat Model & Test Mapping](docs/THREATS.md)
- [AI Development & Review Log](docs/PROMPTS.md)
