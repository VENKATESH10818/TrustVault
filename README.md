# TrustVault

A security-first, production-oriented document-sharing platform built with **FastAPI**, **PostgreSQL**, **SQLAlchemy**, **Alembic**, and **React + TypeScript**.

## Phase 1 Foundation

- Modular backend architecture (`routers`, `services`, `repositories`, `models`, `schemas`, `dependencies`, `storage`, `core`).
- Normalized PostgreSQL schema with Alembic migrations (`users`, `sessions`, `documents`, `document_shares`, `audit_logs`).
- Argon2id password hashing, server-side HMAC-hashed sessions, `HttpOnly`/`SameSite` cookies, CSRF protection, and login rate limiting.
- Live-DB 5-step `AuthorizationService` (no cached authorization decisions).
- Private `StorageBackend` abstraction with `LocalPrivateStorage` (magic-byte validation, size limits, UUID storage keys, path traversal prevention).
- Authenticated upload/download routes plus owner/admin share and revocation endpoints; download authorization is checked against current database state.
- React + TypeScript frontend foundation with cookie + CSRF-aware API client.

## Quick Start (Docker Compose)

1. Copy the environment template and replace both placeholders with strong random values:
   ```bash
   # PowerShell
   Copy-Item .env.example .env
   # macOS/Linux
   cp .env.example .env
   ```
   Set `SECRET_KEY` to a cryptographically random value and `POSTGRES_PASSWORD` to a URL-safe random password. Production also requires `COOKIE_SECURE=true` and `DEBUG=false`.

2. Start services (PostgreSQL + Backend + Frontend):
   ```bash
   docker compose up --build
   ```
   PostgreSQL is published only on localhost. The backend applies Alembic migrations before starting.

## Local Development Setup

### Backend

```bash
# From the repository root, copy .env.example to .env first.
cd backend
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

# Run migrations from backend/; settings load the root .env file.
alembic upgrade head

# Start API server
uvicorn app.main:app --reload --port 8000
```

### Frontend

```bash
cd frontend
npm ci
npm run dev
```
The Vite dev server proxies `/api` to `http://localhost:8000`; Docker Compose routes it to the backend service.

### Running Security Tests

Tests prefer an isolated PostgreSQL test database (`TEST_DATABASE_URL` in `.env`). The test harness rejects the production database by server/database identity and requires `test` in a persistent test database name:

```bash
cd backend
pytest
```

If PostgreSQL is unavailable, the suite also supports an isolated in-memory SQLite test database (model/constraint tests run, but this does not validate the PostgreSQL migration):

```powershell
$env:TEST_DATABASE_URL = "sqlite+pysqlite:///:memory:"
pytest
```

## Documentation

- [Security Architecture & Database Design](docs/SECURITY_ARCHITECTURE.md)

The login rate limiter is process-local; deploy one API worker or add a shared limiter before running multiple production workers.
