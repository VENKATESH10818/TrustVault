# TrustVault

A security-first, production-oriented document-sharing platform built with **FastAPI**, **PostgreSQL**, **SQLAlchemy**, **Alembic**, and **React + TypeScript**.

## Phase 1 Foundation

- Modular backend architecture (`routers`, `services`, `repositories`, `models`, `schemas`, `dependencies`, `storage`, `core`).
- Normalized PostgreSQL schema with Alembic migrations (`users`, `sessions`, `documents`, `document_shares`, `audit_logs`).
- Argon2id password hashing, server-side HMAC-hashed sessions, `HttpOnly`/`SameSite` cookies, CSRF protection, and login rate limiting.
- Live-DB 5-step `AuthorizationService` (no cached authorization decisions).
- Private `StorageBackend` abstraction with `LocalPrivateStorage` (magic-byte validation, size limits, UUID storage keys, path traversal prevention).
- React + TypeScript frontend foundation with cookie + CSRF-aware API client.

## Quick Start (Docker Compose)

1. Copy environment template:
   ```bash
   cp .env.example .env
   ```
   Update `SECRET_KEY` and `POSTGRES_PASSWORD` in `.env`.

2. Start services (PostgreSQL + Backend + Frontend):
   ```bash
   docker compose up --build
   ```

## Local Development Setup

### Backend

```bash
cd backend
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

# Run migrations
alembic upgrade head

# Start API server
uvicorn app.main:app --reload --port 8000
```

### Frontend

```bash
cd frontend
npm install
npm run dev
```

### Running Security Tests

Tests require an isolated PostgreSQL test database (`TEST_DATABASE_URL` in `.env`) that is **never** the same as `DATABASE_URL`:

```bash
cd backend
pytest
```

## Documentation

- [Security Architecture & Database Design](docs/SECURITY_ARCHITECTURE.md)
