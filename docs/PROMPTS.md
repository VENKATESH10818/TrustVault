# TrustVault — Genuine AI Development & Security Review Log

This document records the actual AI-assisted engineering workflow, design decisions, and security corrections made across Phase 1, Phase 2, and Phase 3 of TrustVault. Every finding and fix below corresponds to real code and tests in this repository.

---

## Phase 3 — Adversarial Security Audit & Production Hardening

### 11. Production Storage Persistence Gap Identified Before Deployment
- **Context**: Independent zero-cost production deployment review found that `STORAGE_BACKEND` only supported `LocalPrivateStorage`, making uploaded documents non-persistent on ephemeral Render/other serverless filesystems.
- **Finding**: Existing infrastructure could pass local Docker persistence tests yet lose files after a redeploy or spin-down. A deployment-only change that rewrites storage must preserve the existing `StorageBackend` contract and authorization flow.
- **Correction**: Added `R2PrivateStorage` behind `STORAGE_BACKEND=r2`, retaining the same validation and UUIDv4 storage-key behavior while using Cloudflare R2's S3-compatible API. Added R2 environment placeholders, private-bucket configuration guidance, Cloudflare Pages SPA headers/redirects, and a deployment report. Verified with `test_r2_private_storage_round_trip_and_unpredictable_key`.
- **Remaining work**: External R2 account/bucket and provider credentials must be created and tested by the project owner; no account credentials or paid resources were added.

### 1. Dependency Vulnerability Audit (`pip-audit`) Revealed Known CVEs
- **Context**: During the Phase 3 automated quality and security audit, `pip-audit -r requirements.txt` was run against the pinned backend dependencies.
- **Finding**: Three pinned packages had known CVEs: `python-multipart==0.0.20` (6 CVEs), `starlette==0.41.3` via `fastapi==0.115.6` (7 CVEs), and `pytest==8.3.4` (1 CVE).
- **Correction**: Upgraded `fastapi` to `0.166.0`, `starlette` to `1.10.0`, `python-multipart` to `0.0.34`, and `pytest` to `9.2.0` in `backend/requirements.txt`, then re-ran `pip-audit` ("No known vulnerabilities found") and the full `pytest` suite.

### 2. Missing Registration Rate Limiting & `Cache-Control` Header Overwrite
- **Context**: Independent review of `backend/app/services/auth_service.py` and `backend/app/main.py`.
- **Finding 1**: `AuthService.login` enforced `DatabaseRateLimiter`, but `AuthService.register` had no rate limit, leaving registration open to automated account-creation spam and Argon2id CPU exhaustion.
- **Finding 2**: `security_headers_middleware` in `main.py` unconditionally overwrote `Cache-Control` to `"no-store"`, clobbering the stricter `"no-store, no-cache, must-revalidate, private"` header set by `_PRIVATE_DELIVERY_HEADERS` on `/view` and `/download`. It also lacked `Content-Security-Policy`, `Permissions-Policy`, and production `Strict-Transport-Security`.
- **Correction**: Added `register_rate_limiter` in `AuthService.register` (configured via `REGISTER_RATE_LIMIT_*` in `Settings`), switched `main.py` to `response.headers.setdefault("Cache-Control", "no-store")`, and added `CSP`, `Permissions-Policy`, and production `HSTS`. Verified by `test_registration_rate_limit_blocks_spam` and `test_sqli_like_wildcard_and_security_headers` in `tests/test_adversarial_security.py`.

### 3. `LIKE` Wildcard Escaping & Reverse-Proxy Client IP Handling
- **Context**: Review of `UserRepository.search_active_recipients` (`backend/app/repositories/user_repo.py`) and `_client_ip` (`backend/app/routers/auth.py`).
- **Finding**: `search_active_recipients` interpolated user input into `f"%{cleaned}%"` without escaping `%`, `_`, or `\`, allowing wildcard queries (`q=%`) to match all users. Additionally, `_client_ip` ignored `X-Forwarded-For` behind reverse proxies.
- **Correction**: Escaped `\`, `%`, and `_` with `escape="\\"` in `.ilike()`, and added opt-in `TRUST_PROXY_HEADERS` support in `Settings` and `_client_ip`. Verified by `test_sqli_like_wildcard_and_security_headers`.

### 4. Production Frontend Build & Cross-Origin CSRF Fallback
- **Context**: Review of `frontend/Dockerfile` and `frontend/src/api/client.ts`.
- **Finding**: `frontend/Dockerfile` ran `vite` dev server (`npm run dev`), unsuitable for production. Furthermore, `client.ts` hardcoded `API_BASE = "/api/v1"` and ignored `csrf_token` returned in the `/auth/login` JSON body, relying solely on `document.cookie`.
- **Correction**: Created `frontend/Dockerfile.prod` (multi-stage `npm run build` + `nginx:1.27-alpine` with `frontend/nginx.conf` security headers and `/api/` proxy), `docker-compose.prod.yml`, and updated `client.ts` to support `VITE_API_BASE_URL` and an in-memory `csrf_token` fallback. Added `frontend/src/vite-env.d.ts` after `tsc` flagged `TS2339` on `import.meta.env`.

### 5. Static Type Checking (`mypy`) & Independent Audit CLI (`verify_audit.py`)
- **Context**: Running `mypy app --ignore-missing-imports` and `ruff check app --select F,S,B` for the Phase 3 quality audit.
- **Finding**: `mypy` reported 7 type errors (`_deny` in `authorization_service.py` missing `NoReturn`, `rate_limit.py` dialect insert typing, and `Settings()` call-arg). `ruff` flagged `S101` (`assert self._storage is not None`) in `document_service.py`. Additionally, no standalone CLI command existed to verify the audit chain outside the HTTP API.
- **Correction**: Annotated `_deny -> NoReturn`, split dialect insert typing in `rate_limit.py`, replaced `assert` with an explicit `RuntimeError` in `document_service.py`, and created `backend/app/verify_audit.py` (`python -m app.verify_audit`). Verified by `mypy` (0 errors), `ruff` (0 errors), and `test_g5_cli_audit_verification_command`.

---

## Phase 2 — Security Gates (G1–G5) & Concurrency Review

### 6. Concealing Unauthorized Document Existence (`404` vs `403`)
- **Finding**: Unauthorized existing document IDs returned `403`, while random IDs returned `404`, leaking document existence.
- **Correction**: Authorization denials for users without an owner/admin/active-share relationship now return the generic `404 Document not found.` after internal denial auditing. A valid recipient whose share grants a lower permission (`VIEW` calling `/download`) still receives `403`.

### 7. Resealing Historical Audit Records & Role Separation (Migration 0004)
- **Finding**: Phase 1 audit records were backfilled by migration 0003 with unlinked plain SHA-256 values, and the same database role was used for migrations and runtime.
- **Correction**: Migration `20261210_0004` reseals historical records deterministically using the runtime canonical HMAC-SHA256 format and `AUDIT_HMAC_SECRET`, verifying every sequence, link, and signature before commit. Compose/bootstrap separate migration and runtime roles, with runtime `audit_logs` grants restricted to `SELECT` and `INSERT`.

### 8. Eliminating Duplicate Audit Entries for Admin Access
- **Context**: In Phase 1, `AuthorizationService.authorize_document_access` recorded an `admin.document.*` audit entry whenever an admin accessed a document.
- **Correction**: Refactored `AuthorizationService` to audit only `denied` outcomes, while each action handler records the single `success` audit entry (with `as_admin: true` metadata when applicable).

### 9. Fixing Concurrent Revocation Race Discovered by Tests
- **Context**: In `test_concurrent_revocation_and_access_check` with 3 concurrent worker threads, `len(revoke_audits)` was `2` instead of `1` because SQLite treats `FOR UPDATE` as a no-op.
- **Correction**: Replaced read-then-update with an atomic conditional `UPDATE document_shares SET revoked_at = ..., revoked_by_id = ... WHERE id = ... AND document_id = ... AND revoked_at IS NULL` in `ShareRepository.revoke_if_active`. Only the single thread whose `rowcount == 1` emits the `REVOKE` audit entry.

### 10. Migrating Phase 1 `READ`/`WRITE` Permissions to `VIEW`/`DOWNLOAD`
- **Context**: Phase 1 modeled `SharePermission` as `read | write` and exposed a single `/download` endpoint.
- **Correction**: Updated `SharePermission` (`view`, `download`), added Alembic migration `20261209_0003` to migrate the PostgreSQL `share_permission` enum, split delivery into `/documents/{id}/view` and `/documents/{id}/download`, and enforced `VIEW` vs `DOWNLOAD` in `AuthorizationService`.
