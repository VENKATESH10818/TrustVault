# TrustVault — Deployment Status and Verification Report

## Status

**The public proof-of-concept is reachable; production security acceptance is not complete.**
This report distinguishes endpoint health and owner-reported file persistence from authenticated
security workflows and PostgreSQL-specific audit guarantees that remain unverified.

## Public deployment checks (2026-12-12)

| Component | URL/check | Observed result |
|---|---|---|
| Frontend | [TrustVault frontend](https://venkatesh10818-trustvault.onrender.com) | HTTP 200; application HTML served |
| Backend | [Backend health](https://trustvault-p0rv.onrender.com/api/v1/health) | HTTP 200; `{"status":"ok","database":"connected"}` |

These HTTP checks only establish availability and database connectivity. No authenticated
authorization, sharing, revocation, or audit acceptance workflow was run in this review. The owner
reports that a file remained accessible after a service restart; the test procedure and deployed
storage configuration were not independently captured here.

## Production Readiness Inspection

### Current application

- Backend: FastAPI, Uvicorn, PostgreSQL, SQLAlchemy, Alembic
- Frontend: React, TypeScript, Vite
- Authentication: database-backed opaque sessions, HttpOnly/Secure cookies, CSRF token
- Documents: private backend streaming, live authorization, UUIDv4 storage keys
- Storage: code supports local filesystem and S3/R2-compatible backends; deployed selection and persistence mechanism are unknown
- Audit: HMAC-SHA256 chain with PostgreSQL immutability trigger and role separation
- Deployment: separate public frontend and backend URLs on Render; database connectivity confirmed by the health route

### Unverified production acceptance conditions

1. Record which storage backend is configured and how persistence is provided; the owner reports
   successful file retrieval after a restart, but the configuration is not inspected here.
2. Verify database provider, migration revision, and separation of runtime and migration roles.
3. Exercise registration, login, upload, view/download permissions, revocation, and audit visibility
   over HTTPS using two ordinary accounts.
4. Verify cookies, CORS, and CSRF behavior with the deployed frontend origin.
5. Record the storage provider and test procedure for the owner-reported restart-persistence result.
6. Verify the production audit chain and confirm runtime database privileges prevent audit-row edits
   and deletes.
7. Confirm private repository visibility in GitHub settings and complete the required submission form.

## Observed Hosting and Unknown Configuration

| Component | Observed or supported | Not verified |
|---|---|---|
| Frontend | Public hostname is on Render | Service type, plan, and deployment settings |
| Backend | Public hostname is on Render; health route responds | Service plan and environment settings |
| Database | PostgreSQL connectivity reported by the backend health route | Provider, version, migration revision, and runtime/migration roles |
| Document storage | Code supports local storage and private S3/R2-compatible storage; owner reports retrieval after restart worked | Active backend, bucket privacy, and persistence mechanism |

Provider limits and persistence characteristics depend on the configured plan. Confirm them in the
provider console before making availability or durability claims.

## Production Configuration Reference (not verified against the live service)

No values are stored in source.

Backend:

- `ENVIRONMENT=production`
- `DEBUG=false`
- `SECRET_KEY`
- `AUDIT_HMAC_SECRET`
- `DATABASE_URL`
- `MIGRATION_DATABASE_URL`
- `COOKIE_SECURE=true`
- `COOKIE_SAMESITE=none`
- `TRUST_PROXY_HEADERS=true`
- `CORS_ORIGINS`
- `STORAGE_BACKEND=local` or `STORAGE_BACKEND=r2`
- For R2 only: `R2_ACCOUNT_ID`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, and `R2_BUCKET_NAME`
- `R2_ENDPOINT_URL` is optional when using R2
- `MAX_UPLOAD_SIZE_BYTES`
- Login and registration rate-limit variables

Frontend build:

- `VITE_API_BASE_URL=https://<real-backend-host>/api/v1`

## Reference Procedure for a New Deployment

The following is a setup reference, not a record of steps completed for the current deployment.

1. Provision and authenticate a PostgreSQL project with the chosen provider.
2. Create separate PostgreSQL migration and runtime roles.
3. Configure TLS/database URL variables outside Git.
4. If using R2, create a private bucket and API credential.
5. Approve the first production migration explicitly.
6. Run `alembic upgrade head` using `MIGRATION_DATABASE_URL`.
7. Deploy the backend with `DATABASE_URL` set to the runtime role.
8. Deploy the frontend with the backend URL.
9. Run public health, authentication, upload, share, revoke, audit, and persistence tests.

Backend migrations must not run as `trustvault_app`. Runtime and migration identities must remain
separate; the migration role must retain schema ownership and the runtime role must retain
`SELECT, INSERT` only on `audit_logs`.

## Document Storage Procedure

When using R2, set `STORAGE_BACKEND=r2` and configure the R2 variables in the provider's secret
manager. The backend validates the extension, MIME type, magic bytes, UTF-8 content, filename, and
10 MiB size limit before uploading a UUIDv4 key. Document delivery remains behind backend
authorization checks. This describes a supported configuration; it does not confirm that the
public deployment currently uses R2 or that its bucket is private.

Never expose object-store credentials to the frontend.

## Deployment Checklist

- [ ] Production PostgreSQL provider and project confirmed
- [ ] Production migration and runtime database roles created
- [ ] `DATABASE_URL` and `MIGRATION_DATABASE_URL` set only in provider secrets
- [ ] Production Alembic revision verified
- [ ] Deployed storage backend and its persistence behavior confirmed
- [ ] If using R2: private bucket and API credentials configured
- [x] Backend HTTPS URL responds
- [x] Backend `/api/v1/health` returns 200 and reports database connected
- [x] Frontend HTTPS URL responds
- [ ] `CORS_ORIGINS` matches only the frontend origin
- [ ] Secure cross-site session cookies verified
- [ ] Upload/retrieve/revoke/audit workflows pass over HTTPS
- [x] File retrievable after service restart (owner-reported; test details not captured)
- [ ] Audit chain verified through production CLI/API
- [ ] Runtime role denied audit UPDATE/DELETE/trigger/schema operations
- [ ] Public screenshots and full end-to-end results recorded
- [ ] Repository private visibility confirmed in GitHub settings
- [ ] Submission form completed and checked

## Current Verification

Observed in this review on 2026-12-12:

- Backend: 58 pytest tests passed on isolated in-memory SQLite, with five dependency deprecation warnings.
- PostgreSQL: not run; the configured local test server at `localhost:5433` was unavailable.
- Frontend: ESLint and production build passed.
- Live endpoints: frontend HTTP 200; backend health HTTP 200 with database connectivity.
- File persistence after restart: owner-reported as verified; exact procedure and storage provider
  were not independently recorded.
- Live authenticated security workflows, production audit verification, provider settings, and form
  completion: not verified.

Mypy, Ruff, Bandit, dependency audits, Docker Compose, R2 storage abstraction, and Alembic checks
were reported as passing in earlier project work; they were not rerun for this report.

## Known Limitations

- Public URL and basic HTTPS health evidence exist, but authenticated production behavior is unverified.
- The production storage backend, bucket privacy, and persistence mechanism are unknown. File
  retrieval after a restart is owner-reported as verified, but the test details are not recorded here.
- Database connectivity is confirmed; provider, migration revision, and runtime/migration privilege
  separation are not confirmed.
- PostgreSQL-specific audit immutability and production HMAC-chain validity have not been verified
  against the deployed database.
- Provider uptime, backup, persistence, and free-tier limits depend on the actual plan and must be
  checked in the provider console.

## Deployment Boundary

Use provider dashboards and secret managers to verify configuration. Never paste secrets into source
control or public documentation. Do not create paid infrastructure without explicit approval.
