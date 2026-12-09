# TrustVault — Production Deployment Readiness Report

## Status

**Phase 3 implementation is complete and all local and test security gates pass.**
**External production deployment is not complete.** Public URLs, external PostgreSQL, private
object storage, and public end-to-end evidence require provider accounts and explicit approval.

## Production Readiness Inspection

### Current application

- Backend: FastAPI, Uvicorn, PostgreSQL, SQLAlchemy, Alembic
- Frontend: React, TypeScript, Vite
- Authentication: database-backed opaque sessions, HttpOnly/Secure cookies, CSRF token
- Documents: private backend streaming, live authorization, UUIDv4 storage keys
- Storage: local filesystem backend plus a newly implemented S3/R2-compatible backend
- Audit: HMAC-SHA256 chain with PostgreSQL immutability trigger and role separation
- Deployment: HTTPS-terminating frontend static hosting plus a separate backend service

### Existing deployment blockers

1. `STORAGE_BACKEND` previously supported only local files. This is now supplemented by R2
   support, but R2 credentials and a private bucket are still required.
2. Production PostgreSQL is not provisioned or migrated.
3. Public frontend and backend URLs do not exist yet.
4. Cross-origin production cookies require `COOKIE_SAMESITE=none`,
   `COOKIE_SECURE=true`, exact `CORS_ORIGINS`, and the real HTTPS frontend origin.
5. Render free web services spin down after inactivity and use an ephemeral filesystem.
   Therefore local storage is not usable for redeployment persistence.
6. Render free PostgreSQL expires after 30 days and is not suitable for durable production.

## Recommended Zero-Cost Architecture

| Component | Recommended service | Cost/status |
|---|---|---|
| Frontend | Cloudflare Pages or Vercel Hobby | Free HTTPS static hosting, subject to current provider limits |
| Backend | Render Free Web Service | $0 compute; 512 MB RAM, idle spin-down, ephemeral filesystem |
| PostgreSQL | Neon Free | $0 permanent Free plan, subject to project/compute/storage limits |
| Documents | Cloudflare R2 private bucket | S3-compatible; verify the account's current free allowance before use |

Render was selected for backend convenience because the account and repository workflow are
already available, but its free web-service tier explicitly warns against production use:
services spin down, local filesystem changes are lost on redeploy/restart, and free PostgreSQL
has a 30-day expiration.

Neon is the recommended database provider because it offers a permanent Free plan with no credit
card required. Its current public terms allow 100 CU-hours per project, 1 GB Postgres storage per
project, 20 GB account storage, and 5 GB public egress per project; actual account limits must
be confirmed in the Neon console.

Cloudflare R2 is the recommended persistent document store because it uses an S3-compatible API
and private buckets can remain inaccessible to the public. The application now supports R2 behind
`STORAGE_BACKEND=r2`. A free R2 allowance must be verified in the Cloudflare account; if the
allowance or account setup is unavailable, this is a deployment blocker.

## Required Environment Variables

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
- `STORAGE_BACKEND=r2`
- `R2_ACCOUNT_ID`
- `R2_ACCESS_KEY_ID`
- `R2_SECRET_ACCESS_KEY`
- `R2_BUCKET_NAME`
- `R2_ENDPOINT_URL` (optional; derived if omitted)
- `MAX_UPLOAD_SIZE_BYTES`
- Login and registration rate-limit variables

Frontend build:

- `VITE_API_BASE_URL=https://<real-backend-host>/api/v1`

## Deployment Procedure

1. Create and authenticate the Neon project.
2. Create separate PostgreSQL migration and runtime roles.
3. Configure TLS/database URL variables outside Git.
4. Create a private, non-public Cloudflare R2 bucket and API credential.
5. Approve the first production migration explicitly.
6. Run `alembic upgrade head` using `MIGRATION_DATABASE_URL`.
7. Deploy the backend with `DATABASE_URL` set to the runtime role.
8. Deploy the frontend with the backend URL.
9. Run public health, authentication, upload, share, revoke, audit, and persistence tests.

Backend migrations must not run as `trustvault_app`. Runtime and migration identities must remain
separate; the migration role must retain schema ownership and the runtime role must retain
`SELECT, INSERT` only on `audit_logs`.

## Document Storage Procedure

Set `STORAGE_BACKEND=r2` and configure R2 variables. The backend validates the extension, MIME
type, magic bytes, UTF-8 content, filename, and 10 MiB size limit before uploading a UUIDv4 key
to R2. All document delivery continues through authenticated backend authorization checks.

No R2 bucket is public. The object-store credentials must not be exposed to the frontend.

## Deployment Checklist

- [ ] Neon account/project created with no paid upgrade
- [ ] Production migration and runtime database roles created
- [ ] `DATABASE_URL` and `MIGRATION_DATABASE_URL` set only in provider secrets
- [ ] Production Alembic revision verified
- [ ] R2/Neon object storage account created with no paid upgrade
- [ ] R2 private bucket and API credentials configured
- [ ] Backend HTTPS URL verified
- [ ] Backend `/api/v1/health` returns 200
- [ ] Frontend HTTPS URL verified
- [ ] `CORS_ORIGINS` matches only the frontend origin
- [ ] Secure cross-site session cookies verified
- [ ] Upload/retrieve/revoke/audit workflows pass over HTTPS
- [ ] Restart/deployment persistence verified
- [ ] Audit chain verified through production CLI/API
- [ ] Runtime role denied audit UPDATE/DELETE/trigger/schema operations
- [ ] Public screenshots and deployment report updated
- [ ] Repository remains private

## Current Verification

Verified locally before external deployment:

- SQLite/PostgreSQL pytest suites: 54 tests after R2 support
- Frontend lint: passed
- Frontend build: passed
- Mypy: 48 source files, no issues
- Ruff: passed
- Bandit: passed
- Docker Compose: both configurations validate
- R2 storage abstraction: focused round-trip test passed
- Alembic: previously no schema drift

## Known Limitations

- No public URL or public HTTPS evidence exists yet.
- No external PostgreSQL migration is completed.
- No external R2/Neon object storage bucket is configured.
- Render's free web service can spin down and is unsuitable for persistent local storage.
- Render's free PostgreSQL expires after 30 days.
- Render's free web tier has bandwidth and build limits and may suspend on unusual service-origin
  traffic. It is suitable only for a reversible free proof of concept, not durable production.
- A zero-cost deployment cannot guarantee uptime, backups, or multi-replica availability.

## Deployment Boundary

Proceed only after the user creates/authorizes the Neon and Cloudflare accounts or supplies
platform access through the provider's normal secret management flow. Never ask for secrets to
be pasted into source or chat. Do not create a paid database, disk, compute plan, or credit balance.
