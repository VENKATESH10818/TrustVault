# TrustVault — AI Development and Review Log

This log describes genuine AI-assisted development decisions that occurred in this repository.
It distinguishes implementation work from later independent review and does not claim that an
AI-generated change was correct simply because it passed a test.

## Scope and method

- Requirements were implemented incrementally rather than by replacing existing code.
- AI output was checked against source files, migrations, HTTP behavior, and tests.
- Security changes were retained only after targeted or full-suite verification.
- The repository commits below are actual Git history; no commit was rewritten for this log.

## Meaningful corrections

### 1. G1 document existence disclosure

- **Prompt/need:** Prevent unauthorized document IDs from revealing whether a document exists.
- **Mistake found:** Existing documents could return `403` while nonexistent IDs returned `404`.
- **Review method:** Direct API tests compared existing/private, nonexistent, and revoked IDs.
- **Correction:** Unauthorized document denials now use generic `404 Document not found.` responses
  after internal denial auditing. Permission failures that should remain `403` remain distinct.
- **Evidence:** `test_security_gates.py::test_g1_private_document_isolation_and_unauthenticated_rejection`;
  `test_adversarial_security.py::test_g1_adversarial_body_manipulation_and_alternate_routes`.

### 2. Historical audit chain migration

- **Need:** Repair Phase 1 audit records and preserve migration history.
- **Mistake found:** Earlier migration logic used plain or unlinked hashes for historical records.
- **Review method:** Inspected migration 0003, original records, sequence ordering, and migration role.
- **Correction:** Migration `20261210_0004` reseals records with deterministic ordering, canonical
  serialization, genesis hash, and HMAC-SHA256, then verifies the complete chain before completion.
- **Evidence:** `20261210_0004_audit_hmac_and_runtime_roles.py`;
  `test_audit_trail.py::test_g5_api_and_database_immutability_and_tamper_detection`;
  `test_adversarial_security.py::test_g5_cli_audit_verification_command`.

### 3. Separate migration and runtime database roles

- **Need:** Prevent the application role from owning or modifying audit records.
- **Mistake found:** Earlier database setup used a runtime role with permissions that could not provide
  a meaningful audit immutability boundary.
- **Review method:** Inspected bootstrap SQL, migration environment URLs, table ownership, triggers,
  and role privileges.
- **Correction:** Migration role owns the schema and audit table; runtime role uses least privilege and
  receives only `SELECT,INSERT` on `audit_logs`.
- **Evidence:** `postgres/init-test-db.sql`;
  `20261210_0004_audit_hmac_and_runtime_roles.py`;
  `test_audit_trail.py::test_g5_api_and_database_immutability_and_tamper_detection`.

### 4. G4 administrator and owner policy

- **Prompt/need:** Restore owner-or-admin controls for share, revoke, and delete operations.
- **Mistake found:** An AI-generated restriction branch denied otherwise authorized administrators.
- **Review method:** Inspected `AuthorizationService`, document routes, and original assignment text.
- **Correction:** Owner and authenticated administrator may share/revoke/delete. Ordinary non-owner
  users receive denial even if they hold a share.
- **Evidence:** `test_security_gates.py::test_g4_owner_admin_mutations_and_ordinary_user_denials`.

### 5. Revocation race and duplicate audit entry

- **Need:** Make concurrent revocation produce exactly one successful entry.
- **Mistake found:** A read-then-update implementation could let several workers emit revoke audits.
- **Review method:** Ran concurrent revocation/access test against SQLite and PostgreSQL behavior.
- **Correction:** Replaced read-then-update with an atomic conditional update. Only the worker receiving
  `rowcount == 1` records `REVOKE`.
- **Evidence:** `test_concurrency_reliability.py::test_concurrent_revocation_and_access_check`.

### 6. Registration spam and security headers

- **Need:** Harden registration and private document responses.
- **Mistakes found:** Registration had no database rate limiter. Security middleware could overwrite
  private-storage cache headers and omitted CSP/permissions/HSTS controls.
- **Correction:** Added independent registration rate limiting, production security headers, and
  `setdefault` cache handling so private delivery headers are preserved.
- **Evidence:** `test_adversarial_security.py::test_registration_rate_limit_blocks_spam`;
  `test_adversarial_security.py::test_sqli_like_wildcard_and_security_headers`.

### 7. LIKE wildcard search behavior

- **Need:** Prevent `%` or `_` search input from matching every recipient.
- **Mistake found:** User input was inserted into an ILIKE pattern without escaping wildcards.
- **Correction:** Escaped `\\`, `%`, and `_` and supplied the escape character to SQLAlchemy.
- **Evidence:** `test_adversarial_security.py::test_sqli_like_wildcard_and_security_headers`.

### 8. Static frontend and cross-origin CSRF fallback

- **Need:** Produce a deployable frontend and preserve CSRF tokens under production routing.
- **Mistake found:** Frontend used a development server and relied only on `document.cookie` for CSRF.
- **Correction:** Added a production Nginx build, `VITE_API_BASE_URL`, and an in-memory CSRF fallback.
- **Evidence:** Frontend production build, ESLint, and `test_csrf_protection_enforced_on_state_changing_endpoints`.

### 9. Independent audit CLI

- **Need:** Verify the audit chain outside the HTTP API.
- **Mistake found:** Verification existed only as service/API logic.
- **Correction:** Added `python -m app.verify_audit --json` and CLI tampering test coverage.
- **Evidence:** `app/verify_audit.py`;
  `test_adversarial_security.py::test_g5_cli_audit_verification_command`.

### 10. Ephemeral document-storage limitation

- **Need:** Prepare persistent zero-cost storage while preserving the existing abstraction.
- **Mistake found:** Production code only implemented local filesystem storage.
- **Correction:** Added R2/S3-compatible private storage behind `STORAGE_BACKEND=r2` and preserved
  existing validation/authorization interfaces. Local storage remains for Docker and tests.
- **Evidence:** `app/storage/r2.py`;
  `test_storage_security.py::test_r2_private_storage_round_trip_and_unpredictable_key`;
  `docs/PRODUCTION_DEPLOYMENT_REPORT.md`.
- **Honesty boundary:** The external R2 configuration has not been inspected. The project owner
  reports successful file retrieval after restart; the exact public test procedure and storage
  provider were not captured in this review.

### 11. Trusted-host production configuration

- **Need:** Reject wildcard or unexpected HTTP hosts in production.
- **Correction:** Added `TrustedHostMiddleware`, `ALLOWED_HOSTS`, wildcard rejection, and a
  configuration regression test.
- **Evidence:** `app/main.py`; `test_configuration.py::test_production_settings_reject_wildcard_trusted_hosts`.

### 12. Inbox verification (removed)

- **Original need:** Reject sign-in from accounts created with an address the user does not control.
- **Change:** Inbox verification was removed after the project no longer required it. Registration now relies on email syntax validation and password policy; accounts can sign in immediately.
- **Database compatibility:** Migration `20261211_0006` removes the verification columns introduced by `20261211_0005`.
- **Evidence:** `test_registration.py` covers registration without email delivery and confirms the old verification endpoints are gone.

### 13. Stale account and deployment documentation

- **Mistakes found:** The README still claimed inbox verification was required, while registration
  allows users to sign in without it. Deployment docs also said there were no public URLs after the
  Render URLs had been added.
- **Review method:** Compared the README with the registration route and checked both public URLs,
  including the backend health endpoint.
- **Correction:** Updated the README account description and recorded the observed public health
  checks separately from untested authenticated production workflows.
- **Evidence:** `app/routers/auth.py`; frontend HTTP 200; backend `/api/v1/health` HTTP 200 with a
  successful database connectivity response.

## Verification commands used

```powershell
cd backend
python -m pytest -q
python -m app.verify_audit --json
python -m pip_audit -r requirements.txt
python -m bandit -r app -ll -q
python -m ruff check app --select F,S,B --ignore B008
python -m mypy app --ignore-missing-imports

cd ../frontend
npm run lint
npm run build
npm audit --omit=dev
```

## Actual result summary

- Current backend run (2026-12-12): **58 tests passed** on isolated in-memory SQLite, with five
  dependency deprecation warnings. PostgreSQL-specific tests were not run because the configured
  local test server at `localhost:5433` was unavailable.
- Current frontend run (2026-12-12): ESLint and production build passed.
- Current public check (2026-12-12): frontend returned HTTP 200; backend `/api/v1/health` returned
  HTTP 200 and reported database connectivity.
- Not verified against the live deployment: authenticated G1–G5 acceptance flows, PostgreSQL
  audit-role/trigger guarantees, or the submission form. The owner reports file persistence across
  restart was verified; the test details were not captured in this review.
- Mypy/Ruff/Bandit, dependency audits, PostgreSQL tests, Alembic, and Docker checks were reported
  as passing in earlier project work; they were not rerun for this update.

## Design decisions

- Server-side authorization is evaluated from live database state, not UI state or cached client flags.
- Revocation preserves share history and changes only current active state.
- Audit chain state is HMAC-linked and sequence-ordered.
- Privileged database administrator access is explicitly treated as a limitation; external WORM
  history or external hash anchoring would strengthen it further.
- No public signed URLs, public static document directory, or plaintext session/audit key storage
  is used.

## What was not fabricated

The public health checks are not represented as a successful end-to-end security acceptance test.
The owner reports file persistence after restart was verified, but this log does not claim to have
independently reproduced it or identified the deployed storage provider. Live audit-chain integrity
and submission-form completion have not been verified.
