# TrustVault — Threat Model and Test Traceability

This document lists the security threats relevant to TrustVault, the implemented control, the exact
automated evidence, and the remaining limitation.

## Verification status (2026-12-12)

Results observed during the latest local and public checks:

- Backend suite: **58 passed** using the isolated in-memory SQLite test setup. Five dependency
  deprecation warnings were reported.
- PostgreSQL-specific suite: **not run in this verification**. The configured local PostgreSQL
  test server at `localhost:5433` was unavailable. SQLite passing does not verify PostgreSQL role
  privileges, migration behavior, or trigger enforcement.
- G1–G5 automated cases: passed as part of the SQLite suite; this is local test evidence, not proof
  that the deployed service has passed the same acceptance tests.
- Frontend ESLint and production build: **passed**.
- Public reachability: the frontend returned HTTP 200. Backend `/api/v1/health` returned HTTP 200
  with `{"status":"ok","database":"connected"}`.
- Authenticated public G1–G5 flows and production audit verification: **not tested**.
- File retrieval after restart: reported by the project owner as verified; the procedure and storage
  provider were not independently captured in this review.

The latest backend run used this isolated SQLite configuration from the repository root:

```powershell
$env:TEST_DATABASE_URL = "sqlite:///:memory:"
$env:TEST_MIGRATION_DATABASE_URL = "sqlite://migration@/:memory:"
.\backend\.venv\Scripts\python.exe -m pytest -q
```

The second URL is only a test setting for configuration validation; the SQLite fixture uses one
in-memory engine. This run does not exercise PostgreSQL migrations, role privileges, or triggers.

Mypy, Ruff, Bandit, pip-audit, npm audit, Docker, and Alembic checks are documented as passing in
earlier project verification, but were not rerun during these latest checks. See
`PRODUCTION_DEPLOYMENT_REPORT.md` for the deployment-specific verification boundary.

## Threat-to-test matrix

| ID | Threat | Gate | Mitigation and implementation | Test evidence | Result |
|---|---|---|---|---|---|
| T1 | IDOR / BOLA | G1 | Live owner/share/admin check in `AuthorizationService.authorize_with_permission`; private documents return `404` to unauthorized users | `test_security_gates.py::test_g1_private_document_isolation_and_unauthenticated_rejection` | Passed |
| T2 | Direct API, listing, or body-ID manipulation | G1 | Session identity is server-derived; owner and share queries filter by that identity | `test_adversarial_security.py::test_g1_adversarial_body_manipulation_and_alternate_routes` | Passed |
| T3 | VIEW permission downloaded or upgraded | G3 | `/download` requires `DOWNLOAD`; share mutation requires owner/admin `SHARE` authorization | `test_security_gates.py::test_g3_view_vs_download_permission_enforcement_and_escalation_rejection` | Passed |
| T4 | Revoked or expired share reused | G2 | Live database check of `revoked_at` and `expires_at`; no cached authorization or public signed URL | `test_security_gates.py::test_g2_immediate_revocation_across_view_download_and_listings`; `test_adversarial_security.py::test_g2_existing_session_and_expired_share_rejected_immediately` | Passed |
| T5 | Direct/private file-path access | G1 | Files never use public static directories; UUIDv4 keys, strict path validation, and backend-only delivery | `test_storage_security.py::test_private_storage_cannot_be_accessed_directly_over_http`; `test_storage_security.py::test_storage_key_is_unpredictable_and_read_blocks_traversal` | Passed |
| T6 | Malicious or spoofed upload | Hardening | Extension allowlist, filename sanitization, size limit, MIME consistency, magic bytes, and UTF-8 validation | `test_storage_security.py::test_invalid_paths_and_malicious_filenames_are_rejected`; `test_magic_byte_spoofing_is_rejected`; `test_file_size_limits_are_enforced` | Passed |
| T7 | Session theft, fixation, or password attack | Hardening | Argon2id, opaque tokens stored only as hashes, logout invalidation, HttpOnly/Secure/SameSite cookies, database rate limiting | `test_auth_security.py::test_session_secrets_are_never_stored_in_plaintext`; `test_auth_security.py::test_session_invalidation_works_after_logout`; `test_auth_security.py::test_login_rate_limiting_blocks_brute_force` | Passed |
| T8 | CSRF on state-changing actions | Hardening | Double-cookie/header CSRF check with constant-time token comparison | `test_adversarial_security.py::test_csrf_protection_enforced_on_state_changing_endpoints` | Passed |
| T9 | SQL injection or wildcard abuse | Hardening | SQLAlchemy parameter binding and escaped recipient-search wildcards | `test_adversarial_security.py::test_sqli_like_wildcard_and_security_headers` | Passed |
| T10 | Audit record edit or deletion | G5 | No app update/delete API, PostgreSQL immutable trigger, migration-owned audit table, runtime `SELECT,INSERT` only, HMAC chain | `test_audit_trail.py::test_g5_api_and_database_immutability_and_tamper_detection`; `test_adversarial_security.py::test_g5_cli_audit_verification_command` | Passed |
| T11 | Concurrent share/revoke/audit race | G2/G5 | PostgreSQL advisory chain lock, atomic revocation update, conditional active-share uniqueness | `test_concurrency_reliability.py` | Passed |
| T12 | Unauthorized delete or metadata mutation | G4 | `DELETE`, `UPDATE`, and `SHARE` operations require owner or authenticated administrator | `test_security_gates.py::test_g4_owner_admin_mutations_and_ordinary_user_denials` | Passed |
| T13 | Role or user-ID impersonation | G4 | Role is never accepted by registration/profile payloads; ordinary registration is hardcoded | `test_auth_security.py::test_users_cannot_impersonate_another_user_or_escalate_role` | Passed |
| T14 | Host or proxy misconfiguration | Hardening | Explicit `ALLOWED_HOSTS`, exact CORS origins, secure-cookie and proxy settings | `test_configuration.py::test_production_settings_reject_wildcard_trusted_hosts`; `test_sqli_like_wildcard_and_security_headers` | Passed |
| T15 | Private object-storage misuse | G1/Hardening | R2 objects use UUIDv4 keys and remain private; bytes pass through backend authorization | `test_storage_security.py::test_r2_private_storage_round_trip_and_unpredictable_key` | Passed |

## Detailed threat analysis

### T1 — IDOR / BOLA

- **Scenario:** Ordinary user B substitutes A's document ID.
- **Capability:** Valid account, authenticated session, and direct HTTP requests.
- **Impact:** Document metadata or file disclosure.
- **Attack path:** `GET /documents/{id}`, `/view`, `/download`, or `/shares`.
- **Control:** `app/services/authorization_service.py` checks owner, admin, and active share on every
  document operation. Unauthorized and nonexistent documents use the same `404` response.
- **Evidence:** `test_security_gates.py::test_g1_private_document_isolation_and_unauthenticated_rejection`.
- **Limitation:** External HTTP deployment testing remains required for public verification.

### T2 — Unauthorized listing and request-body manipulation

- **Scenario:** A user supplies `owner_id`, `user_id`, or uses another user's list route.
- **Control:** Session-derived identity; owned/shared listing queries are filtered server-side;
  schemas forbid extra identity fields.
- **Evidence:** `test_adversarial_security.py::test_g1_adversarial_body_manipulation_and_alternate_routes`.
- **Limitation:** None identified in application query and request-body handling.

### T3 — Permission escalation

- **Scenario:** VIEW recipient attempts `/download`, PATCHes a share, or changes another user's permission.
- **Control:** Separate `VIEW` and `DOWNLOAD` operations; share mutation requires `SHARE` authorization.
- **Evidence:** `test_security_gates.py::test_g3_view_vs_download_permission_enforcement_and_escalation_rejection`.
- **Limitation:** Inline viewing necessarily gives the browser document bytes; this is access control,
  not DRM.

### T4 — Revocation and stale links

- **Scenario:** A previously successful view/download URL is reused after revocation.
- **Control:** Every request reads the live share state. Revocation is an atomic
  `revoked_at IS NULL` update. No public signed or cached authorization link exists.
- **Evidence:** `test_security_gates.py::test_g2_immediate_revocation_across_view_download_and_listings`;
  `test_adversarial_security.py::test_g2_existing_session_and_expired_share_rejected_immediately`.
- **Limitation:** Files already rendered or saved locally cannot be remotely erased.

### T5/T15 — Private storage and path traversal

- **Scenario:** An HTTP caller guesses a storage path or supplies `../`/invalid keys.
- **Control:** Storage keys are random 32-character hex values. Local storage is outside web roots and
  validates containment. R2 storage uses private objects and the same UUID key contract.
- **Evidence:** `test_storage_security.py::test_private_storage_cannot_be_accessed_directly_over_http`;
  `test_storage_key_is_unpredictable_and_read_blocks_traversal`;
  `test_r2_private_storage_round_trip_and_unpredictable_key`.
- **Limitation:** R2 credentials, bucket privacy, and byte persistence require external provider testing.

### T6 — Malicious file uploads

- **Scenario:** Executable, traversal-name, oversized, or MIME-spoofed file is uploaded.
- **Control:** `.pdf/.png/.jpg/.jpeg/.txt` allowlist, 10 MiB limit, filename rejection, magic-byte and
  UTF-8 validation.
- **Evidence:** `test_storage_security.py::test_invalid_paths_and_malicious_filenames_are_rejected`;
  `test_magic_byte_spoofing_is_rejected`; `test_file_size_limits_are_enforced`.
- **Limitation:** Full malware scanning and PDF/image exploit analysis are not implemented.

### T7 — Sessions and brute force

- **Scenario:** Password guessing or stolen session/CSRF secrets.
- **Control:** Argon2id, session and CSRF tokens as random opaque values, only hashes stored, logout
  invalidation, secure cookies, database-backed login and registration limits.
- **Evidence:** `test_auth_security.py::test_session_secrets_are_never_stored_in_plaintext`;
  `test_auth_security.py::test_session_invalidation_works_after_logout`;
  `test_auth_security.py::test_login_rate_limiting_blocks_brute_force`;
  `test_rate_limit.py`.
- **Limitation:** Production depends on HTTPS and correct proxy/client-IP configuration.

### T8 — CSRF

- **Scenario:** External site causes an authenticated browser to execute a state-changing request.
- **Control:** State-changing routes require `X-CSRF-Token`; the presented value is checked against
  the server-side session CSRF hash.
- **Evidence:** `test_adversarial_security.py::test_csrf_protection_enforced_on_state_changing_endpoints`.
- **Limitation:** It relies on protection against script injection and exact HTTPS/CORS configuration.

### T9 — SQL injection

- **Scenario:** SQL syntax or wildcards are inserted into search or audit filters.
- **Control:** SQLAlchemy bound parameters and escaped `.ilike()` wildcards.
- **Evidence:** `test_adversarial_security.py::test_sqli_like_wildcard_and_security_headers`.
- **Limitation:** None identified in application query construction.

### T10 — Audit tampering

- **Scenario:** Runtime compromise or database administrator attempts to update/delete audit rows.
- **Control:** No app mutation endpoint, migration-owned table, trigger rejects update/delete, runtime
  role only has `SELECT,INSERT`, and every row is linked using HMAC-SHA256.
- **Evidence:** `test_audit_trail.py::test_g5_api_and_database_immutability_and_tamper_detection`;
  `test_adversarial_security.py::test_g5_cli_audit_verification_command`.
- **Limitation:** A DBA combined with the HMAC key could rewrite history. External WORM export or
  external hash anchoring is required to defeat that combined threat.

### T11 — Concurrent operations

- **Scenario:** Duplicate shares, concurrent revocation, or concurrent audit writes.
- **Control:** Advisory lock for audit-chain writes, conditional share revocation, and an active-share
  uniqueness constraint.
- **Evidence:** `test_concurrency_reliability.py`.
- **Limitation:** PostgreSQL behavior is the production guarantee; SQLite tests are a local fallback.

### T12/T13 — Owner/admin controls and role spoofing

- **Scenario:** Ordinary recipient tries to share, revoke, delete, or change ownership/role.
- **Control:** Backend owner/admin authorization; registration and profile schemas cannot set role or ID.
- **Evidence:** `test_security_gates.py::test_g4_owner_admin_mutations_and_ordinary_user_denials`;
  `test_auth_security.py::test_users_cannot_impersonate_another_user_or_escalate_role`.
- **Limitation:** Administrator management is role-based and also requires authentication and authorization.

### T14 — Host/CORS misconfiguration

- **Scenario:** Requests use untrusted hosts or cross-origin requests are allowed too broadly.
- **Control:** Exact CORS origin list, production trusted-host validation, wildcard-host rejection,
  secure production cookies.
- **Evidence:** `test_configuration.py::test_production_settings_reject_wildcard_trusted_hosts`;
  `test_configuration.py::test_production_settings_reject_insecure_session_cookies`.
- **Limitation:** Real values must be configured on the deployed host.

## Independent verification command

```powershell
cd backend
python -m app.verify_audit --json
```

Exit code `0` and `"valid": true` mean sequence, previous hash, and HMAC verification passed.
