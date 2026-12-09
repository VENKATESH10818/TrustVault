# TrustVault — Comprehensive Threat Model & Verification Matrix

This document provides an adversarial threat model for **TrustVault**, covering all mandatory security gates (**G1–G5**) and application hardening controls. Every implemented mitigation references the exact backend symbol/file and an executed automated test case.

---

## 1. Threat-to-Test Traceability Matrix

| ID | Threat Name | Gate | Primary Backend Control | Automated Test File & Case | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **T-01** | IDOR / BOLA (Insecure Direct Object Reference) | G1 | `AuthorizationService.authorize_with_permission` (`app/services/authorization_service.py`) | `tests/test_security_gates.py::test_g1_private_document_isolation_and_unauthenticated_rejection` | PASSED |
| **T-02** | Unauthorized Document Access (Direct, Listing & Body Spoofing) | G1 | `get_current_session`, `AuthorizationService`, `DocumentRepository.list_owned_by_user` | `tests/test_adversarial_security.py::test_g1_adversarial_body_manipulation_and_alternate_routes` | PASSED |
| **T-03** | Permission Escalation (`VIEW` → `DOWNLOAD` / Self-Share Edit) | G3 | `AuthorizationService` (`DocumentOperation.DOWNLOAD` check), `RegisterRequest(extra="forbid")` | `tests/test_security_gates.py::test_g3_view_vs_download_permission_enforcement_and_escalation_rejection` | PASSED |
| **T-04** | Revoked-Link & Expired-Share Reuse | G2 | Live DB check in `ShareRepository.get_active_share` (`revoked_at IS NULL`, `expires_at > now()`) | `tests/test_security_gates.py::test_g2_immediate_revocation_across_view_download_and_listings`, `tests/test_adversarial_security.py::test_g2_existing_session_and_expired_share_rejected_immediately` | PASSED |
| **T-05** | Insecure File Storage & Direct Path Access | G1 | `LocalPrivateStorage` / `R2PrivateStorage` (`app/storage/*.py`) with UUIDv4 hex keys and private object access | `tests/test_storage_security.py::test_private_storage_cannot_be_accessed_directly_over_http`, `test_storage_key_is_unpredictable_and_read_blocks_traversal`, `test_r2_private_storage_round_trip_and_unpredictable_key` | PASSED |
| **T-06** | Malicious File Upload & MIME-Type Spoofing | Hardening | `validate_file_content`, `sanitize_display_filename` (`app/storage/local.py`) | `tests/test_storage_security.py::test_invalid_paths_and_malicious_filenames_are_rejected`, `test_magic_byte_spoofing_is_rejected`, `test_file_size_limits_are_enforced` | PASSED |
| **T-07** | Session Compromise, Brute-Force & Fixation | Hardening | `hash_session_token`, `DatabaseRateLimiter`, `Argon2id`, `HttpOnly` cookies (`app/core/security.py`, `app/core/rate_limit.py`) | `tests/test_auth_security.py::test_session_invalidation_works_after_logout`, `test_login_rate_limiting_blocks_brute_force`, `tests/test_rate_limit.py` | PASSED |
| **T-08** | Cross-Site Request Forgery (CSRF) | Hardening | `verify_csrf` (`app/dependencies/auth.py`) with `X-CSRF-Token` constant-time HMAC check | `tests/test_adversarial_security.py::test_csrf_protection_enforced_on_state_changing_endpoints` | PASSED |
| **T-09** | SQL Injection & LIKE Wildcard Abuse | Hardening | SQLAlchemy parameterized queries, `UserRepository.search_active_recipients` wildcard escaping | `tests/test_adversarial_security.py::test_sqli_like_wildcard_and_security_headers` | PASSED |
| **T-10** | Audit Log Tampering & Deletion | G5 | PostgreSQL `BEFORE UPDATE OR DELETE` trigger, role separation (`SELECT, INSERT` only), HMAC-SHA256 chain (`app/services/audit_service.py`, `app/verify_audit.py`) | `tests/test_audit_trail.py::test_g5_api_and_database_immutability_and_tamper_detection`, `tests/test_adversarial_security.py::test_g5_cli_audit_verification_command` | PASSED |
| **T-11** | Concurrent Access, Duplicate Shares & Revocation Races | G2 / G5 | `pg_advisory_xact_lock`, partial unique index, atomic `UPDATE ... WHERE revoked_at IS NULL` | `tests/test_concurrency_reliability.py` (all 4 tests) | PASSED |
| **T-12** | Unauthorized Document Deletion & Metadata Mutation | G4 | `AuthorizationService` (`DocumentOperation.DELETE` / `UPDATE` / `SHARE` restricted to owner/admin) | `tests/test_security_gates.py::test_g4_owner_admin_mutations_and_ordinary_user_denials` | PASSED |
| **T-13** | Privilege Escalation (Role Spoofing & Admin Bypass) | G4 | `require_admin` (`app/dependencies/auth.py`), `UserRole.USER` hardcoded in `AuthService.register`, `extra="forbid"` | `tests/test_auth_security.py::test_users_cannot_impersonate_another_user_or_escalate_role`, `tests/test_security_gates.py::test_g4_owner_admin_mutations_and_ordinary_user_denials` | PASSED |

---

## 2. Detailed Threat Analysis

### T-01: IDOR / BOLA (Insecure Direct Object Reference / Broken Object Level Authorization)
- **Threat Scenario**: Authenticated User B attempts to read, view, download, or inspect shares of User A's private document by substituting `document_id` UUIDs in API requests.
- **Attacker Capability**: Authenticated ordinary user with valid session and CSRF cookies; can enumerate or guess UUIDs and craft arbitrary HTTP requests.
- **Potential Impact**: Unauthorized disclosure of confidential documents and metadata.
- **Attack Path**: Send `GET /api/v1/documents/{doc_id}`, `GET /api/v1/documents/{doc_id}/view`, `GET /api/v1/documents/{doc_id}/download`, or `GET /api/v1/documents/{doc_id}/shares` with another user's `doc_id`.
- **Implemented Mitigation**: Every document endpoint invokes `AuthorizationService.authorize_with_permission` against live PostgreSQL state. Users without ownership, `ADMIN` role, or an active share receive a uniform `404 Document not found.` response (concealing existence), and the denial is recorded in `audit_logs`.
- **Relevant Backend Implementation**: `AuthorizationService.authorize_with_permission` (`backend/app/services/authorization_service.py`), `backend/app/routers/documents.py`.
- **Automated Test**: `tests/test_security_gates.py::test_g1_private_document_isolation_and_unauthenticated_rejection`.
- **Actual Test Result**: **PASSED** (all unauthorized requests returned `404 {"detail": "Document not found."}` with zero payload leakage).
- **Remaining Limitations**: UUIDv4 identifiers are unguessable, and responses conceal existence, though timing differences between DB lookup and denial audit commit are not constant-time padded.

### T-02: Unauthorized Document Access (Unauthenticated, Listing & Body Spoofing)
- **Threat Scenario**: Unauthenticated caller or malicious user attempts to access documents without a session, via listing endpoints, or by injecting `owner_id`/`user_id` into request bodies.
- **Attacker Capability**: Unauthenticated network attacker or authenticated ordinary user.
- **Potential Impact**: Bypass of authentication or cross-tenant data leakage.
- **Attack Path**: Call `/documents/owned`, `/documents/shared-with-me`, or `/audit-logs` without cookies; or send `POST /documents` with `owner_id=<victim_id>`.
- **Implemented Mitigation**: `get_current_session` validates the HMAC-SHA256 digest of the `HttpOnly` session cookie against `sessions`. Listing queries filter strictly by `current_user.id`. `owner_id` and `actor_id` are always derived from `current_user.id`, never request payloads.
- **Relevant Backend Implementation**: `get_current_session` (`backend/app/dependencies/auth.py`), `DocumentRepository.list_owned_by_user`, `ShareRepository.list_shared_with_user`.
- **Automated Test**: `tests/test_adversarial_security.py::test_g1_adversarial_body_manipulation_and_alternate_routes`, `tests/test_auth_security.py::test_unauthenticated_requests_are_rejected`.
- **Actual Test Result**: **PASSED** (unauthenticated requests return `401`; spoofed `owner_id` is ignored).
- **Remaining Limitations**: Requires TLS in production so session cookies cannot be sniffed on the wire.

### T-03: Permission Escalation (`VIEW` → `DOWNLOAD`)
- **Threat Scenario**: User B is granted `VIEW`-only permission on User A's document and attempts to download it as an attachment or upgrade their own share to `DOWNLOAD`.
- **Attacker Capability**: Authenticated share recipient with `VIEW` permission.
- **Potential Impact**: Unauthorized file exfiltration via `/download` or self-service privilege escalation.
- **Attack Path**: Call `GET /api/v1/documents/{id}/download` directly or `PATCH /api/v1/documents/{id}/shares/{share_id}` with `{"permission": "download"}`.
- **Implemented Mitigation**: `/view` checks `DocumentOperation.VIEW` and sets `Content-Disposition: inline`; `/download` checks `DocumentOperation.DOWNLOAD`, rejecting `VIEW` shares with `403`. `PATCH /shares/{share_id}` requires `DocumentOperation.SHARE` (owner/admin only).
- **Relevant Backend Implementation**: `AuthorizationService.authorize_with_permission`, `download_document`, `update_document_share` (`backend/app/routers/documents.py`).
- **Automated Test**: `tests/test_security_gates.py::test_g3_view_vs_download_permission_enforcement_and_escalation_rejection`.
- **Actual Test Result**: **PASSED** (`403` returned on `/download` and `PATCH /shares/{id}` for `VIEW` user).
- **Remaining Limitations**: Browser-based inline viewing inherently sends the document bytes to the user's browser for rendering (`Content-Disposition: inline` is an HTTP semantic boundary, not DRM).

### T-04: Revoked-Link & Expired-Share Reuse
- **Threat Scenario**: User B's share is revoked by User A (or expires), and User B immediately retries using the previously working `/view` URL, `/download` URL, document ID, or an existing browser session.
- **Attacker Capability**: Previously authorized recipient holding saved URLs and an active session cookie.
- **Potential Impact**: Continued access to confidential documents after revocation.
- **Attack Path**: Replay `GET /api/v1/documents/{id}/view` or `/download` using saved session cookies immediately after `DELETE /api/v1/documents/{id}/shares/{share_id}` commits.
- **Implemented Mitigation**: TrustVault issues no pre-signed URLs and caches no authorization decisions. Every request queries `ShareRepository.get_active_share` (`revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())`).
- **Relevant Backend Implementation**: `ShareRepository.get_active_share` (`backend/app/repositories/share_repo.py`), `SharingService.revoke`.
- **Automated Test**: `tests/test_security_gates.py::test_g2_immediate_revocation_across_view_download_and_listings`, `tests/test_adversarial_security.py::test_g2_existing_session_and_expired_share_rejected_immediately`.
- **Actual Test Result**: **PASSED** (all post-revocation and post-expiration requests return `404`).
- **Remaining Limitations**: Any bytes already downloaded or cached in the client's local OS/browser memory prior to revocation cannot be remotely wiped.

### T-05: Insecure File Storage & Direct Path Access
- **Threat Scenario**: Attacker attempts to fetch uploaded files directly via static HTTP paths (`/private_storage/...`) or traverse the filesystem using `storage_key`.
- **Attacker Capability**: Unauthenticated or authenticated HTTP client.
- **Potential Impact**: Bypass of authentication/authorization and arbitrary file read.
- **Attack Path**: Request `/private_storage/{uuid}` over HTTP or supply `../` in storage keys.
- **Implemented Mitigation**: Files are stored outside web-served directories under random 32-hex UUIDv4 keys (`storage_key` is never exposed in API responses). `LocalPrivateStorage._resolve_safe_path` enforces regex `^[a-f0-9]{32}$` and `Path.is_relative_to(self._root_dir)`. Production can select `R2PrivateStorage`, which stores private objects through a private S3-compatible bucket and still delivers bytes only after live backend authorization.
- **Relevant Backend Implementation**: `LocalPrivateStorage` (`backend/app/storage/local.py`), `R2PrivateStorage` (`backend/app/storage/r2.py`).
- **Automated Test**: `tests/test_storage_security.py::test_private_storage_cannot_be_accessed_directly_over_http`, `test_storage_key_is_unpredictable_and_read_blocks_traversal`, `test_r2_private_storage_round_trip_and_unpredictable_key`.
- **Actual Test Result**: **PASSED**.
- **Remaining Limitations**: Local disk storage requires a persistent volume in containerized deployments; multi-replica horizontal scaling would require a shared POSIX volume or S3-compatible private bucket.

### T-06: Malicious File Upload & MIME-Type Spoofing
- **Threat Scenario**: Attacker uploads executable scripts (`.exe`, `.html`, `.svg`), path-traversal filenames (`../../etc/passwd.txt`), null-byte filenames, oversized payloads, or renames an executable to `.pdf` with spoofed `Content-Type`.
- **Attacker Capability**: Authenticated user calling `POST /api/v1/documents`.
- **Potential Impact**: Stored XSS, server disk exhaustion, or downstream malware distribution.
- **Attack Path**: Upload multipart form data with `xss.html`, `payload.exe`, or `evil.pdf` containing `MZ...` bytes.
- **Implemented Mitigation**: Strict extension allowlist (`.pdf`, `.png`, `.jpg`, `.jpeg`, `.txt`), filename control-char/traversal rejection, declared MIME consistency check, magic-byte / UTF-8 validation, and `MAX_UPLOAD_SIZE_BYTES` (10 MiB) read cap. Delivery sets `X-Content-Type-Options: nosniff`.
- **Relevant Backend Implementation**: `validate_file_content`, `sanitize_display_filename` (`backend/app/storage/local.py`), `upload_document` (`backend/app/routers/documents.py`).
- **Automated Test**: `tests/test_storage_security.py::test_invalid_paths_and_malicious_filenames_are_rejected`, `test_magic_byte_spoofing_is_rejected`, `test_file_size_limits_are_enforced`.
- **Actual Test Result**: **PASSED** (all 12 malicious filename/extension cases, magic-byte spoofing, and size limit tests passed).
- **Remaining Limitations**: Magic-byte validation checks file headers (`%PDF-`, PNG, JPEG) rather than performing full PDF/image re-encoding or antivirus scanning.

### T-07: Session Compromise, Brute-Force & Session Fixation
- **Threat Scenario**: Attacker brute-forces user passwords, steals session tokens from DB leaks, or attempts session fixation.
- **Attacker Capability**: Network attacker making repeated login/registration requests or attacker with read-only DB dump.
- **Potential Impact**: Account takeover or DoS via Argon2id CPU exhaustion.
- **Attack Path**: High-rate `POST /api/v1/auth/login` or `/register` requests; reading `sessions` table.
- **Implemented Mitigation**: Argon2id password hashing + constant-time dummy hash verification; fresh 256-bit `secrets.token_urlsafe(32)` session/CSRF tokens on every login (stored only as HMAC-SHA256 digests); PostgreSQL-backed atomic `DatabaseRateLimiter` on both login and registration (`429 Retry-After`, fail-closed `503`).
- **Relevant Backend Implementation**: `AuthService` (`backend/app/services/auth_service.py`), `DatabaseRateLimiter` (`backend/app/core/rate_limit.py`), `app/core/security.py`.
- **Automated Test**: `tests/test_auth_security.py`, `tests/test_rate_limit.py`, `tests/test_adversarial_security.py::test_registration_rate_limit_blocks_spam`.
- **Actual Test Result**: **PASSED**.
- **Remaining Limitations**: Behind a reverse proxy, `TRUST_PROXY_HEADERS=true` must be configured so rate limiting keys on real client IPs rather than the proxy IP.

### T-08: Cross-Site Request Forgery (CSRF)
- **Threat Scenario**: Malicious third-party website tricks an authenticated TrustVault user's browser into submitting a state-changing request (e.g., sharing or deleting a document).
- **Attacker Capability**: Controls an external webpage visited by a logged-in TrustVault user.
- **Potential Impact**: Unauthorized document sharing, metadata modification, deletion, or logout.
- **Attack Path**: Cross-origin `<form>` POST or `fetch(..., {credentials: "include"})` without the `X-CSRF-Token` header.
- **Implemented Mitigation**: `SameSite=Lax` (or `None; Secure` in cross-origin HTTPS) cookies combined with mandatory `verify_csrf` dependency on all state-changing routes, verifying `X-CSRF-Token` against `session.csrf_token_hash` in constant time.
- **Relevant Backend Implementation**: `verify_csrf` (`backend/app/dependencies/auth.py`).
- **Automated Test**: `tests/test_adversarial_security.py::test_csrf_protection_enforced_on_state_changing_endpoints`.
- **Actual Test Result**: **PASSED** (`403` when `X-CSRF-Token` is missing or tampered).
- **Remaining Limitations**: Relies on XSS prevention (React auto-escaping + strict Nginx CSP) so scripts cannot read `trustvault_csrf` or exfiltrate it.

### T-09: SQL Injection & LIKE Wildcard Abuse
- **Threat Scenario**: Attacker injects SQL syntax into search (`q`), audit log filters (`action`, `outcome`), or login fields.
- **Attacker Capability**: Unauthenticated or authenticated user supplying crafted query/JSON strings.
- **Potential Impact**: Unauthorized data extraction or database corruption.
- **Attack Path**: `GET /api/v1/users/search?q=' OR '1'='1` or `?q=%25`.
- **Implemented Mitigation**: All queries use SQLAlchemy ORM / bound parameters; `search_active_recipients` escapes `\`, `%`, and `_` with `escape="\\"` before `.ilike()`.
- **Relevant Backend Implementation**: `UserRepository.search_active_recipients` (`backend/app/repositories/user_repo.py`), `AuditRepository.query_logs`.
- **Automated Test**: `tests/test_adversarial_security.py::test_sqli_like_wildcard_and_security_headers`.
- **Actual Test Result**: **PASSED**.
- **Remaining Limitations**: None identified in application query paths.

### T-10: Audit Log Tampering & Deletion
- **Threat Scenario**: Attacker or compromised runtime application role attempts to `UPDATE` or `DELETE` `audit_logs` records, disable triggers, or rewrite historical entries.
- **Attacker Capability**: Compromised application runtime DB role, or privileged DBA attempting silent modification.
- **Potential Impact**: Repudiation of malicious actions and loss of forensic integrity.
- **Attack Path**: `PUT/PATCH/DELETE /api/v1/audit-logs/{id}` via API, SQL `UPDATE`/`DELETE` as `trustvault_app`, or DBA disabling trigger and editing a row.
- **Implemented Mitigation**: No update/delete API endpoints exist. PostgreSQL `trg_audit_logs_immutable` blocks `UPDATE`/`DELETE`; `trustvault_app` is non-superuser, non-owner, and holds only `SELECT, INSERT` on `audit_logs`. Every row is chained with `sequence_number`, `previous_hash`, and HMAC-SHA256 (`AUDIT_HMAC_SECRET`). Both `GET /api/v1/audit-logs/verify` and `python -m app.verify_audit` verify the full chain.
- **Relevant Backend Implementation**: `AuditService` (`backend/app/services/audit_service.py`), `backend/app/verify_audit.py`, `alembic/versions/20261210_0004_audit_hmac_and_runtime_roles.py`.
- **Automated Test**: `tests/test_audit_trail.py::test_g5_api_and_database_immutability_and_tamper_detection`, `tests/test_adversarial_security.py::test_g5_cli_audit_verification_command`.
- **Actual Test Result**: **PASSED**.
- **Remaining Limitations**: A privileged DBA who *also* possesses `AUDIT_HMAC_SECRET` could disable the trigger and recompute the entire chain from a modified row forward. External WORM log shipping or periodic external hash anchoring is required to defeat a combined DBA + secret-compromise threat.

### T-11: Concurrent Access, Duplicate Shares & Revocation Races
- **Threat Scenario**: Concurrent threads upload documents simultaneously (risking audit chain forks), share the same document with the same recipient twice, or race revocation against access/another revocation.
- **Attacker Capability**: Concurrent HTTP clients or multi-worker deployment.
- **Potential Impact**: Broken audit hash chain, duplicate active shares, or duplicate `REVOKE` audit entries.
- **Attack Path**: Simultaneous `POST /documents`, `POST /shares`, or `DELETE /shares/{id}` requests.
- **Implemented Mitigation**: `pg_advisory_xact_lock` serializes audit chain writes; partial unique index `uq_document_shares_active` prevents duplicate active shares; `ShareRepository.revoke_if_active` executes an atomic conditional `UPDATE ... WHERE revoked_at IS NULL`.
- **Relevant Backend Implementation**: `AuditRepository.acquire_chain_lock`, `ShareRepository.revoke_if_active`.
- **Automated Test**: `tests/test_concurrency_reliability.py` (all 4 tests).
- **Actual Test Result**: **PASSED**.
- **Remaining Limitations**: None under PostgreSQL; SQLite fallback uses process-local locking for tests only.

### T-12: Unauthorized Document Deletion & Metadata Mutation
- **Threat Scenario**: A `VIEW` or `DOWNLOAD` share recipient, or an unrelated user, attempts to rename or delete a document they do not own.
- **Attacker Capability**: Authenticated user or active share recipient.
- **Potential Impact**: Data destruction (ransom/vandalism) or integrity loss.
- **Attack Path**: `PATCH /api/v1/documents/{id}` or `DELETE /api/v1/documents/{id}` as recipient or outsider.
- **Implemented Mitigation**: `AuthorizationService` permits `UPDATE`, `DELETE`, and `SHARE` only for `document.owner_id == user.id` or `UserRole.ADMIN`. Share recipients receive `403`; outsiders receive `404`.
- **Relevant Backend Implementation**: `AuthorizationService.authorize_with_permission` (`backend/app/services/authorization_service.py`).
- **Automated Test**: `tests/test_security_gates.py::test_g4_owner_admin_mutations_and_ordinary_user_denials`.
- **Actual Test Result**: **PASSED**.
- **Remaining Limitations**: None identified.

### T-13: Privilege Escalation (Role Spoofing & Admin Bypass)
- **Threat Scenario**: Ordinary user attempts to register as `admin`, update their `role` via profile update, or call `/admin/status` and `/audit-logs/verify`.
- **Attacker Capability**: Unauthenticated or authenticated ordinary user.
- **Potential Impact**: Full administrative takeover of all documents and audit verification.
- **Attack Path**: Send `{"role": "admin"}` in `POST /auth/register` or `PATCH /users/me`, or call `GET /api/v1/admin/status`.
- **Implemented Mitigation**: `RegisterRequest` and `UserProfileUpdateRequest` use `ConfigDict(extra="forbid")`; `AuthService.register` hardcodes `UserRole.USER`; `require_admin` enforces `user.role == UserRole.ADMIN` from the server-side session.
- **Relevant Backend Implementation**: `require_admin` (`backend/app/dependencies/auth.py`), `AuthService.register`, `backend/app/schemas/auth.py`.
- **Automated Test**: `tests/test_auth_security.py::test_users_cannot_impersonate_another_user_or_escalate_role`, `tests/test_security_gates.py::test_g4_owner_admin_mutations_and_ordinary_user_denials`.
- **Actual Test Result**: **PASSED**.
- **Remaining Limitations**: Initial admin accounts must be provisioned out-of-band via database/seed administration.
