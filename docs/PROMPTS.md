# TrustVault — AI Development & Security Review Log

This document records genuine engineering interactions, design decisions, and corrections made during Phase 2 development.

## 5. Closing Phase 2 Security Review Findings
- **Finding**: Unauthorized existing document IDs returned `403`, while random IDs returned `404`, leaking document existence.
- **Correction**: Authorization denials for users without an owner/admin/active-share relationship now return the generic `404 Document not found` after internal denial auditing. Regression tests compare private, nonexistent, and revoked-document responses across metadata, view, download, and owner-only operations. A valid recipient whose share grants a lower permission still receives `403` for an operation not covered by that permission.
- **Finding**: Phase 1 audit records were backfilled by migration 0003 with unlinked plain SHA-256 values, and the same database role was used for migrations and runtime.
- **Correction**: New migration 0004 reseals historical records deterministically using the runtime canonical HMAC-SHA256 format and a stable required `AUDIT_HMAC_SECRET`; it verifies every sequence, link, and signature before commit. Compose/bootstrap now separate migration and runtime roles, with runtime audit privileges restricted to `SELECT` and `INSERT` and no object ownership.
- **Compatibility caveat**: Historical rows are sealed at migration time; this cannot establish whether they were tampered with before that moment. Existing databases whose objects are still owned by the former combined role require DBA-led schema/object ownership transfer before applying the new migration.

## 1. Migrating Phase 1 `READ`/`WRITE` Permissions to `VIEW`/`DOWNLOAD`
- **Context**: Phase 1 modeled `SharePermission` as `read | write` and exposed a single `/download` endpoint.
- **Correction**: Phase 2 required strict separation between inline viewing (`VIEW`) and attachment downloading (`DOWNLOAD`) under G3. We updated `SharePermission` (`view`, `download`), added Alembic migration `20261209_0003` to migrate the PostgreSQL `share_permission` enum, split delivery into `/documents/{id}/view` and `/documents/{id}/download`, and updated `AuthorizationService` so `VIEW` shares are denied (`403`) on `/download`.

## 2. Eliminating Duplicate Audit Entries for Admin Access
- **Context**: In Phase 1, `AuthorizationService.authorize_document_access` recorded an `admin.document.*` audit entry whenever an admin accessed a document.
- **Correction**: Under Phase 2 G5, every successful action (`VIEW`, `DOWNLOAD`, `SHARE`, `REVOKE`, `UPLOAD`, `UPDATE`, `DELETE`) must produce **exactly one** audit record. Recording in both `AuthorizationService` and the action service/router would have produced two entries for admin actions. We refactored `AuthorizationService` to audit only `denied` outcomes, while the action handler records the single `success` audit entry (with `as_admin: true` metadata when applicable).

## 3. Fixing Concurrent Revocation Race Discovered by Tests
- **Context**: While running `test_concurrent_revocation_and_access_check` with 3 concurrent worker threads, `len(revoke_audits)` was `2` instead of `1`.
- **Root Cause**: `SharingService.revoke` used `SELECT ... FOR UPDATE` followed by checking `share.revoked_at is None`. On SQLite (used as the fallback test database when PostgreSQL is unavailable), `FOR UPDATE` is a no-op, allowing two threads to observe `revoked_at IS NULL` concurrently.
- **Correction**: Replaced the read-then-update pattern with an atomic conditional `UPDATE document_shares SET revoked_at = ..., revoked_by_id = ... WHERE id = ... AND document_id = ... AND revoked_at IS NULL` in `ShareRepository.revoke_if_active`. Only the single thread whose `rowcount == 1` emits the `REVOKE` audit entry.

## 4. Handling Multi-Threaded Concurrency Tests on SQLite `:memory:`
- **Context**: `test_concurrent_uploads_produce_consistent_files_and_valid_audit_chain` initially failed with `sqlite3.OperationalError: cannot commit transaction - SQL statements in progress` when `TEST_DATABASE_URL` was `sqlite+pysqlite:///:memory:`.
- **Root Cause**: In `conftest.py`, `:memory:` SQLite uses `StaticPool`, meaning all threads share a single DBAPI connection.
- **Correction**: Added `_concurrent_session_factory` in `test_concurrency_reliability.py` (matching the pattern in `test_rate_limit.py`) to use a temporary file-backed SQLite engine with `timeout=30` when running in `:memory:` mode, while using the real connection pool when running against PostgreSQL.
