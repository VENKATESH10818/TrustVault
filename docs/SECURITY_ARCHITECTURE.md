# TrustVault — Security Architecture, Database & API Design

## 1. Security-First Design Principles

TrustVault is designed around **deny-by-default authorization**, **server-side session authority**, **isolated private storage**, and **tamper-evident auditing**:

1. **Zero Trust in Client Inputs**: Client-supplied user IDs, roles, document IDs, and UI permission flags are never trusted. Identity is derived exclusively from the server-side `sessions` table; permissions are evaluated against live PostgreSQL state on every request.
2. **No Public File Exposure**: Uploaded files are never placed in web-served static directories and are never assigned pre-signed or public URLs. Every byte served passes through `AuthorizationService` and backend-mediated streaming (`StreamingResponse`).
3. **Immediate Revocation (G2)**: Authorization checks query PostgreSQL directly without caching, so revoking a session or document share takes effect on the very next request.
4. **Tamper-Evident Auditability (G5)**: Every security-relevant action is transactionally recorded in an append-only, HMAC-SHA256 hash-chained `audit_logs` table protected by database triggers.

---

## 2. Database Schema & ER Diagram

```mermaid
erDiagram
    USERS ||--o{ SESSIONS : "has"
    USERS ||--o{ DOCUMENTS : "owns"
    USERS ||--o{ DOCUMENT_SHARES : "receives"
    USERS ||--o{ AUDIT_LOGS : "performs"
    DOCUMENTS ||--o{ DOCUMENT_SHARES : "shared_via"
    DOCUMENTS ||--o{ AUDIT_LOGS : "tracked_in"

    USERS {
        uuid id PK
        varchar email UK "NOT NULL"
        varchar full_name "NOT NULL"
        varchar password_hash "Argon2id, NOT NULL"
        user_role role "user | admin"
        boolean is_active "NOT NULL"
        timestamptz created_at
        timestamptz updated_at
    }

    SESSIONS {
        uuid id PK
        uuid user_id FK "CASCADE"
        varchar token_hash UK "HMAC-SHA256, NOT NULL"
        varchar csrf_token_hash "HMAC-SHA256, NOT NULL"
        varchar ip_address
        varchar user_agent
        timestamptz expires_at "NOT NULL"
        timestamptz revoked_at
        timestamptz created_at
        timestamptz updated_at
    }

    DOCUMENTS {
        uuid id PK
        uuid owner_id FK "RESTRICT, NOT NULL"
        varchar title "NOT NULL"
        varchar original_filename "Display only"
        varchar storage_key UK "UUIDv4 hex, NOT NULL"
        varchar content_type "NOT NULL"
        bigint size_bytes "CHECK > 0"
        varchar sha256_checksum "NOT NULL"
        boolean is_deleted "NOT NULL"
        timestamptz created_at
        timestamptz updated_at
    }

    DOCUMENT_SHARES {
        uuid id PK
        uuid document_id FK "CASCADE"
        uuid recipient_id FK "CASCADE"
        uuid granted_by_id FK "RESTRICT"
        share_permission permission "view | download"
        timestamptz revoked_at "NULL = active"
        uuid revoked_by_id FK "SET NULL"
        timestamptz expires_at
        timestamptz created_at
        timestamptz updated_at
    }

    AUDIT_LOGS {
        uuid id PK
        bigint sequence_number UK "NOT NULL"
        uuid actor_id FK "SET NULL"
        varchar action "NOT NULL"
        varchar resource_type "NOT NULL"
        uuid resource_id
        uuid document_id FK "SET NULL"
        varchar outcome "success | denied | failure"
        varchar ip_address
        varchar user_agent
        jsonb metadata_json "NOT NULL"
        varchar previous_hash "SHA256 hex, NOT NULL"
        varchar current_hash UK "HMAC-SHA256 hex, NOT NULL"
        timestamptz created_at
    }

    LOGIN_RATE_LIMITS {
        varchar key_hash PK "HMAC-SHA256 digest"
        integer attempts "CHECK > 0"
        timestamptz window_started_at
        timestamptz expires_at
    }
```

### Key Relationships & Constraints

- **Single Document Owner (`documents.owner_id -> users.id`)**: `NOT NULL` with `ON DELETE RESTRICT`, guaranteeing every document has exactly one accountable owner.
- **Historical Share Preservation (`document_shares`)**: Revoking a share atomically sets `revoked_at` and `revoked_by_id` (`UPDATE ... WHERE revoked_at IS NULL`) rather than deleting the row. A PostgreSQL **partial unique index** (`uq_active_document_share` on `(document_id, recipient_id) WHERE revoked_at IS NULL`) guarantees at most one active share per `(document, recipient)` while preserving full historical revocation records and allowing future re-sharing.
- **Opaque Hashed Sessions (`sessions`)**: Session tokens and CSRF tokens are 256-bit random values hashed with HMAC-SHA256 (`SECRET_KEY`) before persistence. Plaintext tokens are never stored.
- **Immutable Audit Chain (`audit_logs`)**: Protected by PostgreSQL trigger `trg_audit_logs_immutable` (`BEFORE UPDATE OR DELETE`) and `REVOKE UPDATE, DELETE ON TABLE audit_logs`.

---

## 3. Mandatory Authorization Flow (G1–G4)

Every document access passes through `AuthorizationService.authorize_with_permission`:

```mermaid
flowchart TD
    A["Incoming Request"] --> B{"Valid active session cookie?"}
    B -- No --> R401["401 Unauthorized"]
    B -- Yes --> C{"Document exists & not deleted?"}
    C -- No --> R404["404 Not Found"]
    C -- Yes --> D{"user.id == document.owner_id?"}
    D -- Yes --> ALLOW["Allow Access (owner)"]
    D -- No --> E{"user.role == ADMIN?"}
    E -- Yes --> ALLOW_ADMIN["Allow Access (admin)"]
    E -- No --> F{"Operation is UPDATE, DELETE, or SHARE?"}
    F -- Yes --> DENY["Audit Denied & 403 Forbidden"]
    F -- No --> G{"Live DB: active share (revoked_at IS NULL, not expired)?"}
    G -- No --> DENY
    G -- Yes --> H{"DOWNLOAD requested & permission == VIEW?"}
    H -- Yes --> DENY
    H -- No --> ALLOW_SHARE["Allow Access (view/download)"]
```

---

## 4. Authentication & CSRF Architecture

- **Password Hashing**: Argon2id (`time_cost=3`, `memory_cost=65536`, `parallelism=4`) via `argon2-cffi`.
- **Timing-Safe Login**: Unknown emails execute a dummy Argon2id verification to prevent timing-based user enumeration.
- **Rate Limiting**: Atomic PostgreSQL upserts count attempts by `(client_ip)` and `(client_ip, email)` in a fixed, expiring window. Keys are HMACed before persistence. All workers use the same `login_rate_limits` table; unavailable rate-limit storage fails closed with HTTP 503. Rejections return HTTP 429 with `Retry-After`.
- **Cookies**:
  - `trustvault_session`: `HttpOnly`, `SameSite=Lax`, `Secure` (configurable for HTTPS).
  - `trustvault_csrf`: `SameSite=Lax`, `Secure`, paired with required `X-CSRF-Token` header on all state-changing requests (`POST`, `PUT`, `PATCH`, `DELETE`), verified in constant time against `sessions.csrf_token_hash`.

---

## 5. Private File Storage & Revocation Limits

- **Storage Abstraction (`StorageBackend`)**: Decouples business logic from `LocalPrivateStorage` so cloud object storage (S3/GCS/Azure Blob) can be swapped in without changing authorization or service code.
- **Path Traversal Defense**:
  - Original filenames are sanitized for display metadata only (`sanitize_display_filename`) and **never** used in filesystem paths.
  - Physical files are stored under a 32-character hex UUIDv4 (`storage_key`).
  - `_resolve_safe_path` enforces regex validation (`^[a-f0-9]{32}$`) and `Path.resolve().is_relative_to(root_dir)`.
- **Content, MIME & Size Validation**: Strict extension allowlist (`.pdf`, `.png`, `.jpg`, `.jpeg`, `.txt`), declared MIME consistency check, magic-byte / UTF-8 content verification, and `MAX_UPLOAD_SIZE_BYTES` enforcement.
- **Backend-Mediated Streaming**: `/view` (`Content-Disposition: inline`) and `/download` (`Content-Disposition: attachment`) stream bytes via `StreamingResponse` with `Cache-Control: no-store, no-cache, must-revalidate, private` and `X-Content-Type-Options: nosniff`. Pre-signed URLs are never generated.
- **Limits of Revocation**: Revocation immediately blocks all subsequent `/view`, `/download`, and metadata requests. However, **bytes already delivered** to a user's browser or saved locally prior to revocation cannot be remotely deleted from the user's device.

---

## 6. Tamper-Evident Audit Trail (G5) & Known Limitations

- **Canonical Hash Chain**: Each record computes `current_hash = HMAC-SHA256(audit_hmac_key, canonical_json)` over `(sequence_number, id, actor_id, action, resource_type, resource_id, document_id, outcome, ip_address, user_agent, metadata_json, created_at_utc, previous_hash)`.
- **Key Separation**: `AUDIT_HMAC_SECRET` (or a domain-separated subkey derived from `SECRET_KEY`) is stored in environment configuration outside the database.
- **Concurrency Serialization**: PostgreSQL transactions acquire `pg_advisory_xact_lock(74829104)` before reading the chain head and inserting the next record, guaranteeing strictly contiguous `sequence_number` values and unbroken `previous_hash` linkage.
- **Transactional Consistency**: Audit insertion executes in the same database transaction as the business action (`UPLOAD`, `SHARE`, `SHARE_UPDATE`, `REVOKE`, `VIEW`, `DOWNLOAD`, `UPDATE`, `DELETE`, `LOGIN`, `LOGOUT`, `REGISTER`). Failed or rolled-back transactions leave no misleading success records.
- **Verification**: `AuditService.verify_chain()` (exposed to admins at `GET /api/v1/audit-logs/verify`) validates sequence continuity, `previous_hash` linkage, and HMAC-SHA256 signatures across all rows.
- **Limitations of a Database-Only Hash Chain**: A privileged database administrator (e.g., PostgreSQL superuser) who **also** obtains the `AUDIT_HMAC_SECRET` / `SECRET_KEY` could disable triggers and rewrite the entire chain from a chosen point. Production deployments can mitigate this by periodically anchoring chain head hashes to an external append-only checkpoint (e.g., WORM object storage, external log sink, or transparency log) and managing signing keys in a hardware-backed KMS/HSM where the database host never holds raw key material.

---

## 7. API Reference (Phase 2)

| Method | Path | Auth / Role | CSRF | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/health` | Public | No | Health check |
| `POST` | `/api/v1/auth/register` | Public | No | Register ordinary user (`role=user`) |
| `POST` | `/api/v1/auth/login` | Public (rate-limited) | No | Authenticate & issue session/CSRF cookies |
| `POST` | `/api/v1/auth/logout` | Session | Yes | Revoke session & clear cookies |
| `GET` | `/api/v1/auth/me` | Session | No | Current user profile |
| `GET` | `/api/v1/users/me` | Session | No | Current user profile |
| `PATCH` | `/api/v1/users/me` | Session | Yes | Update own `full_name` |
| `GET` | `/api/v1/users/search` | Session | No | Search active recipients (`id`, `email`, `full_name`) |
| `POST` | `/api/v1/documents` | Session | Yes | Upload private document |
| `GET` | `/api/v1/documents/owned` | Session | No | List owned documents & share counts |
| `GET` | `/api/v1/documents/shared-with-me` | Session | No | List active shares for caller |
| `GET` | `/api/v1/documents/{id}` | Session + `VIEW` | No | Document metadata & effective permission |
| `PATCH` | `/api/v1/documents/{id}` | Owner / Admin | Yes | Update document title |
| `DELETE` | `/api/v1/documents/{id}` | Owner / Admin | Yes | Soft-delete doc, revoke shares, delete file |
| `GET` | `/api/v1/documents/{id}/view` | Session + `VIEW` | No | Stream inline content & audit `VIEW` |
| `GET` | `/api/v1/documents/{id}/download` | Session + `DOWNLOAD` | No | Stream attachment & audit `DOWNLOAD` |
| `GET` | `/api/v1/documents/{id}/shares` | Owner / Admin | No | List share history for document |
| `POST` | `/api/v1/documents/{id}/shares` | Owner / Admin | Yes | Grant `view` or `download` share |
| `PATCH` | `/api/v1/documents/{id}/shares/{share_id}` | Owner / Admin | Yes | Update share permission or expiration |
| `DELETE` | `/api/v1/documents/{id}/shares/{share_id}` | Owner / Admin | Yes | Immediately revoke share |
| `GET` | `/api/v1/audit-logs` | Session (scoped) | No | Paginated & filtered audit logs |
| `GET` | `/api/v1/audit-logs/verify` | Admin | No | Verify full HMAC-SHA256 hash chain |
| `GET` | `/api/v1/admin/status` | Admin | No | Verify admin role enforcement |
