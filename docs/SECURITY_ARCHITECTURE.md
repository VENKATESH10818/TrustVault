# TrustVault — Security Architecture & Database Design

## 1. Security-First Design Principles

TrustVault is designed around **deny-by-default authorization**, **server-side session authority**, and **isolated private storage**:

1. **Zero Trust in Client Inputs**: Client-supplied user IDs, roles, document IDs, and UI permission flags are never trusted. Identity is derived exclusively from the server-side `sessions` table; permissions are evaluated against live PostgreSQL state on every request.
2. **No Public File Exposure**: Uploaded files are never placed in web-served static directories and are never assigned permanent or long-lived signed URLs. Every byte served passes through `AuthorizationService`.
3. **Immediate Revocation**: Authorization checks query PostgreSQL directly without caching, so revoking a session or document share takes effect on the very next request.

---

## 2. Database Schema & ER Diagram

```mermaid
erDiagram
    USERS ||--o{ SESSIONS : "has"
    USERS ||--o{ DOCUMENTS : "owns"
    USERS ||--o{ DOCUMENT_SHARES : "receives"
    USERS ||--o{ AUDIT_LOGS : "performs"
    DOCUMENTS ||--o{ DOCUMENT_SHARES : "shared_via"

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
        share_permission permission "read | write"
        timestamptz revoked_at "NULL = active"
        uuid revoked_by_id FK "SET NULL"
        timestamptz expires_at
        timestamptz created_at
        timestamptz updated_at
    }

    AUDIT_LOGS {
        uuid id PK
        uuid actor_id FK "SET NULL"
        varchar action "NOT NULL"
        varchar resource_type "NOT NULL"
        uuid resource_id
        varchar outcome "success | denied | failure"
        varchar ip_address
        varchar user_agent
        jsonb metadata_json "NOT NULL"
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
- **Historical Share Preservation (`document_shares`)**: Revoking a share sets `revoked_at` and `revoked_by_id` rather than deleting the row. A PostgreSQL **partial unique index** (`uq_active_document_share` on `(document_id, recipient_id) WHERE revoked_at IS NULL`) guarantees at most one active share per `(document, recipient)` while preserving full historical revocation records and allowing future re-sharing.
- **Opaque Hashed Sessions (`sessions`)**: Session tokens and CSRF tokens are 256-bit random values hashed with HMAC-SHA256 (`SECRET_KEY`) before persistence. Plaintext tokens are never stored.

---

## 3. Mandatory Authorization Flow

Every document access passes through `AuthorizationService.authorize_document_access`:

```mermaid
flowchart TD
    A["Incoming Request"] --> B{"Valid active session cookie?"}
    B -- No --> R401["401 Unauthorized"]
    B -- Yes --> C{"Document exists & not deleted?"}
    C -- No --> R404["404 Not Found"]
    C -- Yes --> D{"user.id == document.owner_id?"}
    D -- Yes --> ALLOW["Allow Access"]
    D -- No --> E{"user.role == ADMIN?"}
    E -- Yes --> AUDIT_ADMIN["Audit Admin Access & Allow"]
    E -- No --> F{"Operation is DELETE or SHARE?"}
    F -- Yes --> DENY["Audit & 403 Forbidden"]
    F -- No --> G{"Live DB: active share (revoked_at IS NULL, not expired)?"}
    G -- No --> DENY
    G -- Yes --> H{"Operation permitted by share.permission?"}
    H -- No --> DENY
    H -- Yes --> ALLOW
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

## 5. Private File Storage Design

- **Storage Abstraction (`StorageBackend`)**: Decouples business logic from `LocalPrivateStorage` so Phase 2+ can swap in S3/GCS/Azure Blob without changing authorization or service code.
- **Path Traversal Defense**:
  - Original filenames are sanitized for display metadata only (`sanitize_display_filename`) and **never** used in filesystem paths.
  - Physical files are stored under a 32-character hex UUIDv4 (`storage_key`).
  - `_resolve_safe_path` enforces regex validation (`^[a-f0-9]{32}$`) and `Path.resolve().is_relative_to(root_dir)`.
- **Content & Size Validation**: Strict extension allowlist (`.pdf`, `.png`, `.jpg`, `.jpeg`, `.txt`) paired with magic-byte / UTF-8 content verification and `MAX_UPLOAD_SIZE_BYTES` enforcement.

## 6. Phase 1 API Workflows

- `POST /api/v1/documents` requires a valid session and CSRF token. The request size read is capped, file name/extension/content are validated, and only the authenticated session user can become the owner. The storage key and password/session secrets are never returned.
- `POST /api/v1/documents/{id}/shares` and `DELETE /api/v1/documents/{id}/shares/{share_id}` require a session, CSRF token, and a live `SHARE` authorization check. Share revocation updates `revoked_at`; it does not delete the row.
- `GET /api/v1/documents/{id}/download` re-runs authorization against the current database state before reading private storage. The response is an attachment with a safely encoded display filename.
- Upload metadata and audit records are committed together; if metadata persistence fails, the newly written object is removed.

The local test fixture can use isolated in-memory SQLite when PostgreSQL is unavailable, but that path creates schema from SQLAlchemy metadata and does not exercise Alembic/PostgreSQL-specific behavior. PostgreSQL tests use Alembic migrations and a dedicated database whose endpoint/name must differ from development or production. The application uses PostgreSQL itself for shared rate limiting; no Redis service is required.

Production configuration rejects the development secret, debug mode, insecure session cookies, and `SameSite=None` without `Secure`. Secrets must be supplied through the environment and never committed.
