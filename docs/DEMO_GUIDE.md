# TrustVault — Live Demonstration Script & API Guide

This guide walks through the 14-step end-to-end security demonstration covering **G1–G5** against a running TrustVault instance (`http://localhost:8000` / `http://localhost:5173`).

---

## Step-by-Step Demonstration Flow

1. **Register User A (`alice@example.com`)**: `POST /api/v1/auth/register` -> `201 Created`.
2. **Register User B (`bob@example.com`)**: `POST /api/v1/auth/register` -> `201 Created`.
3. **Upload Confidential Document as User A**: Sign in as User A, upload `confidential.txt` via **Upload** (`POST /api/v1/documents`) -> `201 Created`. Note `doc_id`.
4. **Confirm User B Cannot Access It (G1)**: Sign in as User B, request `GET /api/v1/documents/{doc_id}` and `/view` -> `404 Document not found.` (identical to nonexistent ID).
5. **Share Document with `VIEW` Permission (G3)**: As User A, open **Share**, select User B, grant `view` (`POST /api/v1/documents/{doc_id}/shares`) -> `201 Created`. Note `share_id`.
6. **Confirm User B Can View but Cannot Download (G3)**:
   - As User B, `GET /api/v1/documents/{doc_id}/view` -> `200 OK` (`Content-Disposition: inline`).
   - Direct call `GET /api/v1/documents/{doc_id}/download` -> `403 Forbidden`.
7. **Upgrade Share to `DOWNLOAD` Permission (G3)**: As User A, update share (`PATCH /api/v1/documents/{doc_id}/shares/{share_id}` with `{"permission": "download"}`) -> `200 OK`.
8. **Confirm Download Works**: As User B, `GET /api/v1/documents/{doc_id}/download` -> `200 OK` (`Content-Disposition: attachment`).
9. **Revoke User B's Access (G2)**: As User A, click **Revoke** (`DELETE /api/v1/documents/{doc_id}/shares/{share_id}`) -> `204 No Content`.
10. **Retry Previous Access URL & API Request (G2)**: Immediately as User B (without logging out), retry `GET /api/v1/documents/{doc_id}/view` and `/download`.
11. **Confirm Access Is Rejected**: Both return `404 Document not found.`, and `GET /api/v1/documents/shared-with-me` is empty `[]`.
12. **Open Audit Log as User A (G5)**: Open **Audit Logs** (`GET /api/v1/audit-logs?document_id={doc_id}`).
13. **Verify Corresponding Audit Records**: Confirm `UPLOAD`, `SHARE`, `SHARE_UPDATE`, `VIEW`, `DOWNLOAD`, `REVOKE`, and denied `document.download`/`document.view` entries with valid `sequence_number`, `previous_hash`, and `current_hash`.
14. **Demonstrate Tamper Detection (G5)**:
    - Run `python -m app.verify_audit` -> `Audit Chain Status: VALID`.
    - Attempt `UPDATE audit_logs SET action='TAMPERED'` as `trustvault_app` -> blocked by PostgreSQL `trg_audit_logs_immutable` trigger and missing `UPDATE` privilege.
    - Simulate a privileged DBA disabling the trigger and modifying a row -> re-running `python -m app.verify_audit` (or `GET /api/v1/audit-logs/verify` as admin) immediately reports `INVALID` and pinpoints `first_invalid_sequence` and `first_invalid_id`.

---

## Important API Requests (`curl`)

```bash
BASE="http://localhost:8000/api/v1"

# 1. Register User A & User B
curl -s -X POST "$BASE/auth/register" -H "Content-Type: application/json" \
  -d '{"email":"alice@example.com","full_name":"Alice Owner","password":"StrongPassword123!"}'

curl -s -X POST "$BASE/auth/register" -H "Content-Type: application/json" \
  -d '{"email":"bob@example.com","full_name":"Bob Recipient","password":"StrongPassword123!"}'

# 2. Login as Alice (save cookies and capture csrf_token)
curl -s -c alice.cookies -X POST "$BASE/auth/login" -H "Content-Type: application/json" \
  -d '{"email":"alice@example.com","password":"StrongPassword123!"}'

# 3. Upload document as Alice (replace <ALICE_CSRF>)
curl -s -b alice.cookies -X POST "$BASE/documents" \
  -H "X-CSRF-Token: <ALICE_CSRF>" \
  -F "title=Q4 Confidential" \
  -F "file=@confidential.txt;type=text/plain"

# 4. Login as Bob and confirm 404 on Alice's doc_id
curl -s -c bob.cookies -X POST "$BASE/auth/login" -H "Content-Type: application/json" \
  -d '{"email":"bob@example.com","password":"StrongPassword123!"}'
curl -i -b bob.cookies "$BASE/documents/<DOC_ID>/view"

# 5. Share with Bob (VIEW), test /view (200) and /download (403)
curl -s -b alice.cookies -X POST "$BASE/documents/<DOC_ID>/shares" \
  -H "Content-Type: application/json" -H "X-CSRF-Token: <ALICE_CSRF>" \
  -d '{"recipient_email":"bob@example.com","permission":"view"}'
curl -i -b bob.cookies "$BASE/documents/<DOC_ID>/view"
curl -i -b bob.cookies "$BASE/documents/<DOC_ID>/download"

# 6. Upgrade to DOWNLOAD, test /download (200), then Revoke and confirm 404
curl -s -b alice.cookies -X PATCH "$BASE/documents/<DOC_ID>/shares/<SHARE_ID>" \
  -H "Content-Type: application/json" -H "X-CSRF-Token: <ALICE_CSRF>" \
  -d '{"permission":"download"}'
curl -i -b bob.cookies "$BASE/documents/<DOC_ID>/download"

curl -s -b alice.cookies -X DELETE "$BASE/documents/<DOC_ID>/shares/<SHARE_ID>" \
  -H "X-CSRF-Token: <ALICE_CSRF>"
curl -i -b bob.cookies "$BASE/documents/<DOC_ID>/download"

# 7. Inspect Audit Logs & Verify Chain CLI
curl -s -b alice.cookies "$BASE/audit-logs?document_id=<DOC_ID>"
```
