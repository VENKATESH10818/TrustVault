import { useCallback, useEffect, useState } from "react";
import { api } from "../api/client";
import type { User } from "../types/auth";
import type { AuditLogEntry, AuditVerificationResponse } from "../types/models";

interface AuditLogsPageProps {
  user: User;
}

const AUDIT_LIMIT = 25;

export function AuditLogsPage({ user }: AuditLogsPageProps) {
  const [items, setItems] = useState<AuditLogEntry[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const limit = AUDIT_LIMIT;

  const [actionFilter, setActionFilter] = useState("");
  const [outcomeFilter, setOutcomeFilter] = useState("");
  const [docIdFilter, setDocIdFilter] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [verifyResult, setVerifyResult] = useState<AuditVerificationResponse | null>(null);

  const loadLogs = useCallback(async (nextOffset = offset) => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.listAuditLogs({
        action: actionFilter || undefined,
        outcome: outcomeFilter || undefined,
        document_id: docIdFilter.trim() || undefined,
        limit,
        offset: nextOffset,
      });
      setItems(res.items);
      setTotal(res.total);
      setOffset(res.offset);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load audit logs");
    } finally {
      setLoading(false);
    }
  }, [actionFilter, outcomeFilter, docIdFilter, offset, limit]);

  useEffect(() => {
    void loadLogs(0);
  }, [actionFilter, outcomeFilter, docIdFilter, loadLogs]);

  async function handleVerifyChain() {
    setError(null);
    try {
      setVerifyResult(await api.verifyAuditChain());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Verification failed");
    }
  }

  return (
    <section className="card">
      <div className="between" style={{ marginBottom: "1rem" }}>
        <div>
          <h2>Security Audit Trail</h2>
          <p className="muted">
            Append-only HMAC-SHA256 hash-chained records.{" "}
            {user.role === "admin"
              ? "Administrator view (all records)."
              : "Scoped to your owned documents and your own authentication events."}
          </p>
        </div>
        {user.role === "admin" && (
          <button type="button" className="btn btn-primary" onClick={handleVerifyChain}>
            Verify Hash Chain
          </button>
        )}
      </div>

      {verifyResult && (
        <div className={`alert ${verifyResult.valid ? "alert-success" : "alert-error"}`}>
          {verifyResult.valid
            ? `Hash chain verified intact across ${verifyResult.checked_count} records.`
            : `TAMPER DETECTED at sequence #${verifyResult.first_invalid_sequence}: ${verifyResult.reason}`}
        </div>
      )}

      {error && <div className="alert alert-error">{error}</div>}

      <div className="grid-cards">
        <div className="field">
          <label htmlFor="audit-action">Action</label>
          <select
            id="audit-action"
            value={actionFilter}
            onChange={(e) => setActionFilter(e.target.value)}
          >
            <option value="">All Actions</option>
            <option value="LOGIN">LOGIN</option>
            <option value="LOGOUT">LOGOUT</option>
            <option value="REGISTER">REGISTER</option>
            <option value="UPLOAD">UPLOAD</option>
            <option value="VIEW">VIEW</option>
            <option value="DOWNLOAD">DOWNLOAD</option>
            <option value="SHARE">SHARE</option>
            <option value="SHARE_UPDATE">SHARE_UPDATE</option>
            <option value="REVOKE">REVOKE</option>
            <option value="UPDATE">UPDATE</option>
            <option value="DELETE">DELETE</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="audit-outcome">Outcome</label>
          <select
            id="audit-outcome"
            value={outcomeFilter}
            onChange={(e) => setOutcomeFilter(e.target.value)}
          >
            <option value="">All Outcomes</option>
            <option value="success">Success</option>
            <option value="denied">Denied</option>
            <option value="failure">Failure</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="audit-doc">Document ID (optional UUID)</label>
          <div className="row">
            <input
              id="audit-doc"
              type="text"
              placeholder="UUID..."
              value={docIdFilter}
              onChange={(e) => setDocIdFilter(e.target.value)}
            />
            <button type="button" className="btn" onClick={() => loadLogs(0)}>
              Filter
            </button>
          </div>
        </div>
      </div>

      {loading ? (
        <p className="muted">Loading audit records...</p>
      ) : items.length === 0 ? (
        <p className="muted">No audit entries match the current filters.</p>
      ) : (
        <>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Seq</th>
                  <th>Timestamp (UTC)</th>
                  <th>Action</th>
                  <th>Outcome</th>
                  <th>Document ID</th>
                  <th>HMAC Prefix</th>
                </tr>
              </thead>
              <tbody>
                {items.map((entry) => (
                  <tr key={entry.id}>
                    <td>#{entry.sequence_number}</td>
                    <td>{new Date(entry.created_at).toISOString()}</td>
                    <td>
                      <strong>{entry.action}</strong>
                    </td>
                    <td>
                      <span
                        className={`badge ${
                          entry.outcome === "success" ? "badge-success" : "badge-denied"
                        }`}
                      >
                        {entry.outcome}
                      </span>
                    </td>
                    <td className="muted">{entry.document_id ?? "—"}</td>
                    <td>
                      <code>{entry.current_hash.slice(0, 12)}&hellip;</code>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="between" style={{ marginTop: "1rem" }}>
            <span className="muted">
              Showing {offset + 1}–{Math.min(offset + items.length, total)} of {total}
            </span>
            <div className="row">
              <button
                type="button"
                className="btn"
                disabled={offset === 0}
                onClick={() => loadLogs(Math.max(0, offset - limit))}
              >
                Previous
              </button>
              <button
                type="button"
                className="btn"
                disabled={offset + limit >= total}
                onClick={() => loadLogs(offset + limit)}
              >
                Next
              </button>
            </div>
          </div>
        </>
      )}
    </section>
  );
}
