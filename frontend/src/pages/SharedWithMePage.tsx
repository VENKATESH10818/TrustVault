import { useCallback, useEffect, useState } from "react";
import { api } from "../api/client";
import type { SharedDocumentItem } from "../types/models";

interface SharedWithMePageProps {
  onViewDocument: (documentId: string) => void;
}

export function SharedWithMePage({ onViewDocument }: SharedWithMePageProps) {
  const [docs, setDocs] = useState<SharedDocumentItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadDocs = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setDocs(await api.listSharedWithMe());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load shared documents");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadDocs();
  }, [loadDocs]);

  async function handleDownload(doc: SharedDocumentItem) {
    setError(null);
    try {
      await api.downloadDocument(doc.id, doc.original_filename);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Download failed");
    }
  }

  return (
    <section className="card documents-card">
      <div className="between page-heading">
        <div>
          <div className="page-title-row">
            <h2>Shared with me</h2>
            <span className="count-pill">{docs.length}</span>
          </div>
          <p className="muted">
            Documents shared with your account. Access is checked on every request.
          </p>
        </div>
        <button type="button" className="btn" onClick={() => void loadDocs()} disabled={loading}>
          {loading ? "Refreshing…" : "Refresh"}
        </button>
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      {loading ? (
        <div className="loading-state"><span className="loading-spinner" /> Loading shared documents…</div>
      ) : docs.length === 0 ? (
        <div className="empty-state">
          <span className="empty-state-icon" aria-hidden="true">⇄</span>
          <h3>Nothing shared with you yet</h3>
          <p>When someone shares a document with your account, it will appear here.</p>
        </div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Title</th>
                <th>Owner</th>
                <th>Permission</th>
                <th>Shared</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {docs.map((doc) => (
                <tr key={doc.share_id}>
                  <td>
                    <strong>{doc.title}</strong>
                    <div className="muted">{doc.original_filename}</div>
                  </td>
                  <td>
                    <div>{doc.owner_name}</div>
                    <div className="muted">{doc.owner_email}</div>
                  </td>
                  <td>
                    <span
                      className={`badge ${
                        doc.permission === "download" ? "badge-download" : "badge-view"
                      }`}
                    >
                      {doc.permission.toUpperCase()}
                    </span>
                  </td>
                  <td>{new Date(doc.shared_at).toLocaleDateString()}</td>
                  <td>
                    <div className="row">
                      <button type="button" className="btn" onClick={() => onViewDocument(doc.id)}>
                        View
                      </button>
                      {doc.permission === "download" ? (
                        <button
                          type="button"
                          className="btn btn-primary"
                          onClick={() => handleDownload(doc)}
                        >
                          Download
                        </button>
                      ) : (
                        <button type="button" className="btn" disabled title="View-only permission">
                          Download Restricted
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
