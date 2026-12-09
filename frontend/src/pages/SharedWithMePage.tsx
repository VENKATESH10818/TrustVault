import { useEffect, useState } from "react";
import { api } from "../api/client";
import type { SharedDocumentItem } from "../types/models";

interface SharedWithMePageProps {
  onViewDocument: (documentId: string) => void;
}

export function SharedWithMePage({ onViewDocument }: SharedWithMePageProps) {
  const [docs, setDocs] = useState<SharedDocumentItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    api
      .listSharedWithMe()
      .then((data) => {
        if (active) setDocs(data);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : "Failed to load shared documents");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  async function handleDownload(doc: SharedDocumentItem) {
    setError(null);
    try {
      await api.downloadDocument(doc.id, doc.original_filename);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Download failed");
    }
  }

  return (
    <section className="card">
      <h2>Shared With Me</h2>
      <p className="muted">
        Documents explicitly shared with your account. Permissions are enforced server-side on every
        request.
      </p>

      {error && <div className="alert alert-error">{error}</div>}

      {loading ? (
        <p className="muted">Loading shared documents...</p>
      ) : docs.length === 0 ? (
        <p className="muted">No active documents are currently shared with you.</p>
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
