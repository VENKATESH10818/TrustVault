import { useEffect, useState } from "react";
import { api } from "../api/client";
import { ConfirmModal } from "../components/ConfirmModal";
import type { OwnedDocumentItem } from "../types/models";

interface MyDocumentsPageProps {
  onViewDocument: (documentId: string) => void;
  onManageSharing: (documentId: string) => void;
  onGoToUpload: () => void;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function MyDocumentsPage({
  onViewDocument,
  onManageSharing,
  onGoToUpload,
}: MyDocumentsPageProps) {
  const [docs, setDocs] = useState<OwnedDocumentItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<OwnedDocumentItem | null>(null);
  const [deleting, setDeleting] = useState(false);

  async function loadDocs() {
    setLoading(true);
    setError(null);
    try {
      setDocs(await api.listOwnedDocuments());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load documents");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadDocs();
  }, []);

  async function handleDownload(doc: OwnedDocumentItem) {
    setError(null);
    try {
      await api.downloadDocument(doc.id, doc.original_filename);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Download failed");
    }
  }

  async function confirmDelete() {
    if (!deleteTarget) return;
    setDeleting(true);
    setError(null);
    try {
      await api.deleteDocument(deleteTarget.id);
      setNotice(`Deleted "${deleteTarget.title}" and revoked all active shares.`);
      setDeleteTarget(null);
      await loadDocs();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Delete failed");
    } finally {
      setDeleting(false);
    }
  }

  return (
    <section className="card">
      <div className="between" style={{ marginBottom: "1rem" }}>
        <div>
          <h2>My Documents</h2>
          <p className="muted">Documents you uploaded and own. Private by default.</p>
        </div>
        <button type="button" className="btn btn-primary" onClick={onGoToUpload}>
          + Upload Document
        </button>
      </div>

      {notice && <div className="alert alert-success">{notice}</div>}
      {error && <div className="alert alert-error">{error}</div>}

      {loading ? (
        <p className="muted">Loading your documents...</p>
      ) : docs.length === 0 ? (
        <p className="muted">You have not uploaded any documents yet.</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Title</th>
                <th>File</th>
                <th>Size</th>
                <th>Status</th>
                <th>Uploaded</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {docs.map((doc) => (
                <tr key={doc.id}>
                  <td>
                    <strong>{doc.title}</strong>
                    <div>
                      <span className="badge badge-owner">OWNER</span>
                    </div>
                  </td>
                  <td>{doc.original_filename}</td>
                  <td>{formatBytes(doc.size_bytes)}</td>
                  <td>
                    {doc.is_shared ? (
                      <span className="badge badge-download">
                        Shared ({doc.active_share_count})
                      </span>
                    ) : (
                      <span className="badge badge-private">Private</span>
                    )}
                  </td>
                  <td>{new Date(doc.created_at).toLocaleDateString()}</td>
                  <td>
                    <div className="row">
                      <button type="button" className="btn" onClick={() => onViewDocument(doc.id)}>
                        View
                      </button>
                      <button type="button" className="btn" onClick={() => handleDownload(doc)}>
                        Download
                      </button>
                      <button
                        type="button"
                        className="btn"
                        onClick={() => onManageSharing(doc.id)}
                      >
                        Share
                      </button>
                      <button
                        type="button"
                        className="btn btn-danger"
                        onClick={() => setDeleteTarget(doc)}
                      >
                        Delete
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {deleteTarget && (
        <ConfirmModal
          title="Delete Document"
          message={`Permanently delete "${deleteTarget.title}"? All active shares will be immediately revoked.`}
          confirmLabel="Delete Document"
          busy={deleting}
          onConfirm={confirmDelete}
          onCancel={() => setDeleteTarget(null)}
        />
      )}
    </section>
  );
}
