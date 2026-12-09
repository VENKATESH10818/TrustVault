import { useEffect, useState } from "react";
import { api } from "../api/client";
import type { DocumentDetail } from "../types/models";

interface DocumentViewerPageProps {
  documentId: string;
  onBack: () => void;
  onManageSharing?: (documentId: string) => void;
}

export function DocumentViewerPage({
  documentId,
  onBack,
  onManageSharing,
}: DocumentViewerPageProps) {
  const [doc, setDoc] = useState<DocumentDetail | null>(null);
  const [blobUrl, setBlobUrl] = useState<string | null>(null);
  const [textPreview, setTextPreview] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    let createdUrl: string | null = null;

    async function load() {
      setLoading(true);
      setError(null);
      setTextPreview(null);
      try {
        const detail = await api.getDocument(documentId);
        const blob = await api.fetchViewBlob(documentId);
        if (!active) return;
        setDoc(detail);

        if (detail.content_type === "text/plain") {
          const text = await blob.text();
          if (active) setTextPreview(text);
        } else {
          createdUrl = URL.createObjectURL(blob);
          setBlobUrl(createdUrl);
        }
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : "Unable to open document");
      } finally {
        if (active) setLoading(false);
      }
    }

    void load();

    return () => {
      active = false;
      if (createdUrl) {
        URL.revokeObjectURL(createdUrl);
      }
    };
  }, [documentId]);

  const canDownload =
    doc !== null &&
    (doc.effective_permission === "owner" ||
      doc.effective_permission === "admin" ||
      doc.effective_permission === "download");

  async function handleDownload() {
    if (!doc) return;
    setError(null);
    try {
      await api.downloadDocument(doc.id, doc.original_filename);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Download failed");
    }
  }

  return (
    <section className="card">
      <div className="between" style={{ marginBottom: "1rem" }}>
        <button type="button" className="btn" onClick={onBack}>
          &larr; Back
        </button>
        {doc && (
          <div className="row">
            <span className="badge badge-view">
              Permission: {doc.effective_permission.toUpperCase()}
            </span>
            {doc.effective_permission === "owner" && onManageSharing && (
              <button type="button" className="btn" onClick={() => onManageSharing(doc.id)}>
                Manage Sharing
              </button>
            )}
            {canDownload && (
              <button type="button" className="btn btn-primary" onClick={handleDownload}>
                Download
              </button>
            )}
          </div>
        )}
      </div>

      {loading && <p className="muted">Loading secure document stream...</p>}
      {error && (
        <div className="alert alert-error" role="alert">
          {error}
        </div>
      )}

      {doc && !loading && !error && (
        <div>
          <h2>{doc.title}</h2>
          <p className="muted">
            {doc.original_filename} &middot; {doc.content_type} &middot; {doc.size_bytes} bytes
          </p>

          {textPreview !== null ? (
            <pre className="viewer-frame viewer-text">{textPreview}</pre>
          ) : doc.content_type.startsWith("image/") && blobUrl ? (
            <div className="viewer-frame" style={{ padding: "1rem", textAlign: "center" }}>
              <img
                src={blobUrl}
                alt={doc.title}
                style={{ maxWidth: "100%", maxHeight: 520, objectFit: "contain" }}
              />
            </div>
          ) : blobUrl ? (
            <iframe className="viewer-frame" src={blobUrl} title={doc.title} />
          ) : null}
        </div>
      )}
    </section>
  );
}
