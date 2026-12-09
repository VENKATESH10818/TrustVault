import { FormEvent, useState } from "react";
import { api } from "../api/client";

interface UploadPageProps {
  onUploaded: () => void;
}

export function UploadPage({ onUploaded }: UploadPageProps) {
  const [title, setTitle] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    if (!file) {
      setError("Please select a file to upload.");
      return;
    }
    setUploading(true);
    setError(null);
    setSuccess(null);
    try {
      const doc = await api.uploadDocument(title, file);
      setSuccess(`Uploaded "${doc.title}" securely to private storage.`);
      setTitle("");
      setFile(null);
      setTimeout(() => onUploaded(), 700);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Upload failed");
    } finally {
      setUploading(false);
    }
  }

  return (
    <section className="card" style={{ maxWidth: 560 }}>
      <h2>Upload Document</h2>
      <p className="muted">
        Allowed formats: PDF, PNG, JPEG, UTF-8 TXT (max 10 MB). Documents are private immediately
        after upload.
      </p>

      {success && <div className="alert alert-success">{success}</div>}
      {error && (
        <div className="alert alert-error" role="alert">
          {error}
        </div>
      )}

      <form onSubmit={handleSubmit}>
        <div className="field">
          <label htmlFor="upload-title">Document Title</label>
          <input
            id="upload-title"
            type="text"
            required
            maxLength={255}
            placeholder="e.g., Q4 Security Audit Report"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="upload-file">File</label>
          <input
            id="upload-file"
            type="file"
            required
            accept=".pdf,.png,.jpg,.jpeg,.txt"
            onChange={(e) => setFile(e.target.files?.[0] ?? null)}
          />
        </div>
        <button type="submit" className="btn btn-primary" disabled={uploading}>
          {uploading ? "Validating & Uploading..." : "Upload Privately"}
        </button>
      </form>
    </section>
  );
}
