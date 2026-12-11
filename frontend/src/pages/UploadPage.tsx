import { FormEvent, useState, type DragEvent } from "react";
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
  const [dragging, setDragging] = useState(false);
  const [fileInputKey, setFileInputKey] = useState(0);

  function chooseFile(nextFile?: File) {
    if (!nextFile) return;
    if (nextFile.size > 10 * 1024 * 1024) {
      setError("This file is larger than the 10 MB limit.");
      return;
    }
    setError(null);
    setSuccess(null);
    setFile(nextFile);
  }

  function handleDrop(event: DragEvent<HTMLLabelElement>) {
    event.preventDefault();
    setDragging(false);
    chooseFile(event.dataTransfer.files[0]);
  }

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
      setFileInputKey((key) => key + 1);
      setTimeout(() => onUploaded(), 700);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Upload failed");
    } finally {
      setUploading(false);
    }
  }

  return (
    <section className="upload-layout">
      <div className="card upload-card">
        <div className="page-heading">
          <p className="eyebrow">PRIVATE FILE STORAGE</p>
          <h2>Upload a document</h2>
          <p className="muted">
            Files are checked before storage and stay private until you choose to share them.
          </p>
        </div>

        {success && <div className="alert alert-success">{success}</div>}
        {error && (
          <div className="alert alert-error" role="alert">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit}>
          <div className="field">
            <label htmlFor="upload-title">Document title</label>
            <input
              id="upload-title"
              type="text"
              required
              maxLength={255}
              placeholder="e.g. Placement offer letter"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
            />
          </div>
          <div className="field">
            <span className="field-label">Choose a file</span>
            <label
              className={`upload-dropzone ${dragging ? "is-dragging" : ""} ${file ? "has-file" : ""}`}
              onDragOver={(event) => {
                event.preventDefault();
                setDragging(true);
              }}
              onDragLeave={() => setDragging(false)}
              onDrop={handleDrop}
            >
              <input
                key={fileInputKey}
                id="upload-file"
                className="upload-file-input"
                type="file"
                required={!file}
                accept=".pdf,.png,.jpg,.jpeg,.txt"
                onChange={(event) => chooseFile(event.target.files?.[0])}
              />
              <span className="upload-icon" aria-hidden="true">↑</span>
              <strong>{file ? file.name : "Drop your file here"}</strong>
              <span className="upload-browse">
                {file ? "Choose a different file" : "or browse your device"}
              </span>
              <small>PDF, PNG, JPEG or TXT · Up to 10 MB</small>
            </label>
            {file && (
              <div className="selected-file">
                <span className="selected-file-mark" aria-hidden="true">✓</span>
                <span><strong>{file.name}</strong><small>{(file.size / (1024 * 1024)).toFixed(2)} MB · Ready to upload</small></span>
                <button
                  type="button"
                  className="text-button"
                  onClick={() => {
                    setFile(null);
                    setFileInputKey((key) => key + 1);
                  }}
                >
                  Remove
                </button>
              </div>
            )}
          </div>
          <div className="upload-submit-row">
            <button type="submit" className="btn btn-primary" disabled={uploading || !file}>
              {uploading ? "Validating and securing…" : "Upload securely"}
            </button>
            <span className="muted">Maximum file size: 10 MB</span>
          </div>
        </form>
      </div>

      <aside className="upload-assurance card">
        <span className="assurance-icon" aria-hidden="true">✓</span>
        <h3>Private from the start</h3>
        <p className="muted">Your document is only accessible to you unless you grant a share.</p>
        <ul>
          <li>File type and content checks</li>
          <li>Stored outside public web folders</li>
          <li>Access decisions checked on every request</li>
        </ul>
      </aside>
    </section>
  );
}
