import { useEffect, useState } from "react";
import { api } from "../api/client";
import type { User } from "../types/auth";
import type { OwnedDocumentItem, SharedDocumentItem } from "../types/models";

interface DashboardPageProps {
  user: User;
  onNavigate: (page: "my-documents" | "shared" | "upload" | "audit" | "profile") => void;
}

export function DashboardPage({ user, onNavigate }: DashboardPageProps) {
  const [owned, setOwned] = useState<OwnedDocumentItem[]>([]);
  const [shared, setShared] = useState<SharedDocumentItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    Promise.all([api.listOwnedDocuments(), api.listSharedWithMe()])
      .then(([ownedList, sharedList]) => {
        if (!active) return;
        setOwned(ownedList);
        setShared(sharedList);
      })
      .catch((err) => {
        if (!active) return;
        setError(err instanceof Error ? err.message : "Failed to load dashboard");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const sharedOutCount = owned.filter((d) => d.is_shared).length;

  return (
    <section>
      <div className="between" style={{ marginBottom: "1rem" }}>
        <div>
          <h2>Welcome, {user.full_name}</h2>
          <p className="muted">
            Signed in as <strong>{user.email}</strong> ({user.role})
          </p>
        </div>
        <button type="button" className="btn btn-primary" onClick={() => onNavigate("upload")}>
          + Upload Document
        </button>
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      <div className="grid-cards">
        <div className="card">
          <div className="muted">My Documents</div>
          <div className="stat-value">{loading ? "—" : owned.length}</div>
          <button type="button" className="btn" onClick={() => onNavigate("my-documents")}>
            Manage Owned
          </button>
        </div>
        <div className="card">
          <div className="muted">Shared By Me</div>
          <div className="stat-value">{loading ? "—" : sharedOutCount}</div>
          <button type="button" className="btn" onClick={() => onNavigate("my-documents")}>
            Review Shares
          </button>
        </div>
        <div className="card">
          <div className="muted">Shared With Me</div>
          <div className="stat-value">{loading ? "—" : shared.length}</div>
          <button type="button" className="btn" onClick={() => onNavigate("shared")}>
            Open Shared
          </button>
        </div>
        <div className="card">
          <div className="muted">Security Audit</div>
          <div className="stat-value">HMAC</div>
          <button type="button" className="btn" onClick={() => onNavigate("audit")}>
            View Audit Logs
          </button>
        </div>
      </div>

      <div className="card">
        <h3>Security Guarantees Active</h3>
        <ul className="muted" style={{ marginBottom: 0 }}>
          <li>All uploads are private by default and stored outside web-served directories.</li>
          <li>VIEW shares allow inline viewing only; DOWNLOAD permission is enforced server-side.</li>
          <li>Revoking a share invalidates access immediately across all endpoints.</li>
          <li>Every security-relevant action is recorded in an append-only HMAC-SHA256 hash chain.</li>
        </ul>
      </div>
    </section>
  );
}
