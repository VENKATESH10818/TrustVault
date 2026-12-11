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
  const firstName = user.full_name.trim().split(/\s+/)[0] || user.full_name;

  return (
    <section className="dashboard-page">
      <div className="dashboard-hero">
        <div className="dashboard-hero-copy">
          <p className="eyebrow">YOUR PRIVATE WORKSPACE</p>
          <h2>Welcome back, {firstName}</h2>
          <p>Keep your important files organized and share them on your terms.</p>
          <span className="role-pill">
            <span className="role-pill-dot" />
            {user.role === "admin" ? "Administrator account" : "Personal account"}
          </span>
        </div>
        <div className="dashboard-hero-action">
          <div className="hero-monogram" aria-hidden="true">TV</div>
          <button type="button" className="btn btn-primary" onClick={() => onNavigate("upload")}>
            <span aria-hidden="true">＋</span> Upload a document
          </button>
        </div>
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      <div className="stat-grid">
        <article className="stat-card">
          <div className="stat-card-top">
            <div className="stat-label">Documents in your vault</div>
            <span className="stat-icon">01</span>
          </div>
          <div className="stat-value">{loading ? "—" : owned.length}</div>
          <p className="stat-note">Files you own and control</p>
          <button type="button" className="stat-link" onClick={() => onNavigate("my-documents")}>
            Browse documents <span aria-hidden="true">→</span>
          </button>
        </article>
        <article className="stat-card">
          <div className="stat-card-top">
            <div className="stat-label">Shared by you</div>
            <span className="stat-icon stat-icon-lilac">02</span>
          </div>
          <div className="stat-value">{loading ? "—" : sharedOutCount}</div>
          <p className="stat-note">Documents with active shares</p>
          <button type="button" className="stat-link" onClick={() => onNavigate("my-documents")}>
            Review access <span aria-hidden="true">→</span>
          </button>
        </article>
        <article className="stat-card">
          <div className="stat-card-top">
            <div className="stat-label">Shared with you</div>
            <span className="stat-icon stat-icon-green">03</span>
          </div>
          <div className="stat-value">{loading ? "—" : shared.length}</div>
          <p className="stat-note">Files others shared with you</p>
          <button type="button" className="stat-link" onClick={() => onNavigate("shared")}>
            Open shared files <span aria-hidden="true">→</span>
          </button>
        </article>
        <article className="stat-card">
          <div className="stat-card-top">
            <div className="stat-label">Audit protection</div>
            <span className="stat-icon stat-icon-amber">04</span>
          </div>
          <div className="stat-value stat-value-word">ACTIVE</div>
          <p className="stat-note">Security activity is recorded</p>
          <button type="button" className="stat-link" onClick={() => onNavigate("audit")}>
            View audit trail <span aria-hidden="true">→</span>
          </button>
        </article>
      </div>

      <div className="security-panel card">
        <div className="security-panel-icon" aria-hidden="true">✓</div>
        <div className="security-panel-content">
          <div className="between security-panel-heading">
            <div>
              <p className="eyebrow">BUILT FOR CONTROL</p>
              <h3>Your files stay yours</h3>
            </div>
            <span className="secure-pill"><span className="status-dot" /> Protection active</span>
          </div>
          <div className="security-points">
            <div><span>01</span><p><strong>Private storage</strong><small>Uploads are never placed in public folders.</small></p></div>
            <div><span>02</span><p><strong>Permission-based sharing</strong><small>Choose view-only or allow downloads.</small></p></div>
            <div><span>03</span><p><strong>Immediate revocation</strong><small>Removing access takes effect on the next request.</small></p></div>
          </div>
        </div>
      </div>
    </section>
  );
}
