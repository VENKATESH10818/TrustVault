import { useEffect, useState } from "react";
import { api, setUnauthorizedHandler } from "./api/client";
import { AuditLogsPage } from "./pages/AuditLogsPage";
import { DashboardPage } from "./pages/DashboardPage";
import { DocumentViewerPage } from "./pages/DocumentViewerPage";
import { LoginPage } from "./pages/LoginPage";
import { MyDocumentsPage } from "./pages/MyDocumentsPage";
import { ProfilePage } from "./pages/ProfilePage";
import { RegisterPage } from "./pages/RegisterPage";
import { SharedWithMePage } from "./pages/SharedWithMePage";
import { SharingPage } from "./pages/SharingPage";
import { UploadPage } from "./pages/UploadPage";
import type { User } from "./types/auth";

type AuthView = "login" | "register";
type AppRoute =
  | { page: "dashboard" }
  | { page: "my-documents" }
  | { page: "shared" }
  | { page: "upload" }
  | { page: "viewer"; documentId: string; returnTo: "my-documents" | "shared" }
  | { page: "sharing"; documentId: string }
  | { page: "audit" }
  | { page: "profile" };

const pageTitles: Record<AppRoute["page"], string> = {
  dashboard: "Overview",
  "my-documents": "My documents",
  shared: "Shared with me",
  upload: "Upload document",
  viewer: "Document preview",
  sharing: "Sharing access",
  audit: "Security audit",
  profile: "Profile & session",
};

function Brand() {
  return (
    <div className="brand">
      <span className="brand-symbol" aria-hidden="true">
        <svg viewBox="0 0 24 24" fill="none">
          <path
            d="M12 2.8 20 6v5.1c0 5.2-3.3 8.5-8 10.1-4.7-1.6-8-4.9-8-10.1V6l8-3.2Z"
            stroke="currentColor"
            strokeWidth="1.7"
            strokeLinejoin="round"
          />
          <path
            d="m8.6 12.1 2.2 2.2 4.7-4.8"
            stroke="currentColor"
            strokeWidth="1.7"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      </span>
      <span>TrustVault</span>
    </div>
  );
}

export function App() {
  const [user, setUser] = useState<User | null>(null);
  const [authView, setAuthView] = useState<AuthView>("login");
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  const [route, setRoute] = useState<AppRoute>({ page: "dashboard" });
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setUser(null);
      setAuthView("login");
      setAuthNotice("Your session has expired. Please sign in again.");
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  useEffect(() => {
    api
      .me()
      .then((currentUser) => setUser(currentUser))
      .catch(() => setUser(null))
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return (
      <div className="auth-container">
        <div className="card">Loading TrustVault session...</div>
      </div>
    );
  }

  if (!user) {
    return (
      <div className="app-shell auth-shell">
        <header className="auth-topbar">
          <Brand />
          <span className="auth-topbar-note">Private document sharing</span>
        </header>
        <main className="auth-layout">
          <section className="auth-story">
            <span className="eyebrow">YOUR PRIVATE WORKSPACE</span>
            <h1>Important documents, shared with confidence.</h1>
            <p>
              Keep your files private, choose exactly who can access them, and stay in control at
              every step.
            </p>
            <div className="auth-highlights">
              <div>
                <span className="highlight-icon" aria-hidden="true">01</span>
                <span><strong>Private by default</strong><small>Your files are never public.</small></span>
              </div>
              <div>
                <span className="highlight-icon" aria-hidden="true">02</span>
                <span><strong>Permission-based</strong><small>Grant view or download access.</small></span>
              </div>
              <div>
                <span className="highlight-icon" aria-hidden="true">03</span>
                <span><strong>Always in control</strong><small>Revoke access when you need to.</small></span>
              </div>
            </div>
          </section>
          <div className="auth-panel">
            {authView === "login" ? (
              <LoginPage
                notice={authNotice}
                onSuccess={(loggedInUser) => {
                  setAuthNotice(null);
                  setUser(loggedInUser);
                  setRoute({ page: "dashboard" });
                }}
                onSwitchToRegister={() => {
                  setAuthNotice(null);
                  setAuthView("register");
                }}
              />
            ) : (
              <RegisterPage
                onRegistered={() => {
                  setAuthNotice("Your account has been created. You can now sign in.");
                  setAuthView("login");
                }}
                onSwitchToLogin={() => setAuthView("login")}
              />
            )}
            <p className="auth-footnote">
              <span className="status-dot" aria-hidden="true" />
              Protected by secure sessions and server-side access controls
            </p>
          </div>
        </main>
        <footer className="auth-footer">TRUSTVAULT · SECURE DOCUMENT WORKSPACE</footer>
      </div>
    );
  }

  const activePage =
    route.page === "viewer"
      ? route.returnTo
      : route.page === "sharing"
        ? "my-documents"
        : route.page;
  const userInitials = user.full_name
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0])
    .join("")
    .toUpperCase();

  return (
    <div className="workspace-shell">
      <aside className="sidebar">
        <Brand />
        <p className="sidebar-label">WORKSPACE</p>
        <nav className="nav-links" aria-label="Primary navigation">
          <button
            type="button"
            className={`nav-btn ${activePage === "dashboard" ? "active" : ""}`}
            onClick={() => setRoute({ page: "dashboard" })}
          >
            <span className="nav-symbol" aria-hidden="true">⌂</span> Overview
          </button>
          <button
            type="button"
            className={`nav-btn ${activePage === "my-documents" ? "active" : ""}`}
            onClick={() => setRoute({ page: "my-documents" })}
          >
            <span className="nav-symbol" aria-hidden="true">▤</span> My documents
          </button>
          <button
            type="button"
            className={`nav-btn ${activePage === "shared" ? "active" : ""}`}
            onClick={() => setRoute({ page: "shared" })}
          >
            <span className="nav-symbol" aria-hidden="true">⇄</span> Shared with me
          </button>
          <button
            type="button"
            className={`nav-btn ${activePage === "upload" ? "active" : ""}`}
            onClick={() => setRoute({ page: "upload" })}
          >
            <span className="nav-symbol" aria-hidden="true">↑</span> Upload
          </button>
          <button
            type="button"
            className={`nav-btn ${activePage === "audit" ? "active" : ""}`}
            onClick={() => setRoute({ page: "audit" })}
          >
            <span className="nav-symbol" aria-hidden="true">⌁</span> Security audit
          </button>
        </nav>
        <div className="sidebar-spacer" />
        <div className="sidebar-security">
          <span className="status-dot" aria-hidden="true" />
          <span><strong>Secure workspace</strong><small>Access is checked on every request</small></span>
        </div>
        <button
          type="button"
          className={`sidebar-user ${activePage === "profile" ? "active" : ""}`}
          onClick={() => setRoute({ page: "profile" })}
        >
          <span className="avatar">{userInitials || "U"}</span>
          <span className="sidebar-user-copy">
            <strong>{user.full_name}</strong>
            <small>{user.role === "admin" ? "Administrator" : "Personal account"}</small>
          </span>
          <span className="sidebar-user-arrow" aria-hidden="true">›</span>
        </button>
      </aside>

      <div className="workspace-main">
        <header className="workspace-topbar">
          <div>
            <p className="eyebrow">TRUSTVAULT WORKSPACE</p>
            <h1>{pageTitles[route.page]}</h1>
          </div>
          <div className="workspace-status">
            <span className="secure-pill"><span className="status-dot" /> Secure session</span>
            <button
              type="button"
              className="avatar avatar-small avatar-button"
              onClick={() => setRoute({ page: "profile" })}
              aria-label="Open profile"
            >
              {userInitials || "U"}
            </button>
          </div>
        </header>

        <main className="main-container">
          {route.page === "dashboard" && (
            <DashboardPage user={user} onNavigate={(page) => setRoute({ page })} />
          )}
          {route.page === "my-documents" && (
            <MyDocumentsPage
              onViewDocument={(documentId) =>
                setRoute({ page: "viewer", documentId, returnTo: "my-documents" })
              }
              onManageSharing={(documentId) => setRoute({ page: "sharing", documentId })}
              onGoToUpload={() => setRoute({ page: "upload" })}
            />
          )}
          {route.page === "shared" && (
            <SharedWithMePage
              onViewDocument={(documentId) =>
                setRoute({ page: "viewer", documentId, returnTo: "shared" })
              }
            />
          )}
          {route.page === "upload" && (
            <UploadPage onUploaded={() => setRoute({ page: "my-documents" })} />
          )}
          {route.page === "viewer" && (
            <DocumentViewerPage
              documentId={route.documentId}
              onBack={() => setRoute({ page: route.returnTo })}
              onManageSharing={(documentId) => setRoute({ page: "sharing", documentId })}
            />
          )}
          {route.page === "sharing" && (
            <SharingPage
              documentId={route.documentId}
              onBack={() => setRoute({ page: "my-documents" })}
            />
          )}
          {route.page === "audit" && <AuditLogsPage user={user} />}
          {route.page === "profile" && (
            <ProfilePage
              user={user}
              onUserUpdated={setUser}
              onLogout={() => {
                setUser(null);
                setAuthView("login");
                setAuthNotice("You have been signed out.");
              }}
            />
          )}
        </main>
        <footer className="workspace-footer">Your documents remain private unless you share them.</footer>
      </div>
    </div>
  );
}

export default App;
