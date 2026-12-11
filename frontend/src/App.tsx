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
import { VerifyEmailPage } from "./pages/VerifyEmailPage";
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

export function App() {
  const [verificationToken, setVerificationToken] = useState(() =>
    new URLSearchParams(window.location.hash.slice(1)).get("verify_email"),
  );
  const [user, setUser] = useState<User | null>(null);
  const [authView, setAuthView] = useState<AuthView>("login");
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  const [route, setRoute] = useState<AppRoute>({ page: "dashboard" });
  const [loading, setLoading] = useState(() => !verificationToken);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setUser(null);
      setAuthView("login");
      setAuthNotice("Your session has expired. Please sign in again.");
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  useEffect(() => {
    if (verificationToken) {
      return;
    }

    api
      .me()
      .then((currentUser) => setUser(currentUser))
      .catch(() => setUser(null))
      .finally(() => setLoading(false));
  }, [verificationToken]);

  if (verificationToken) {
    return (
      <VerifyEmailPage
        token={verificationToken}
        onVerified={() => {
          window.history.replaceState(
            null,
            "",
            `${window.location.pathname}${window.location.search}`,
          );
          setVerificationToken(null);
          setLoading(true);
          setAuthView("login");
          setAuthNotice("Email verified. You can now sign in.");
        }}
      />
    );
  }

  if (loading) {
    return (
      <div className="auth-container">
        <div className="card">Loading TrustVault session...</div>
      </div>
    );
  }

  if (!user) {
    return (
      <div className="app-shell">
        <header className="topbar">
          <div className="brand">TrustVault</div>
        </header>
        <main className="auth-container">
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
                setAuthNotice("Check your inbox and verify your email before signing in.");
                setAuthView("login");
              }}
              onSwitchToLogin={() => setAuthView("login")}
            />
          )}
        </main>
      </div>
    );
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">TrustVault</div>
        <nav className="nav-links" aria-label="Primary">
          <button
            type="button"
            className={`nav-btn ${route.page === "dashboard" ? "active" : ""}`}
            onClick={() => setRoute({ page: "dashboard" })}
          >
            Dashboard
          </button>
          <button
            type="button"
            className={`nav-btn ${route.page === "my-documents" ? "active" : ""}`}
            onClick={() => setRoute({ page: "my-documents" })}
          >
            My Documents
          </button>
          <button
            type="button"
            className={`nav-btn ${route.page === "shared" ? "active" : ""}`}
            onClick={() => setRoute({ page: "shared" })}
          >
            Shared With Me
          </button>
          <button
            type="button"
            className={`nav-btn ${route.page === "upload" ? "active" : ""}`}
            onClick={() => setRoute({ page: "upload" })}
          >
            Upload
          </button>
          <button
            type="button"
            className={`nav-btn ${route.page === "audit" ? "active" : ""}`}
            onClick={() => setRoute({ page: "audit" })}
          >
            Audit Logs
          </button>
          <button
            type="button"
            className={`nav-btn ${route.page === "profile" ? "active" : ""}`}
            onClick={() => setRoute({ page: "profile" })}
          >
            Profile
          </button>
        </nav>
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
    </div>
  );
}

export default App;
