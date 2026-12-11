import { useState } from "react";
import { api } from "../api/client";

interface VerifyEmailPageProps {
  token: string;
  onVerified: () => void;
}

export function VerifyEmailPage({ token, onVerified }: VerifyEmailPageProps) {
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleVerify() {
    setVerifying(true);
    setError(null);
    try {
      await api.verifyEmail(token);
      onVerified();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Email verification failed.");
    } finally {
      setVerifying(false);
    }
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">TrustVault</div>
      </header>
      <main className="auth-container">
        <section className="card">
          <h2>Verify your email</h2>
          <p className="muted">
            Confirm that you control this email address to activate your TrustVault account.
          </p>
          {error && (
            <div className="alert alert-error" role="alert">
              {error}
            </div>
          )}
          <button
            type="button"
            className="btn btn-primary"
            onClick={handleVerify}
            disabled={verifying}
          >
            {verifying ? "Verifying..." : "Verify Email"}
          </button>
        </section>
      </main>
    </div>
  );
}
