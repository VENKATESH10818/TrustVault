import { FormEvent, useState } from "react";
import { api } from "../api/client";
import type { User } from "../types/auth";

interface LoginPageProps {
  notice?: string | null;
  onSuccess: (user: User) => void;
  onSwitchToRegister: () => void;
}

export function LoginPage({ notice, onSuccess, onSwitchToRegister }: LoginPageProps) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const res = await api.login(email, password);
      onSuccess(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <section className="card">
      <h2>Sign In to TrustVault</h2>
      <p className="muted">Authenticated session cookies and CSRF protection are enforced.</p>
      {notice && <div className="alert alert-info">{notice}</div>}
      <form onSubmit={handleSubmit}>
        <div className="field">
          <label htmlFor="login-email">Email</label>
          <input
            id="login-email"
            type="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            autoComplete="email"
          />
        </div>
        <div className="field">
          <label htmlFor="login-password">Password</label>
          <input
            id="login-password"
            type="password"
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
          />
        </div>
        {error && (
          <div className="alert alert-error" role="alert">
            {error}
          </div>
        )}
        <div className="between">
          <button type="submit" className="btn btn-primary" disabled={submitting}>
            {submitting ? "Signing in..." : "Sign In"}
          </button>
          <button type="button" className="btn" onClick={onSwitchToRegister}>
            Create Account
          </button>
        </div>
      </form>
    </section>
  );
}
