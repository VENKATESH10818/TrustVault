import { FormEvent, useState } from "react";
import { api } from "../api/client";

interface RegisterPageProps {
  onRegistered: () => void;
  onSwitchToLogin: () => void;
}

export function RegisterPage({ onRegistered, onSwitchToLogin }: RegisterPageProps) {
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const passwordChecks = [
    { label: "12 characters", valid: password.length >= 12 },
    { label: "One uppercase letter", valid: /[A-Z]/.test(password) },
    { label: "One lowercase letter", valid: /[a-z]/.test(password) },
    { label: "One number", valid: /\d/.test(password) },
  ];
  const passwordIsValid = passwordChecks.every((check) => check.valid);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await api.register(email, fullName, password);
      onRegistered();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Registration failed");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <section className="card auth-card">
      <p className="eyebrow">GET STARTED</p>
      <h2>Create your account</h2>
      <p className="muted">Set up your private workspace in a few steps.</p>
      <form onSubmit={handleSubmit}>
        <div className="field">
          <label htmlFor="reg-name">Full Name</label>
          <input
            id="reg-name"
            type="text"
            required
            minLength={2}
            value={fullName}
            onChange={(e) => setFullName(e.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="reg-email">Email</label>
          <input
            id="reg-email"
            type="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            autoComplete="email"
          />
        </div>
        <div className="field">
          <label htmlFor="reg-password">Create password</label>
          <div className="password-input">
            <input
              id="reg-password"
              type={showPassword ? "text" : "password"}
              required
              minLength={12}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="new-password"
              aria-describedby="password-requirements"
            />
            <button
              type="button"
              className="password-toggle"
              onClick={() => setShowPassword((visible) => !visible)}
              aria-label={showPassword ? "Hide password" : "Show password"}
            >
              {showPassword ? "Hide" : "Show"}
            </button>
          </div>
          <ul className="password-checklist" id="password-requirements" aria-live="polite">
            {passwordChecks.map((check) => (
              <li className={check.valid ? "valid" : ""} key={check.label}>
                <span aria-hidden="true">{check.valid ? "✓" : "·"}</span>
                {check.label}
              </li>
            ))}
          </ul>
        </div>
        {error && (
          <div className="alert alert-error" role="alert">
            {error}
          </div>
        )}
        <div className="between">
          <button type="submit" className="btn btn-primary" disabled={submitting || !passwordIsValid}>
            {submitting ? "Creating account..." : "Create account"}
          </button>
          <button type="button" className="btn btn-secondary" onClick={onSwitchToLogin}>
            Already have an account? Sign in
          </button>
        </div>
      </form>
    </section>
  );
}
