import { FormEvent, useState } from "react";
import { api } from "../api/client";
import type { User } from "../types/auth";

interface ProfilePageProps {
  user: User;
  onUserUpdated: (user: User) => void;
  onLogout: () => void;
}

export function ProfilePage({ user, onUserUpdated, onLogout }: ProfilePageProps) {
  const [fullName, setFullName] = useState(user.full_name);
  const [saving, setSaving] = useState(false);
  const [loggingOut, setLoggingOut] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function handleSave(event: FormEvent) {
    event.preventDefault();
    setSaving(true);
    setMessage(null);
    setError(null);
    try {
      const updated = await api.updateProfile(fullName);
      onUserUpdated(updated);
      setFullName(updated.full_name);
      setMessage("Profile updated.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update profile");
    } finally {
      setSaving(false);
    }
  }

  async function handleLogout() {
    setLoggingOut(true);
    setError(null);
    try {
      await api.logout();
      onLogout();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to sign out. Please try again.");
    } finally {
      setLoggingOut(false);
    }
  }

  return (
    <section className="card" style={{ maxWidth: 560 }}>
      <h2>Profile & Session</h2>
      <p className="muted">
        Role: <span className="badge badge-owner">{user.role}</span> &middot; Member since{" "}
        {new Date(user.created_at).toLocaleDateString()}
      </p>

      {message && <div className="alert alert-success">{message}</div>}
      {error && <div className="alert alert-error">{error}</div>}

      <form onSubmit={handleSave}>
        <div className="field">
          <label htmlFor="profile-email">Email</label>
          <input id="profile-email" type="email" value={user.email} disabled />
        </div>
        <div className="field">
          <label htmlFor="profile-name">Full Name</label>
          <input
            id="profile-name"
            type="text"
            required
            minLength={1}
            maxLength={150}
            value={fullName}
            onChange={(e) => setFullName(e.target.value)}
          />
        </div>
        <div className="between">
          <button
            type="submit"
            className="btn btn-primary"
            disabled={saving || fullName.trim() === user.full_name.trim()}
          >
            {saving ? "Saving..." : "Save Changes"}
          </button>
          <button type="button" className="btn btn-danger" onClick={handleLogout} disabled={loggingOut}>
            {loggingOut ? "Signing out..." : "Sign Out"}
          </button>
        </div>
      </form>
    </section>
  );
}
