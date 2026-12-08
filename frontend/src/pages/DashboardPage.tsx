import { api } from "../api/client";
import type { User } from "../types/auth";

interface DashboardPageProps {
  user: User;
  onLogout: () => void;
}

export function DashboardPage({ user, onLogout }: DashboardPageProps) {
  async function handleLogout() {
    await api.logout();
    onLogout();
  }

  return (
    <section>
      <header>
        <h2>TrustVault Workspace</h2>
        <button type="button" onClick={handleLogout}>
          Sign Out
        </button>
      </header>
      <p>
        Signed in as <strong>{user.full_name}</strong> ({user.email}) — Role: <code>{user.role}</code>
      </p>
      <p>
        Phase 1 security foundation active. Document management UI is planned for Phase 2; private
        upload, sharing, and authorization APIs are available in the backend.
      </p>
    </section>
  );
}
