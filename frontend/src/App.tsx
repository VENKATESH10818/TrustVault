import { useEffect, useState } from "react";
import { api } from "./api/client";
import { DashboardPage } from "./pages/DashboardPage";
import { LoginPage } from "./pages/LoginPage";
import { RegisterPage } from "./pages/RegisterPage";
import type { User } from "./types/auth";

export function App() {
  const [user, setUser] = useState<User | null>(null);
  const [view, setView] = useState<"login" | "register">("login");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api
      .me()
      .then((currentUser) => setUser(currentUser))
      .catch(() => setUser(null))
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return <main>Loading session...</main>;
  }

  return (
    <main style={{ maxWidth: 520, margin: "2rem auto", fontFamily: "system-ui, sans-serif" }}>
      <h1>TrustVault</h1>
      {user ? (
        <DashboardPage user={user} onLogout={() => setUser(null)} />
      ) : view === "login" ? (
        <LoginPage onSuccess={setUser} onSwitchToRegister={() => setView("register")} />
      ) : (
        <RegisterPage
          onRegistered={() => setView("login")}
          onSwitchToLogin={() => setView("login")}
        />
      )}
    </main>
  );
}

export default App;
