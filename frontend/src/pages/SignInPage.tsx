import { useState } from "react";
import { api, ApiError } from "../services/api";

export function SignInPage({ onSignedIn }: { onSignedIn: (officerId: string) => void }) {
  const [officer, setOfficer] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      onSignedIn(await api.signIn(officer.trim(), password));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Sign-in failed. Try again.");
      setPassword("");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="signin" id="main">
      <form className="review signin-card" onSubmit={submit} aria-labelledby="signin-title">
        <h1 id="signin-title">Sign in to AegisPatrol</h1>
        <p className="hint">Every decision you record is saved under your officer ID.</p>
        <label>
          Officer ID
          <input
            value={officer}
            onChange={(e) => setOfficer(e.target.value)}
            maxLength={128}
            autoComplete="username"
            required
            autoFocus
          />
        </label>
        <label>
          Password
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            maxLength={1024}
            autoComplete="current-password"
            required
          />
        </label>
        {error && (
          <p className="notice notice-risk" role="alert">
            {error}
          </p>
        )}
        <button className="btn btn-primary" type="submit" disabled={busy || !officer.trim() || !password}>
          {busy ? "Signing in…" : "Sign in"}
        </button>
      </form>
    </main>
  );
}
