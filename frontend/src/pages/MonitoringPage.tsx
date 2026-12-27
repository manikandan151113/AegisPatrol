import { useState } from "react";
import { defang, formatTime } from "../components/format";
import { OfficerField, errorText } from "../components/OfficerField";
import { readOfficer, rememberOfficer } from "../components/officer";
import { useAsync } from "../hooks/useAsync";
import { api } from "../services/api";

export function MonitoringPage() {
  const { data, error, reload } = useAsync(() => api.monitoring(), "monitoring");
  const [officer, setOfficer] = useState(readOfficer);
  const [busy, setBusy] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  async function act(id: string, fn: () => Promise<string | null>) {
    setBusy(id);
    setMessage(null);
    try {
      rememberOfficer(officer);
      setMessage(await fn());
      reload();
    } catch (err) {
      setMessage(errorText(err, "That didn't work."));
    } finally {
      setBusy(null);
    }
  }

  const open = data?.alerts.filter((a) => !a.acknowledged_at) ?? [];
  const done = data?.alerts.filter((a) => a.acknowledged_at) ?? [];

  return (
    <article className="page">
      <header className="page-head">
        <div>
          <h2>Monitoring</h2>
          <p className="meta">Repeats the passive check and alerts you when something changes. Runs only while the backend is running.</p>
        </div>
        <div className="row">
          <button className="btn" onClick={() => act("export", () => api.download("/orchestration/monitoring/alerts/export?format=csv").then(() => null))}>
            Export alerts (CSV)
          </button>
          <button className="btn" onClick={() => act("export", () => api.download("/orchestration/monitoring/alerts/export?format=xlsx").then(() => null))}>
            Export alerts (Excel)
          </button>
        </div>
      </header>
      {error && <p className="notice notice-risk">{error.message}</p>}
      {message && (
        <p className="notice" role="status">
          {message}
        </p>
      )}
      {data && !data.scheduler_enabled && <p className="notice notice-hold">Scheduled checks are turned off (MONITORING_ENABLED).</p>}
      <OfficerField value={officer} onChange={setOfficer} />
      <section>
        <h3>New alerts ({open.length})</h3>
        {open.length === 0 && <p className="empty">Nothing has changed.</p>}
        <ul className="findings">
          {open.map((a) => (
            <li key={a.id}>
              <span className="chip chip-hold">{a.change_type}</span>
              <span>
                <code className="url">{defang(a.target_url)}</code>, {formatTime(a.created_at)}
                <span className="hint wrap-any">
                  {a.change_type === "Page content" ? "The page text is different." : `Was: ${a.old_value}. Now: ${a.new_value}.`}
                </span>
              </span>
              <button
                className="link"
                disabled={!officer.trim() || busy !== null}
                onClick={() => act(a.id, () => api.acknowledgeAlert(a.id, officer.trim()).then(() => null))}
              >
                Mark as seen
              </button>
            </li>
          ))}
        </ul>
        {done.length > 0 && <p className="hint">{done.length} earlier alerts already seen. They stay in the export.</p>}
      </section>
      <section>
        <h3>Monitored sites</h3>
        {data?.sites.length === 0 && <p className="empty">None yet. Open a website check and choose “Monitor daily”.</p>}
        {data && data.sites.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Site</th>
                  <th scope="col">Every</th>
                  <th scope="col">Last check</th>
                  <th scope="col">Next check</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {data.sites.map((s) => (
                  <tr key={s.id}>
                    <td>
                      <code className="url">{defang(s.target_url)}</code>
                      {s.last_error && <span className="hint">Last check failed: {s.last_error}</span>}
                    </td>
                    <td>{s.interval_hours} h</td>
                    <td>{formatTime(s.last_checked_at)}</td>
                    <td>{formatTime(s.next_check_at)}</td>
                    <td>
                      <button
                        className="link"
                        disabled={busy !== null}
                        onClick={() =>
                          act(s.id, async () => {
                            const r = await api.checkMonitored(s.id);
                            if (r.error) return r.error;
                            return r.changes.length ? `${r.changes.length} change(s) found.` : "Checked. Nothing changed.";
                          })
                        }
                      >
                        {busy === s.id ? "Checking…" : "Check now"}
                      </button>{" "}
                      <button
                        className="link"
                        disabled={!officer.trim() || busy !== null}
                        onClick={() => act(s.id, () => api.stopMonitoring(s.id, officer.trim()).then(() => null))}
                      >
                        Stop
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </article>
  );
}
