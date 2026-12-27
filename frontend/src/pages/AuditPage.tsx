import { formatTime } from "../components/format";
import { humanize } from "../components/StatusChip";
import { useAsync } from "../hooks/useAsync";
import { api } from "../services/api";

export function AuditPage() {
  const { data, error, loading, reload } = useAsync(() => api.audit(), "audit");

  return (
    <article className="page">
      <header className="page-head">
        <div>
          <h2>Activity log</h2>
          <p className="meta">The latest 100 recorded actions, newest first. Entries can't be edited.</p>
        </div>
        <button className="btn" onClick={reload} disabled={loading}>
          Refresh
        </button>
      </header>
      {error && <p className="notice notice-risk">{error.message}</p>}
      {data && data.length === 0 && <p className="empty">Nothing has been recorded yet.</p>}
      {data && data.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">When</th>
                <th scope="col">Action</th>
                <th scope="col">By</th>
                <th scope="col">Record</th>
              </tr>
            </thead>
            <tbody>
              {data.map((a) => (
                <tr key={a.id}>
                  <td>{formatTime(a.created_at)}</td>
                  <td>{humanize(a.action)}</td>
                  <td>
                    {humanize(a.actor_type)}: {a.actor_id}
                  </td>
                  <td>{a.entity_type ? `${humanize(a.entity_type)} ${a.entity_id?.slice(0, 8) ?? ""}` : ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </article>
  );
}
