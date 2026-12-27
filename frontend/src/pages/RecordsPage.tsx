import { useState } from "react";
import { defang } from "../components/format";
import { errorText } from "../components/OfficerField";
import { humanize } from "../components/StatusChip";
import { useAsync } from "../hooks/useAsync";
import { api } from "../services/api";

const URL_COLUMNS = new Set(["URL", "Final URL", "Domain"]);
const CODE_COLUMNS = new Set(["Fraud Type", "Blacklist Status", "Risk Level", "Scoring Status"]);

export function RecordsPage() {
  const { data, error, loading, reload } = useAsync(() => api.records(), "records");
  const [failed, setFailed] = useState<string | null>(null);

  async function save(format: "csv" | "xlsx") {
    setFailed(null);
    try {
      await api.download(`/orchestration/records/export?format=${format}`);
    } catch (err) {
      setFailed(errorText(err, "The export failed."));
    }
  }

  return (
    <article className="page page-wide">
      <header className="page-head">
        <div>
          <h2>Records</h2>
          <p className="meta">One row per website check. Exports contain full addresses, so handle them as case data.</p>
        </div>
        <div className="row">
          <button className="btn" onClick={reload} disabled={loading}>
            Refresh
          </button>
          <button className="btn" onClick={() => save("csv")}>
            Export CSV
          </button>
          <button className="btn btn-primary" onClick={() => save("xlsx")}>
            Export Excel
          </button>
        </div>
      </header>
      {(error || failed) && <p className="notice notice-risk">{failed ?? error?.message}</p>}
      {loading && !data && <p className="empty">Loading records…</p>}
      {data && data.records.length === 0 && <p className="empty">No website has been checked yet.</p>}
      {data && data.records.length > 0 && (
        <div className="table-wrap">
          <table className="records">
            <thead>
              <tr>
                {data.columns.map((c) => (
                  <th key={c} scope="col">
                    {c}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {data.records.map((r) => (
                <tr key={r.investigation_id}>
                  {data.columns.map((c, n) => {
                    const value = r.values[c] == null || r.values[c] === "" ? "" : String(r.values[c]);
                    const shown = URL_COLUMNS.has(c) ? defang(value) : CODE_COLUMNS.has(c) && value ? humanize(value) : value;
                    return (
                      <td key={c}>
                        {n === 0 ? <a href={`#/investigation/${encodeURIComponent(r.investigation_id)}`}>{shown}</a> : shown}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </article>
  );
}
