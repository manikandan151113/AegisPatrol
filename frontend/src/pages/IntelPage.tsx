import { useState } from "react";
import { formatTime } from "../components/format";
import { OfficerField, errorText } from "../components/OfficerField";
import { readOfficer, rememberOfficer } from "../components/officer";
import { StatusChip, humanize } from "../components/StatusChip";
import { useAsync } from "../hooks/useAsync";
import { api } from "../services/api";
import type { DomainIntel, ImportResult } from "../types/api";

const TYPES = ["BLACKLISTED", "SUSPECTED", "UNDER_MONITORING", "PREVIOUSLY_ACTIONED", "WHITELISTED"];

export function IntelPage() {
  const { data, error, reload } = useAsync(() => api.intelSources(), "intel");
  const [file, setFile] = useState<File | null>(null);
  const [source, setSource] = useState("");
  const [type, setType] = useState(TYPES[0]);
  const [officer, setOfficer] = useState(readOfficer);
  const [result, setResult] = useState<ImportResult | null>(null);
  const [failed, setFailed] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [domain, setDomain] = useState("");
  const [found, setFound] = useState<DomainIntel | null>(null);

  async function run(fn: () => Promise<void>) {
    setBusy(true);
    setFailed(null);
    try {
      await fn();
    } catch (err) {
      setFailed(errorText(err, "That didn't work."));
    } finally {
      setBusy(false);
    }
  }

  return (
    <article className="page">
      <header className="page-head">
        <div>
          <h2>Watchlists</h2>
          <p className="meta">Lists stay on this computer. A match is a lead to check, not proof of fraud.</p>
        </div>
      </header>
      {(failed || error) && (
        <p className="notice notice-risk" role="alert">
          {failed ?? error?.message}
        </p>
      )}
      <section>
        <h3>Look up a domain</h3>
        <form
          className="row"
          onSubmit={(e) => {
            e.preventDefault();
            void run(async () => setFound(await api.intelLookup(domain.trim())));
          }}
        >
          <input aria-label="Domain" value={domain} onChange={(e) => setDomain(e.target.value)} minLength={3} required />
          <button className="btn" disabled={busy}>
            Look up
          </button>
        </form>
        {found && (
          <p role="status">
            {found.domain} <StatusChip value={found.blacklist_status} />{" "}
            {found.entries.map((e) => `${humanize(e.list_type)} by ${e.source}`).join("; ")}
          </p>
        )}
      </section>
      <section>
        <h3>Import a list</h3>
        <form
          className="review"
          onSubmit={(e) => {
            e.preventDefault();
            if (!file) return;
            void run(async () => {
              rememberOfficer(officer);
              setResult(await api.importIntel(file, source.trim(), type, officer.trim()));
              reload();
            });
          }}
        >
          <label>
            File (.csv, .xlsx or .txt with a “domain” column or one domain per line)
            <input type="file" accept=".csv,.xlsx,.txt" onChange={(e) => setFile(e.target.files?.[0] ?? null)} required />
          </label>
          <label>
            Source name
            <input value={source} onChange={(e) => setSource(e.target.value)} minLength={2} maxLength={120} required />
          </label>
          <label>
            List type, for rows that don't say
            <select value={type} onChange={(e) => setType(e.target.value)}>
              {TYPES.map((t) => (
                <option key={t} value={t}>
                  {humanize(t)}
                </option>
              ))}
            </select>
          </label>
          <OfficerField value={officer} onChange={setOfficer} />
          <button className="btn btn-primary" disabled={busy || !file}>
            {busy ? "Working…" : "Import"}
          </button>
        </form>
        {result && (
          <div className="notice notice-ok" role="status">
            {result.added} added, {result.updated} updated, {result.rejected_count} skipped.
            {result.rejected.length > 0 && <ul className="notes">{result.rejected.map((r) => <li key={r}>{r}</li>)}</ul>}
          </div>
        )}
      </section>
      <section>
        <h3>Imported lists</h3>
        {data?.length === 0 && <p className="empty">Nothing imported yet, so blacklist status shows as unknown.</p>}
        {data && data.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Source</th>
                  <th scope="col">Type</th>
                  <th scope="col">Domains</th>
                  <th scope="col">Last import</th>
                </tr>
              </thead>
              <tbody>
                {data.map((s) => (
                  <tr key={`${s.source}-${s.list_type}`}>
                    <td>{s.source}</td>
                    <td>{humanize(s.list_type)}</td>
                    <td>{s.domains}</td>
                    <td>{formatTime(s.imported_at)}</td>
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
