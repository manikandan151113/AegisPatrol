import { useMemo, useState } from "react";
import type { CaseSummary } from "../types/api";
import { formatTime } from "./format";
import { StatusChip } from "./StatusChip";

export function CaseQueue({
  cases,
  selectedId,
  onSelect,
}: {
  cases: CaseSummary[];
  selectedId: string | null;
  onSelect: (id: string) => void;
}) {
  const [filter, setFilter] = useState("");
  const shown = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return cases;
    return cases.filter(
      (c) =>
        c.incident_summary.toLowerCase().includes(q) ||
        (c.external_reference_id ?? "").toLowerCase().includes(q) ||
        c.case_status.toLowerCase().includes(q.replace(/ /g, "_")),
    );
  }, [cases, filter]);

  if (cases.length === 0) {
    return <p className="empty">No complaints yet. Add one above to start a case.</p>;
  }

  return (
    <>
      <input
        className="queue-filter"
        type="search"
        placeholder="Filter by text or acknowledgement number"
        aria-label="Filter cases"
        value={filter}
        onChange={(e) => setFilter(e.target.value)}
      />
      <ul className="queue">
        {shown.map((c) => (
          <li key={c.complaint_id}>
            <button
              className="queue-item"
              aria-current={c.complaint_id === selectedId ? "true" : undefined}
              onClick={() => onSelect(c.complaint_id)}
            >
              <span className="queue-ref">{c.external_reference_id ?? "No acknowledgement number"}</span>
              <span className="queue-summary">{c.incident_summary}</span>
              <span className="queue-meta">
                <StatusChip value={c.case_status} />
                <span>{formatTime(c.ingested_at)}</span>
              </span>
            </button>
          </li>
        ))}
        {shown.length === 0 && <li className="empty">No cases match that filter.</li>}
      </ul>
    </>
  );
}
