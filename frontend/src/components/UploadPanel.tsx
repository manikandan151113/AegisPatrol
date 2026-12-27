import { useState } from "react";
import { api, ApiError } from "../services/api";

export function UploadPanel({ onUploaded }: { onUploaded: (complaintId: string) => void }) {
  const [mode, setMode] = useState<"text" | "file">("text");
  const [summary, setSummary] = useState("");
  const [reference, setReference] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ tone: "ok" | "risk"; text: string } | null>(null);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setMessage(null);
    try {
      const res = mode === "text" ? await api.uploadText(summary, reference) : await api.uploadFile(file!);
      if (res.ingestion_status === "DUPLICATE_SKIPPED") {
        setMessage({ tone: "risk", text: "This complaint is already in the queue, so it wasn't added again." });
      } else {
        const warn = res.missing_fields_warnings.length ? ` ${res.missing_fields_warnings.join(". ")}.` : "";
        setMessage({ tone: "ok", text: `Added ${res.record_count} complaint${res.record_count === 1 ? "" : "s"}.${warn}` });
        setSummary("");
        setReference("");
        setFile(null);
      }
      if (res.complaint_id) onUploaded(res.complaint_id);
    } catch (err) {
      setMessage({ tone: "risk", text: err instanceof ApiError ? err.message : "Upload failed." });
    } finally {
      setBusy(false);
    }
  }

  const canSubmit = !busy && (mode === "text" ? summary.trim().length > 0 : file !== null);

  return (
    <form className="upload" onSubmit={submit}>
      <div className="segmented" role="tablist" aria-label="Add complaint from">
        <button type="button" role="tab" aria-selected={mode === "text"} onClick={() => setMode("text")}>
          Type it in
        </button>
        <button type="button" role="tab" aria-selected={mode === "file"} onClick={() => setMode("file")}>
          CSV or Excel file
        </button>
      </div>
      {mode === "text" ? (
        <>
          <label>
            Complaint narrative
            <textarea
              value={summary}
              onChange={(e) => setSummary(e.target.value)}
              rows={4}
              maxLength={20000}
              placeholder="What happened, including any links, UPI IDs or phone numbers the victim was given"
            />
          </label>
          <label>
            Acknowledgement number <span className="optional">(optional)</span>
            <input value={reference} onChange={(e) => setReference(e.target.value)} maxLength={128} />
          </label>
        </>
      ) : (
        <label>
          Complaint export
          <input type="file" accept=".csv,.xlsx,.xls" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
          <span className="hint">Use synthetic or authorised data only.</span>
        </label>
      )}
      <button className="btn btn-primary" type="submit" disabled={!canSubmit}>
        {busy ? "Adding…" : "Add to queue"}
      </button>
      {message && (
        <p className={`notice notice-${message.tone}`} role="status">
          {message.text}
        </p>
      )}
    </form>
  );
}
