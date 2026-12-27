import { currentOfficer } from "../services/api";

export function OfficerField({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <label>
      Officer ID
      <input
        value={value}
        onChange={(e) => onChange(e.target.value)}
        readOnly={currentOfficer() !== null}
        maxLength={128}
        pattern="[A-Za-z0-9._@\-]+"
        title="Letters, digits and . _ @ - only"
        autoComplete="username"
        required
      />
    </label>
  );
}

/** One readable line for a failed request. */
export function errorText(err: unknown, fallback: string): string {
  const e = err as { message?: string; details?: { reason: string }[] };
  const detail = e.details?.map((d) => d.reason).join(" ");
  return detail || e.message || fallback;
}
