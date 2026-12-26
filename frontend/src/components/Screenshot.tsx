import { useEffect, useState } from "react";
import { api, ApiError } from "../services/api";

/** Loads a hash-checked screenshot with the officer's token (an <img src> can't send one). */
export function Screenshot({ evidenceId }: { evidenceId: string }) {
  const [url, setUrl] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    let made: string | null = null;
    setUrl(null);
    setError(null);
    api
      .screenshotObjectUrl(evidenceId)
      .then((u) => {
        made = u;
        if (live) setUrl(u);
        else URL.revokeObjectURL(u);
      })
      .catch((e: unknown) => live && setError(e instanceof ApiError ? e.message : "The screenshot couldn't be shown."));
    return () => {
      live = false;
      if (made) URL.revokeObjectURL(made);
    };
  }, [evidenceId]);

  if (error) return <p className="notice notice-risk">{error}</p>;
  if (!url) return <p className="hint">Checking the screenshot's hash…</p>;
  return <img src={url} alt="Screenshot captured during the check" />;
}
