import { useEffect, useState } from "react";
import { Clock, Eraser } from "lucide-react";
import { fetchSettings, purgeRuns, saveSettings } from "../../api";

export function RetentionPanel({ csrf }: { csrf: string }) {
  const [days, setDays] = useState<string>("");
  const [saved, setSaved] = useState<number | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // The panel is editable only once the stored window has landed, so a save
  // cannot race the initial fetch and write back the empty default.
  const [loaded, setLoaded] = useState(false);

  useEffect(() => {
    fetchSettings()
      .then((payload) => {
        setSaved(payload.retention_days);
        setDays(payload.retention_days ? String(payload.retention_days) : "");
      })
      .catch((exception: unknown) => {
        setError(exception instanceof Error ? exception.message : "Could not load settings.");
      })
      .finally(() => setLoaded(true));
  }, []);

  const save = async () => {
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const payload = await saveSettings(csrf, days.trim() === "" ? null : Number(days));
      setSaved(payload.retention_days);
      setMessage(
        payload.retention_days
          ? `Keeping finished runs for ${payload.retention_days} days.`
          : "Retention disabled; finished runs are kept indefinitely."
      );
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : "Could not save.");
    } finally {
      setBusy(false);
    }
  };

  const purge = async () => {
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const result = await purgeRuns(csrf);
      setMessage(
        result.message ??
          `Deleted ${result.removed.length} finished run${result.removed.length === 1 ? "" : "s"} older than ${result.days} days.`
      );
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : "Purge failed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="panel mb-4 overflow-hidden" aria-label="Retention">
      <div className="border-b border-[var(--color-line)] px-4 py-3">
        <h2 className="flex items-center gap-2 text-sm font-medium">
          <Clock size={14} className="text-[var(--color-muted)]" /> Retention
        </h2>
        <p className="mt-0.5 text-[11.5px] text-[var(--color-faint)]">
          Finished runs older than this are deletable in one pass. Active runs are never touched.
        </p>
      </div>
      <div className="p-4">
        <div className="flex flex-wrap items-end gap-2">
          <div>
            <label className="field-label" htmlFor="retention-days">
              Keep finished runs (days)
            </label>
            <input
              id="retention-days"
              className="field w-32 font-mono text-[13px]"
              inputMode="numeric"
              placeholder="forever"
              value={days}
              onChange={(event) => setDays(event.target.value)}
              disabled={!loaded || busy}
            />
          </div>
          <button
            type="button"
            className="btn !py-2 text-[12.5px]"
            onClick={() => void save()}
            disabled={!loaded || busy}
          >
            Save
          </button>
          <button
            type="button"
            className="btn btn-ghost !py-2 text-[12.5px]"
            onClick={() => void purge()}
            disabled={!loaded || busy || !saved}
            title={saved ? undefined : "Set a retention window first"}
          >
            <Eraser size={13} /> Purge now
          </button>
        </div>
        {message && (
          <p role="status" className="mt-2 text-[12px] text-emerald-300">
            {message}
          </p>
        )}
        {error && (
          <p role="alert" className="mt-2 text-[12px] text-red-300">
            {error}
          </p>
        )}
      </div>
    </section>
  );
}
