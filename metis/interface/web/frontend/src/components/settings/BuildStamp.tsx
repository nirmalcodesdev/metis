import { useEffect, useState } from "react";
import { AlertTriangle } from "lucide-react";
import { fetchHealth, type BuildInfo } from "../../api";

/** Which code this gateway actually loaded — a stale process is otherwise invisible. */
export function BuildStamp() {
  const [build, setBuild] = useState<BuildInfo | null>(null);
  const [schema, setSchema] = useState<number | null>(null);

  useEffect(() => {
    fetchHealth()
      .then((payload) => {
        setBuild(payload.build);
        setSchema(payload.schema);
      })
      .catch(() => setBuild(null));
  }, []);

  if (!build) return null;
  const stale = (build.stale_seconds ?? 0) > 60;
  const uptime = Math.round(build.uptime_seconds / 60);

  return (
    <div className="mt-4 border-t border-[var(--color-line)] pt-3 text-[11px] text-[var(--color-faint)]">
      <p className="font-mono">
        build {build.commit ?? build.version} · schema v{schema ?? "?"} · up {uptime}m
      </p>
      {stale && (
        <p role="status" className="mt-1 flex items-start gap-1.5 text-amber-300">
          <AlertTriangle size={12} className="mt-0.5 shrink-0" />
          This gateway loaded older code than the working tree. Restart it to pick up the
          changes — a missing page here usually means a stale process, not a missing route.
        </p>
      )}
    </div>
  );
}
