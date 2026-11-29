import { useState } from "react";
import { Archive, Check, Plus, X } from "lucide-react";
import type { Engagement } from "../api";

export function EngagementRail({
  engagements,
  selected,
  onSelect,
  onCreate,
  onArchive,
  runCounts,
}: {
  engagements: Engagement[];
  selected: string | null;
  onSelect: (id: string | null) => void;
  onCreate: (name: string, client: string) => Promise<void>;
  onArchive: (id: string) => Promise<void>;
  runCounts: Map<string, number>;
}) {
  const [creating, setCreating] = useState(false);
  const [name, setName] = useState("");
  const [client, setClient] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    if (!name.trim()) return;
    setBusy(true);
    try {
      await onCreate(name.trim(), client.trim());
      setName("");
      setClient("");
      setCreating(false);
    } finally {
      setBusy(false);
    }
  };

  const active = engagements.filter((item) => item.status === "active");
  const archived = engagements.filter((item) => item.status === "archived");

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex items-center justify-between px-3 pt-4 pb-2">
        <span className="text-[11px] tracking-[0.08em] text-[var(--color-faint)] uppercase">
          Engagements
        </span>
        <button
          type="button"
          onClick={() => setCreating((value) => !value)}
          className="grid h-6 w-6 place-items-center rounded text-[var(--color-muted)] hover:bg-white/5 hover:text-white"
          aria-label={creating ? "Cancel new engagement" : "New engagement"}
        >
          {creating ? <X size={13} /> : <Plus size={13} />}
        </button>
      </div>

      {creating && (
        <div className="mx-2 mb-2 rounded-md border border-[var(--color-line)] bg-[var(--color-panel)] p-2">
          <input
            className="mb-1.5 w-full rounded border border-[var(--color-line)] bg-transparent px-2 py-1 text-[12px] outline-none focus:border-[var(--color-accent)]/50"
            placeholder="Engagement name"
            aria-label="Engagement name"
            value={name}
            onChange={(event) => setName(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === "Enter") void submit();
            }}
          />
          <input
            className="mb-2 w-full rounded border border-[var(--color-line)] bg-transparent px-2 py-1 text-[12px] outline-none focus:border-[var(--color-accent)]/50"
            placeholder="Client (optional)"
            aria-label="Client"
            value={client}
            onChange={(event) => setClient(event.target.value)}
          />
          <button
            type="button"
            onClick={() => void submit()}
            disabled={busy || !name.trim()}
            className="btn w-full !py-1 text-[12px]"
          >
            <Check size={12} /> Create
          </button>
        </div>
      )}

      <div className="min-h-0 flex-1 overflow-y-auto px-1.5">
        <button
          type="button"
          onClick={() => onSelect(null)}
          className={`mb-0.5 flex w-full items-center justify-between rounded-md px-2 py-1.5 text-left text-[12.5px] ${
            selected === null
              ? "bg-white/[0.08] text-[var(--color-ink)]"
              : "text-[var(--color-muted)] hover:bg-white/[0.04]"
          }`}
        >
          <span className="truncate">All runs</span>
          <span className="font-mono text-[10.5px] text-[var(--color-faint)]">
            {[...runCounts.values()].reduce((total, value) => total + value, 0)}
          </span>
        </button>

        {active.map((engagement) => (
          <div key={engagement.id} className="group mb-0.5 flex items-center">
            <button
              type="button"
              onClick={() => onSelect(engagement.id)}
              className={`flex min-w-0 flex-1 items-center justify-between rounded-md px-2 py-1.5 text-left text-[12.5px] ${
                selected === engagement.id
                  ? "bg-white/[0.08] text-[var(--color-ink)]"
                  : "text-[var(--color-muted)] hover:bg-white/[0.04]"
              }`}
            >
              <span className="min-w-0 truncate">{engagement.name}</span>
              <span className="ml-2 shrink-0 font-mono text-[10.5px] text-[var(--color-faint)]">
                {runCounts.get(engagement.id) ?? 0}
              </span>
            </button>
            <button
              type="button"
              onClick={() => void onArchive(engagement.id)}
              aria-label={`Archive ${engagement.name}`}
              className="ml-0.5 grid h-6 w-6 shrink-0 place-items-center rounded text-[var(--color-faint)] transition-colors hover:bg-white/5 hover:text-white"
            >
              <Archive size={12} />
            </button>
          </div>
        ))}

        {active.length === 0 && !creating && (
          <div className="mx-1 mt-1 rounded-md border border-dashed border-[var(--color-line)] px-3 py-3">
            <p className="text-[11.5px] leading-relaxed text-[var(--color-faint)]">
              Group scans by client or target. A run belongs to one engagement, and its findings
              roll up here.
            </p>
            <button
              type="button"
              onClick={() => setCreating(true)}
              className="mt-2 flex items-center gap-1.5 text-[11.5px] text-[var(--color-muted)] hover:text-white"
            >
              <Plus size={11} /> Create the first one
            </button>
          </div>
        )}

        {archived.length > 0 && (
          <>
            <div className="mt-3 px-2 pb-1 text-[10.5px] tracking-[0.08em] text-[var(--color-faint)] uppercase">
              Archived
            </div>
            {archived.map((engagement) => (
              <button
                key={engagement.id}
                type="button"
                onClick={() => onSelect(engagement.id)}
                className={`mb-0.5 flex w-full items-center justify-between rounded-md px-2 py-1.5 text-left text-[12.5px] ${
                  selected === engagement.id
                    ? "bg-white/[0.08] text-[var(--color-muted)]"
                    : "text-[var(--color-faint)] hover:bg-white/[0.04]"
                }`}
              >
                <span className="min-w-0 truncate">{engagement.name}</span>
                <span className="ml-2 shrink-0 font-mono text-[10.5px]">
                  {runCounts.get(engagement.id) ?? 0}
                </span>
              </button>
            ))}
          </>
        )}
      </div>
    </div>
  );
}
