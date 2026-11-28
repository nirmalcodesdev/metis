import { useState } from "react";
import { Check, X } from "lucide-react";
import type { ProfileKind } from "../../api";
import { FIELD_SPECS } from "./specs";

export function ProfileForm({
  kind,
  initial,
  submitLabel,
  onSubmit,
  onCancel,
}: {
  kind: ProfileKind;
  initial?: { name: string; fields: Record<string, string> };
  submitLabel: string;
  onSubmit: (name: string, fields: Record<string, string>, isDefault: boolean) => Promise<void>;
  onCancel: () => void;
}) {
  const specs = FIELD_SPECS[kind];
  const [name, setName] = useState(initial?.name ?? "");
  const [fields, setFields] = useState<Record<string, string>>(() => {
    const seed: Record<string, string> = {};
    for (const spec of specs) {
      seed[spec.key] = initial?.fields[spec.key] ?? spec.options?.[0] ?? "";
    }
    return seed;
  });
  const [isDefault, setIsDefault] = useState(false);
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    setBusy(true);
    try {
      await onSubmit(name.trim(), fields, isDefault);
    } finally {
      setBusy(false);
    }
  };

  return (
    <form
      className="rounded-md border border-[var(--color-line)] bg-[var(--color-panel)] p-3"
      onSubmit={(event) => {
        event.preventDefault();
        void submit();
      }}
    >
      <label className="field-label" htmlFor={`${kind}-name`}>
        Profile name
      </label>
      <input
        id={`${kind}-name`}
        className="field mb-2.5 text-[13px]"
        placeholder="OpenRouter — production"
        required
        value={name}
        onChange={(event) => setName(event.target.value)}
      />
      {specs.map((spec) => (
        <div key={spec.key} className="mb-2.5">
          <label className="field-label" htmlFor={`${kind}-${spec.key}`}>
            {spec.label}
            {spec.required ? "" : " (optional)"}
          </label>
          {spec.options ? (
            <select
              id={`${kind}-${spec.key}`}
              className="field text-[13px]"
              value={fields[spec.key] ?? spec.options[0]}
              onChange={(event) =>
                setFields((previous) => ({ ...previous, [spec.key]: event.target.value }))
              }
            >
              {spec.options.map((option) => (
                <option key={option} value={option}>
                  {option.toUpperCase()}
                </option>
              ))}
            </select>
          ) : (
            <input
              id={`${kind}-${spec.key}`}
              className="field text-[13px]"
              type={spec.secret ? "password" : "text"}
              autoComplete="off"
              placeholder={spec.placeholder}
              value={fields[spec.key] ?? ""}
              onChange={(event) =>
                setFields((previous) => ({ ...previous, [spec.key]: event.target.value }))
              }
            />
          )}
        </div>
      ))}
      <label className="mb-3 flex items-center gap-2 text-[12px] text-[var(--color-muted)]">
        <input
          type="checkbox"
          checked={isDefault}
          onChange={(event) => setIsDefault(event.target.checked)}
        />
        Use by default for new scans
      </label>
      <div className="flex gap-2">
        <button className="btn flex-1 !py-1.5 text-[12.5px]" disabled={busy || !name.trim()}>
          <Check size={13} /> {submitLabel}
        </button>
        <button
          type="button"
          className="btn btn-ghost !py-1.5 text-[12.5px]"
          onClick={onCancel}
          disabled={busy}
        >
          <X size={13} /> Cancel
        </button>
      </div>
    </form>
  );
}
