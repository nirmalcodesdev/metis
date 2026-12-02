import { useState } from "react";
import { Check, X } from "lucide-react";
import type { Profile, ProfileKind } from "../../api";
import { FIELD_SPECS } from "./specs";

/**
 * Create or edit one credential profile. In edit mode the saved secret is
 * never prefilled: an empty secret field means "keep what is stored", and the
 * backend ignores masked previews even if one is sent back.
 */
export function ProfileForm({
  kind,
  profile,
  initial,
  submitLabel,
  onSubmit,
  onCancel,
}: {
  kind: ProfileKind;
  /** Present when editing an existing profile. */
  profile?: Profile;
  initial?: { name: string; fields: Record<string, string> };
  submitLabel: string;
  onSubmit: (name: string, fields: Record<string, string>, isDefault: boolean) => Promise<void>;
  onCancel: () => void;
}) {
  const specs = FIELD_SPECS[kind];
  const isEdit = Boolean(profile);
  const [name, setName] = useState(profile?.name ?? initial?.name ?? "");
  const [fields, setFields] = useState<Record<string, string>>(() => {
    const seed: Record<string, string> = {};
    for (const spec of specs) {
      // Secrets never prefill: empty means "keep the saved value" in edit mode.
      if (isEdit && spec.secret) {
        seed[spec.key] = "";
        continue;
      }
      seed[spec.key] = profile?.fields[spec.key] ?? initial?.fields[spec.key] ?? spec.options?.[0] ?? "";
    }
    return seed;
  });
  const [isDefault, setIsDefault] = useState(profile?.is_default ?? false);
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    setBusy(true);
    try {
      const payload = { ...fields };
      if (isEdit) {
        // An untouched secret keeps the stored one; only send what changed.
        for (const spec of specs) {
          if (spec.secret && !payload[spec.key]?.trim()) delete payload[spec.key];
        }
      }
      await onSubmit(name.trim(), payload, isDefault);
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
              placeholder={isEdit && spec.secret ? "Leave blank to keep the saved key" : spec.placeholder}
              required={Boolean(spec.required) && !(isEdit && spec.secret)}
              value={fields[spec.key] ?? ""}
              onChange={(event) =>
                setFields((previous) => ({ ...previous, [spec.key]: event.target.value }))
              }
            />
          )}
          {isEdit && spec.secret && profile?.fields[spec.key] && (
            <p className="mt-1 text-[10.5px] text-[var(--color-faint)]">
              Saved: {profile.fields[spec.key]} — leave blank to keep it.
            </p>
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
      {isEdit && (
        <p className="mb-2 text-[10.5px] leading-snug text-[var(--color-faint)]">
          Changes apply to scans started afterwards. A scan already running keeps
          the credentials it launched with.
        </p>
      )}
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
