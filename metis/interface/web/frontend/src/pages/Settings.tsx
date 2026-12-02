import { useEffect, useState } from "react";
import { ArrowLeft, Pencil, Plus, Star, Trash2 } from "lucide-react";
import {
  createProfile,
  deleteProfile,
  fetchEnv,
  fetchProfiles,
  testProfile,
  updateProfile,
  type EnvEntry,
  type Me,
  type Profile,
  type ProfileKind,
} from "../api";
import { Dialog } from "../ui/Dialog";
import { ProfileForm } from "../components/settings/ProfileForm";
import { EnvPanel } from "../components/settings/EnvPanel";
import { RetentionPanel } from "../components/settings/RetentionPanel";
import { BuildStamp } from "../components/settings/BuildStamp";
import { FIELD_SPECS, KIND_HINT, KIND_LABEL } from "../components/settings/specs";

const KINDS: ProfileKind[] = ["llm", "proxy", "mailbox"];

export default function Settings({ me }: { me: Me }) {
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [env, setEnv] = useState<EnvEntry[]>([]);
  const [envError, setEnvError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [editing, setEditing] = useState<ProfileKind | null>(null);
  const [editTarget, setEditTarget] = useState<Profile | null>(null);
  const [probes, setProbes] = useState<Record<string, { ok: boolean; detail: string }>>({});
  const [probing, setProbing] = useState<string | null>(null);

  const refresh = async () => {
    try {
      const [loaded, loadedEnv] = await Promise.all([fetchProfiles(), fetchEnv()]);
      setProfiles(loaded);
      setEnv(loadedEnv);
      setEnvError(null);
      setError(null);
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : "Could not load profiles.");
    }
  };

  useEffect(() => {
    void refresh();
  }, []);

  const create = async (kind: ProfileKind, name: string, fields: Record<string, string>, isDefault: boolean) => {
    try {
      await createProfile(me.csrf, { kind, name, fields, is_default: isDefault });
      setEditing(null);
      await refresh();
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : "Could not save the profile.");
    }
  };

  const saveEdit = async (
    profile: Profile,
    name: string,
    fields: Record<string, string>,
    isDefault: boolean,
  ) => {
    try {
      await updateProfile(me.csrf, profile.id, { name, fields, is_default: isDefault });
      setEditTarget(null);
      await refresh();
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : "Could not save the profile.");
    }
  };

  return (
    <div className="min-h-screen">
      <header className="flex h-14 items-center gap-3 border-b border-[var(--color-line)] bg-[var(--color-canvas)]/90 px-4 backdrop-blur sm:px-6">
        <a
          href="/"
          className="grid h-8 w-8 place-items-center rounded-md text-[var(--color-muted)] hover:bg-white/5 hover:text-white"
          aria-label="Back to runs"
        >
          <ArrowLeft size={16} />
        </a>
        <h1 className="text-sm font-medium">Settings</h1>
        <span className="ml-auto text-[11px] text-[var(--color-faint)]">{me.email}</span>
      </header>

      <div className="mx-auto w-full max-w-3xl px-4 py-6 sm:px-6">
        <p className="mb-5 text-[12.5px] leading-relaxed text-[var(--color-muted)]">
          Credentials stay on this instance: every secret field is encrypted with a key kept
          beside the database, and the API only ever returns a masked preview.
        </p>

        {error && (
          <p role="alert" className="mb-4 rounded-md border border-red-500/20 bg-red-500/5 px-3 py-2 text-[13px] text-red-300">
            {error}
          </p>
        )}

        {KINDS.map((kind) => {
          const mine = profiles.filter((profile) => profile.kind === kind);
          return (
            <section key={kind} className="panel mb-4 overflow-hidden" aria-label={KIND_LABEL[kind]}>
              <div className="flex items-start justify-between gap-3 border-b border-[var(--color-line)] px-4 py-3">
                <div className="min-w-0">
                  <h2 className="text-sm font-medium">{KIND_LABEL[kind]}</h2>
                  <p className="mt-0.5 text-[11.5px] text-[var(--color-faint)]">{KIND_HINT[kind]}</p>
                </div>
                {editing !== kind && (
                  <button
                    type="button"
                    onClick={() => setEditing(kind)}
                    className="btn btn-ghost shrink-0 !px-2 !py-1 text-[12px]"
                    aria-label={`Add ${KIND_LABEL[kind]}`}
                  >
                    <Plus size={13} /> Add
                  </button>
                )}
              </div>

              {editing === kind && (
                <div className="p-3">
                  <ProfileForm
                    kind={kind}
                    submitLabel="Save profile"
                    onSubmit={(name, fields, isDefault) => create(kind, name, fields, isDefault)}
                    onCancel={() => setEditing(null)}
                  />
                </div>
              )}

              {mine.length === 0 && editing !== kind ? (
                <p className="px-4 py-5 text-[12.5px] text-[var(--color-faint)]">
                  No {KIND_LABEL[kind].toLowerCase()} configured. Scans fall back to this
                  instance's environment.
                </p>
              ) : (
                <ul className="divide-y divide-[var(--color-line)]">
                  {mine.map((profile) => (
                    <li key={profile.id} className="flex items-start gap-3 px-4 py-3">
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2">
                          <span className="truncate text-[13px]">{profile.name}</span>
                          {profile.is_default && (
                            <span className="shrink-0 rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] text-emerald-300">
                              default
                            </span>
                          )}
                        </div>
                        <dl className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 text-[11px] text-[var(--color-faint)]">
                          {FIELD_SPECS[kind]
                            .filter((spec) => profile.fields[spec.key])
                            .map((spec) => (
                              <div key={spec.key} className="flex gap-1">
                                <dt>{spec.label}:</dt>
                                <dd className={spec.secret ? "font-mono" : "font-mono text-[var(--color-muted)]"}>
                                  {profile.fields[spec.key]}
                                </dd>
                              </div>
                            ))}
                        </dl>
                        {probes[profile.id] && (
                          <p
                            role="status"
                            className={`mt-1.5 text-[11.5px] ${
                              probes[profile.id].ok ? "text-emerald-300" : "text-red-300"
                            }`}
                          >
                            {probes[profile.id].detail}
                          </p>
                        )}
                      </div>
                      <button
                        type="button"
                        className="shrink-0 rounded px-2 py-1 text-[11px] text-[var(--color-muted)] hover:bg-white/5 hover:text-white"
                        aria-label={`Edit ${profile.name}`}
                        onClick={() => setEditTarget(profile)}
                      >
                        <Pencil size={11} aria-hidden /> Edit
                      </button>
                      <button
                        type="button"
                        className="shrink-0 rounded px-2 py-1 text-[11px] text-[var(--color-muted)] hover:bg-white/5 hover:text-white"
                        aria-label={`Test ${profile.name}`}
                        disabled={probing === profile.id}
                        onClick={async () => {
                          setProbing(profile.id);
                          try {
                            const result = await testProfile(me.csrf, profile.id);
                            setProbes((previous) => ({ ...previous, [profile.id]: result }));
                          } catch (exception) {
                            setProbes((previous) => ({
                              ...previous,
                              [profile.id]: {
                                ok: false,
                                detail:
                                  exception instanceof Error
                                    ? exception.message
                                    : "Probe failed to run.",
                              },
                            }));
                          } finally {
                            setProbing(null);
                          }
                        }}
                      >
                        {probing === profile.id ? "testing…" : "Test"}
                      </button>
                      {!profile.is_default && (
                        <button
                          type="button"
                          className="grid h-7 w-7 place-items-center rounded text-[var(--color-faint)] hover:bg-white/5 hover:text-white"
                          aria-label={`Make ${profile.name} the default`}
                          onClick={async () => {
                            await updateProfile(me.csrf, profile.id, { is_default: true });
                            await refresh();
                          }}
                        >
                          <Star size={13} />
                        </button>
                      )}
                      <button
                        type="button"
                        className="grid h-7 w-7 place-items-center rounded text-[var(--color-faint)] hover:bg-red-500/10 hover:text-red-300"
                        aria-label={`Delete ${profile.name}`}
                        onClick={async () => {
                          await deleteProfile(me.csrf, profile.id);
                          await refresh();
                        }}
                      >
                        <Trash2 size={13} />
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          );
        })}

        <div className="mb-4">
          <EnvPanel entries={env} error={envError} />
        </div>

        {editTarget && (
          <Dialog
            open
            onClose={() => setEditTarget(null)}
            title={`Edit ${KIND_LABEL[editTarget.kind]}: ${editTarget.name}`}
            description="Changes apply to scans started afterwards; a scan already running keeps the credentials it launched with."
          >
            <ProfileForm
              kind={editTarget.kind}
              profile={editTarget}
              submitLabel="Save changes"
              onSubmit={(name, fields, isDefault) => saveEdit(editTarget, name, fields, isDefault)}
              onCancel={() => setEditTarget(null)}
            />
          </Dialog>
        )}

        <RetentionPanel csrf={me.csrf} />

        <p className="text-[11px] text-[var(--color-faint)]">
          Deleting the <code className="font-mono">secrets.key</code> file makes every stored
          secret unrecoverable; profiles must then be re-entered.
        </p>

        <BuildStamp />
      </div>
    </div>
  );
}
