import type { ProfileKind } from "../../api";

export interface FieldSpec {
  key: string;
  label: string;
  placeholder?: string;
  secret?: boolean;
  required?: boolean;
  options?: string[];
}

/** Field sets mirror the environment variables the engine actually reads. */
export const FIELD_SPECS: Record<ProfileKind, FieldSpec[]> = {
  llm: [
    { key: "model", label: "Model", placeholder: "openrouter/z-ai/glm-5.3", required: true },
    { key: "api_key", label: "API key", placeholder: "sk-…", secret: true, required: true },
    { key: "api_base", label: "API base", placeholder: "https://… (optional)" },
  ],
  proxy: [
    { key: "server", label: "Server", placeholder: "http://p.webshare.io:80", required: true },
    { key: "username", label: "Username" },
    { key: "password", label: "Password", secret: true },
  ],
  mailbox: [
    { key: "account", label: "Account", options: ["a", "b", "c"] },
    { key: "email", label: "Email", placeholder: "test@example.com", required: true },
    { key: "password", label: "Password", secret: true, required: true },
    { key: "host", label: "IMAP host", placeholder: "imap.example.com" },
    { key: "port", label: "IMAP port", placeholder: "993" },
  ],
};

export const KIND_LABEL: Record<ProfileKind, string> = {
  llm: "LLM provider",
  proxy: "Proxy",
  mailbox: "Mailbox",
};

export const KIND_HINT: Record<ProfileKind, string> = {
  llm: "Model and key handed to each scan as METIS_LLM and LLM_API_KEY.",
  proxy: "Proxy settings applied through METIS_PROXY_* for scans that route traffic.",
  mailbox: "IMAP account used by mailbox and account-takeover tests.",
};

export function blankFields(kind: ProfileKind): Record<string, string> {
  const fields: Record<string, string> = {};
  for (const spec of FIELD_SPECS[kind]) fields[spec.key] = spec.options?.[0] ?? "";
  return fields;
}
