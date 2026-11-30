const SECOND = 1000;
const MINUTE = 60 * SECOND;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

/** Compact age for a list row: 4m, 3h, 2d. */
export function ago(iso: string | undefined): string {
  if (!iso) return "—";
  const started = Date.parse(iso.endsWith("Z") ? iso : `${iso}Z`);
  if (Number.isNaN(started)) return "—";
  const delta = Math.max(0, Date.now() - started);
  if (delta < MINUTE) return `${Math.round(delta / SECOND)}s`;
  if (delta < HOUR) return `${Math.floor(delta / MINUTE)}m`;
  if (delta < DAY) return `${Math.floor(delta / HOUR)}h`;
  return `${Math.floor(delta / DAY)}d`;
}

/** Elapsed clock for a live header: 4s, 2m 10s, 1h 04m. */
export function elapsed(iso: string | undefined): string {
  if (!iso) return "0s";
  const started = Date.parse(iso.endsWith("Z") ? iso : `${iso}Z`);
  if (Number.isNaN(started)) return "0s";
  let seconds = Math.max(0, Math.floor((Date.now() - started) / SECOND));
  const hours = Math.floor(seconds / 3600);
  seconds -= hours * 3600;
  const minutes = Math.floor(seconds / 60);
  seconds -= minutes * 60;
  if (hours > 0) return `${hours}h ${String(minutes).padStart(2, "0")}m`;
  if (minutes > 0) return `${minutes}m ${String(seconds).padStart(2, "0")}s`;
  return `${seconds}s`;
}

export function money(value: number | undefined): string {
  const amount = value ?? 0;
  if (amount === 0) return "$0.00";
  if (amount < 0.01) return `$${amount.toFixed(4)}`;
  return `$${amount.toFixed(2)}`;
}

export function plural(count: number, one: string, many = `${one}s`): string {
  return `${count} ${count === 1 ? one : many}`;
}

/** Compact token count: 950, 9.6k, 224k, 2.2M, 24M. */
export function tokens(value: number | undefined): string {
  const amount = value ?? 0;
  if (amount <= 0) return "0";
  if (amount < 1000) return String(Math.round(amount));
  if (amount < 1_000_000) {
    const thousands = amount / 1000;
    return `${thousands < 10 ? thousands.toFixed(1) : Math.round(thousands)}k`;
  }
  const millions = amount / 1_000_000;
  return `${millions < 10 ? millions.toFixed(1) : Math.round(millions)}M`;
}

/** Parse a window ("2h", "90m", "1h 30m") into seconds; null when absent. */
export function parseWindow(value: string | null | undefined): number | null {
  if (!value) return null;
  let seconds = 0;
  for (const match of value.matchAll(/(\d+(?:\.\d+)?)\s*([hms])/gi)) {
    const amount = Number(match[1]);
    const unit = match[2].toLowerCase();
    if (unit === "h") seconds += amount * 3600;
    else if (unit === "m") seconds += amount * 60;
    else seconds += amount;
  }
  return seconds > 0 ? seconds : null;
}

/** HH:MM:SS for a countdown; hours are not capped at 24. */
export function countdown(seconds: number): string {
  const total = Math.max(0, Math.floor(seconds));
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const rest = total % 60;
  return [hours, minutes, rest].map((part) => String(part).padStart(2, "0")).join(":");
}

/** Seconds left in a run's window, or null when the run has no window. */
export function remainingWindow(
  createdAt: string | undefined,
  duration: string | null | undefined,
  now: number
): number | null {
  const windowSeconds = parseWindow(duration);
  const started = Date.parse(createdAt ?? "");
  if (windowSeconds === null || Number.isNaN(started)) return null;
  return windowSeconds - (now - started) / 1000;
}
