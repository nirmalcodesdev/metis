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
