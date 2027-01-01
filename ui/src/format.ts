const locale = "en-GB";

const integer = new Intl.NumberFormat(locale, { maximumFractionDigits: 0 });
const oneDigit = new Intl.NumberFormat(locale, { maximumFractionDigits: 1 });
const percent = new Intl.NumberFormat(locale, {
  style: "percent",
  maximumFractionDigits: 1,
});
// en-GB abbreviates a million to "m", which reads as metres or minutes.
const compact = new Intl.NumberFormat("en-US", {
  notation: "compact",
  maximumSignificantDigits: 3,
});
const day = new Intl.DateTimeFormat(locale, { day: "numeric", month: "short" });
const dayAndYear = new Intl.DateTimeFormat(locale, {
  day: "numeric",
  month: "short",
  year: "numeric",
});
// A bare date is midnight UTC: west of it the 1st would be the month before.
const month = new Intl.DateTimeFormat(locale, {
  month: "short",
  year: "numeric",
  timeZone: "UTC",
});
const minutes = new Intl.DateTimeFormat(locale, {
  hour: "2-digit",
  minute: "2-digit",
  hourCycle: "h23",
});
const seconds = new Intl.DateTimeFormat(locale, {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hourCycle: "h23",
});
const relative = new Intl.RelativeTimeFormat(locale, { numeric: "always" });

/** 48211 → "48,211" */
export function formatInteger(n: number): string {
  return integer.format(n);
}

/** What a device goes by: its name, or its address while it has none */
export function deviceLabel(name: string, address: string | undefined): string {
  return name || address || "Unnamed device";
}

/**
 * A full IPv6 address in three parts, to show without the middle one: the start
 * tells the network, the end which address. undefined for one that is short.
 */
export function addressParts(
  ip: string,
): [start: string, middle: string, end: string] | undefined {
  const groups = ip.split(":");
  if (ip.length <= 24 || groups.length < 6) return undefined;
  return [
    `${groups.slice(0, 3).join(":")}:`,
    groups.slice(3, -2).join(":"),
    `:${groups.slice(-2).join(":")}`,
  ];
}

/** (1, "query", "queries") → "1 query"; without a plural an s is added */
export function counted(n: number, one: string, many = `${one}s`): string {
  return `${formatInteger(n)} ${n === 1 ? one : many}`;
}

/** 1840000 → "1.84M"; below a thousand the number itself */
export function formatCompact(n: number): string {
  return compact.format(n);
}

/** The share of part in whole: (1, 3) → "33.3%"; of nothing "0%" */
export function formatPercent(part: number, whole: number): string {
  const share = whole > 0 ? part / whole : 0;
  // A lone threat among many queries must not read as none.
  if (share > 0 && share < 0.001) return "< 0.1%";
  return percent.format(share);
}

/** "27 Dec 21:14", with the year when it is not now's */
export function formatDateTime(iso: string, now: Date = new Date()): string {
  return `${formatDay(iso, now)} ${minutes.format(new Date(iso))}`;
}

/** "27 Dec", with the year when it is not now's */
export function formatDay(iso: string, now: Date = new Date()): string {
  const date = new Date(iso);
  const format = date.getFullYear() === now.getFullYear() ? day : dayAndYear;
  return format.format(date);
}

/** "2000-03-30" → "Mar 2000"; "" for what is no date */
export function formatMonth(date: string): string {
  const at = new Date(date);
  return Number.isNaN(at.getTime()) ? "" : month.format(at);
}

/** "14:32"; on another day than now "28 Dec 14:32" */
export function formatUntil(iso: string, now: Date = new Date()): string {
  const date = new Date(iso);
  return date.toDateString() === now.toDateString()
    ? minutes.format(date)
    : formatDateTime(iso, now);
}

/** "21:55:48" */
export function formatTime(iso: string): string {
  return seconds.format(new Date(iso));
}

/** "27 Dec, 14:00–14:10"; up to midnight "27 Dec, 20:00–24:00" */
export function formatSpan(start: Date, end: Date): string {
  const until = minutes.format(end);
  return `${day.format(start)}, ${minutes.format(start)}–${until === "00:00" ? "24:00" : until}`;
}

/** What stands after "per": 10 → "10 minutes", 60 → "hour", 240 → "4 hours" */
export function formatStep(ofMinutes: number): string {
  if (ofMinutes < 60) return `${ofMinutes} minutes`;
  return ofMinutes === 60 ? "hour" : `${ofMinutes / 60} hours`;
}

const units: [Intl.RelativeTimeFormatUnit, number][] = [
  ["year", 365 * 86_400],
  ["month", 30 * 86_400],
  ["day", 86_400],
  ["hour", 3_600],
  ["minute", 60],
  ["second", 1],
];

/** "4 minutes ago", "in 3 hours"; within 5 seconds "just now" */
export function formatRelative(iso: string, now: Date = new Date()): string {
  const diff = (new Date(iso).getTime() - now.getTime()) / 1_000;
  if (Math.abs(diff) < 5) return "just now";
  const [unit, size] = units.find(([, size]) => Math.abs(diff) >= size)!;
  return relative.format(Math.trunc(diff / size), unit);
}

/** "< 1 ms", "18 ms", "1.2 s" */
export function formatDuration(ms: number): string {
  if (ms < 1) return "< 1 ms";
  if (ms < 999.5) return `${integer.format(ms)} ms`;
  return `${oneDigit.format(ms / 1_000)} s`;
}

/** A figure and its unit, which stands smaller beside it. */
export interface Measure {
  value: string;
  unit?: string;
}

/** 1.4 → "1.4", 128.4 → "128": a digit only where it says something */
export function formatShort(n: number): string {
  return (Math.abs(n) < 99.95 ? oneDigit : integer).format(n);
}

/** 1_912_000 → 1.9 MB */
export function formatBytes(bytes: number): Measure {
  const mb = bytes / 1e6;
  if (mb > 0 && mb < 0.1) return { value: "< 0.1", unit: "MB" };
  return mb < 999.5
    ? { value: formatShort(mb), unit: "MB" }
    : { value: formatShort(mb / 1_000), unit: "GB" };
}

/** How long ago iso was: 19 days, 3 hours, 45 min */
export function formatAge(iso: string, now: Date = new Date()): Measure {
  const passed = (now.getTime() - new Date(iso).getTime()) / 60_000;
  if (passed < 1) return { value: "< 1", unit: "min" };
  if (passed < 60)
    return { value: formatInteger(Math.floor(passed)), unit: "min" };
  const [count, unit] =
    passed < 24 * 60 ? [passed / 60, "hour"] : [passed / (24 * 60), "day"];
  const whole = Math.floor(count);
  return { value: formatInteger(whole), unit: whole === 1 ? unit : `${unit}s` };
}

/** The last class of response times with an upper bound, in ms. */
const longestClass = 5_000;

/** A time class by its upper bound: 20 → "≤ 20 ms", 5001 → "> 5 s", null → "–" */
export function formatTimeClass(ms: number | null): string {
  if (ms === null) return "–";
  return ms > longestClass
    ? `> ${formatDuration(longestClass)}`
    : `≤ ${formatDuration(ms)}`;
}

/** formatTimeClass for a tile: 20 → "≤ 20", "ms" */
export function timeClassMeasure(ms: number | null): Measure {
  const [, value, unit] = /^(.*) (\S+)$/.exec(formatTimeClass(ms)) ?? [];
  return value ? { value, unit } : { value: formatTimeClass(ms) };
}

/** As it starts a line and ends without a full stop: "no list." → "No list" */
export function withoutStop(text: string): string {
  return (text.charAt(0).toUpperCase() + text.slice(1)).replace(/\.$/, "");
}
