import {
  counted,
  deviceLabel,
  formatCompact,
  formatDateTime,
  formatDay,
  formatDuration,
  formatInteger,
  formatPercent,
  formatRelative,
  formatTime,
  formatTimeClass,
  formatUntil,
} from "./format";

// Local time, so the tests hold in every time zone.
const now = new Date(2026, 11, 27, 21, 55, 8);
const ago = (seconds: number) =>
  new Date(now.getTime() - seconds * 1_000).toISOString();

test("numbers", () => {
  expect(formatInteger(48_211)).toBe("48,211");
  expect(formatCompact(1_840_000)).toBe("1.84M");
  expect(formatCompact(12_345)).toBe("12.3K");
  expect(formatCompact(999)).toBe("999");
});

test("counted", () => {
  expect(counted(1, "ad")).toBe("1 ad");
  expect(counted(0, "ad")).toBe("0 ads");
  expect(counted(1_200, "query", "queries")).toBe("1,200 queries");
});

test("device label", () => {
  expect(deviceLabel("tv", "192.0.2.1")).toBe("tv");
  expect(deviceLabel("", "192.0.2.1")).toBe("192.0.2.1");
  expect(deviceLabel("", undefined)).toBe("Unnamed device");
});

test("percent", () => {
  expect(formatPercent(1, 3)).toBe("33.3%");
  expect(formatPercent(0, 0)).toBe("0%");
  expect(formatPercent(37, 312_480)).toBe("< 0.1%");
});

test("date and time", () => {
  expect(formatDateTime(now.toISOString(), now)).toBe("27 Dec 21:55");
  expect(formatTime(now.toISOString())).toBe("21:55:08");
  const older = new Date(2025, 0, 2, 0, 4);
  expect(formatDateTime(older.toISOString(), now)).toBe("2 Jan 2025 00:04");
});

test("day", () => {
  expect(formatDay(now.toISOString(), now)).toBe("27 Dec");
  const older = new Date(2025, 0, 2, 0, 4);
  expect(formatDay(older.toISOString(), now)).toBe("2 Jan 2025");
});

test("time class", () => {
  expect(formatTimeClass(1)).toBe("≤ 1 ms");
  expect(formatTimeClass(20)).toBe("≤ 20 ms");
  expect(formatTimeClass(1_000)).toBe("≤ 1 s");
  expect(formatTimeClass(5_000)).toBe("≤ 5 s");
  expect(formatTimeClass(5_001)).toBe("> 5 s");
  expect(formatTimeClass(null)).toBe("–");
});

test("until", () => {
  expect(formatUntil(ago(-3_600), now)).toBe("22:55");
  expect(formatUntil(ago(-86_400), now)).toBe("28 Dec 21:55");
});

test("relative time", () => {
  expect(formatRelative(ago(2), now)).toBe("just now");
  expect(formatRelative(ago(8), now)).toBe("8 seconds ago");
  expect(formatRelative(ago(4 * 60 + 59), now)).toBe("4 minutes ago");
  expect(formatRelative(ago(86_400), now)).toBe("1 day ago");
  expect(formatRelative(ago(-3 * 3_600), now)).toBe("in 3 hours");
});

test("duration", () => {
  expect(formatDuration(0.4)).toBe("< 1 ms");
  expect(formatDuration(17.6)).toBe("18 ms");
  expect(formatDuration(999.7)).toBe("1 s");
  expect(formatDuration(1_234)).toBe("1.2 s");
});
