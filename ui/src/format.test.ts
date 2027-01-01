import {
  addressParts,
  counted,
  deviceLabel,
  formatAge,
  formatBytes,
  formatCompact,
  formatDateTime,
  formatDay,
  formatMonth,
  formatDuration,
  formatInteger,
  formatPercent,
  formatRelative,
  formatShort,
  formatSpan,
  formatStep,
  formatTime,
  formatTimeClass,
  formatUntil,
  timeClassMeasure,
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
  expect(counted(1, "threat")).toBe("1 threat");
  expect(counted(0, "threat")).toBe("0 threats");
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

test.each([
  [
    "2a02:26f0:3400:198:aaaa:bbbb:2e6f:b33a",
    ["2a02:26f0:3400:", "198:aaaa:bbbb", ":2e6f:b33a"],
  ],
  ["2001:db8:ac3c:bfbf::6c4d:87", ["2001:db8:ac3c:", "bfbf:", ":6c4d:87"]],
  ["2606:4700::6810:85e5", undefined],
  ["192.168.178.123", undefined],
  ["", undefined],
])("parts of %s", (ip, want) => {
  const parts = addressParts(ip);
  expect(parts).toEqual(want);
  // Nothing is lost: what is copied is the address.
  expect(parts?.join("") ?? ip).toBe(ip);
});

test("month", () => {
  expect(formatMonth("2000-03-01")).toBe("Mar 2000");
  expect(formatMonth("")).toBe("");
  expect(formatMonth("soon")).toBe("");
});

test("a step's span and name", () => {
  const at = (hours: number, minutes = 0) =>
    new Date(2026, 11, 27, hours, minutes);
  expect(formatSpan(at(14), at(14, 10))).toBe("27 Dec, 14:00–14:10");
  expect(formatSpan(at(20), at(24))).toBe("27 Dec, 20:00–24:00");
  expect([10, 60, 240].map(formatStep)).toEqual([
    "10 minutes",
    "hour",
    "4 hours",
  ]);
});

test("time class", () => {
  expect(formatTimeClass(1)).toBe("≤ 1 ms");
  expect(formatTimeClass(20)).toBe("≤ 20 ms");
  expect(formatTimeClass(1_000)).toBe("≤ 1 s");
  expect(formatTimeClass(5_000)).toBe("≤ 5 s");
  expect(formatTimeClass(5_001)).toBe("> 5 s");
  expect(formatTimeClass(null)).toBe("–");
  expect(timeClassMeasure(20)).toEqual({ value: "≤ 20", unit: "ms" });
  expect(timeClassMeasure(5_001)).toEqual({ value: "> 5", unit: "s" });
  expect(timeClassMeasure(null)).toEqual({ value: "–" });
});

test("short numbers keep a digit only where it says something", () => {
  expect(formatShort(7.66)).toBe("7.7");
  expect(formatShort(7)).toBe("7");
  expect(formatShort(99.97)).toBe("100");
  expect(formatShort(1_284.4)).toBe("1,284");
});

test("bytes", () => {
  expect(formatBytes(0)).toEqual({ value: "0", unit: "MB" });
  expect(formatBytes(61_000)).toEqual({ value: "< 0.1", unit: "MB" });
  expect(formatBytes(1_912_000)).toEqual({ value: "1.9", unit: "MB" });
  expect(formatBytes(128_400_000)).toEqual({ value: "128", unit: "MB" });
  expect(formatBytes(999_600_000)).toEqual({ value: "1", unit: "GB" });
  expect(formatBytes(12_400_000_000)).toEqual({ value: "12.4", unit: "GB" });
});

test("age", () => {
  const age = (seconds: number) => {
    const { value, unit } = formatAge(ago(seconds), now);
    return `${value} ${unit}`;
  };
  expect(age(-5)).toBe("< 1 min"); // the server's clock is ahead
  expect(age(45 * 60 + 59)).toBe("45 min");
  expect(age(3_600)).toBe("1 hour");
  expect(age(23.9 * 3_600)).toBe("23 hours");
  expect(age(86_400)).toBe("1 day");
  expect(age(19.5 * 86_400)).toBe("19 days");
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
