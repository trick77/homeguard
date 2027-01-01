import { expect, test } from "vitest";

import { pairUp, typesOf } from "./pairs";

const at = (ms: number, qtype: string, name = "a.example") => ({
  ts: new Date(Date.UTC(2026, 2, 1) - ms).toISOString(),
  qtype,
  name,
});
type Row = ReturnType<typeof at>;
const sameName = (a: Row, b: Row) => a.name === b.name;
const shown = (rows: Row[]) =>
  pairUp(rows, sameName).map(({ all }) => `${all[0]?.name} ${typesOf(all)}`);

test("A and AAAA asked at once are one, A first, other rows between them", () => {
  const rows = [
    at(0, "AAAA"),
    at(5, "HTTPS"),
    at(10, "A", "b.example"),
    at(20, "A"),
    at(30, "AAAA", "b.example"),
  ];
  expect(shown(rows)).toEqual([
    "a.example A, AAAA",
    "a.example HTTPS",
    "b.example A, AAAA",
  ]);
  // It stands where its later one did.
  expect(pairUp(rows, sameName)[0]?.first).toBe(rows[0]);
});

test("each is in one pair only, the nearest", () => {
  expect(shown([at(0, "A"), at(1, "A"), at(2, "AAAA"), at(3, "AAAA")])).toEqual(
    ["a.example A, AAAA", "a.example A, AAAA"],
  );
  expect(shown([at(0, "A"), at(1, "AAAA"), at(2, "AAAA")])).toEqual([
    "a.example A, AAAA",
    "a.example AAAA",
  ]);
});

test.each([
  ["100 ms", 100, 1],
  ["longer", 101, 2],
])("apart by %s", (_, ms, rows) => {
  expect(shown([at(0, "A"), at(ms, "AAAA")])).toHaveLength(rows);
});

test("a slow answer stands above queries that came later", () => {
  // AAAA took 4 s, in which A was asked again.
  const [slow, again, a] = [at(3000, "AAAA"), at(0, "A"), at(3001, "A")];
  expect(pairUp([slow, again, a], sameName).map(({ all }) => all)).toEqual([
    [a, slow],
    [again],
  ]);
  // Another one's slow query was answered between the two.
  expect(
    shown([at(0, "AAAA"), at(5000, "A", "slow.example"), at(1, "A")]),
  ).toEqual(["a.example A, AAAA", "slow.example A"]);
});

test("what differs stays apart", () => {
  expect(shown([at(0, "A"), at(1, "AAAA", "b.example")])).toHaveLength(2);
  expect(shown([at(0, "A"), at(1, "A")])).toHaveLength(2);
  expect(shown([at(0, "HTTPS"), at(1, "A")])).toHaveLength(2);
  expect(shown([])).toEqual([]);
});
