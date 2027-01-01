/** What a device asked at once, for IPv4 and for IPv6, or a query alone. */
export interface Asked<T> {
  /** The one listed first: it says when. */
  first: T;
  /** One or two, A before AAAA. */
  all: T[];
}

// At the owner's home 99% of those that had their other one within 5 seconds had it within this.
const atOnce = 100;
// The log is in order of the answers, ts is when a query came: one that took long stands above later ones. None takes
// as long as this, so beyond it there is no other one to find.
const longest = 30_000;

const others: Record<string, string> = { A: "AAAA", AAAA: "A" };

/**
 * Puts A and AAAA of the same name together, which clients ask at once. rows
 * are as the log has them; the two need not be beside each other. alike: nothing
 * else a row says differs, or it would be lost.
 */
export function pairUp<T extends { ts: string; qtype: string }>(
  rows: T[],
  alike: (a: T, b: T) => boolean,
): Asked<T>[] {
  const taken = new Set<T>();
  return rows.flatMap((first, index) => {
    if (taken.has(first)) return [];
    const wanted = others[first.qtype];
    for (let i = index + 1; wanted && i < rows.length; i++) {
      const row = rows[i]!;
      const before = Date.parse(first.ts) - Date.parse(row.ts);
      if (before > longest) break;
      if (
        Math.abs(before) > atOnce ||
        row.qtype !== wanted ||
        taken.has(row) ||
        !alike(first, row)
      )
        continue;
      taken.add(row);
      return [{ first, all: wanted === "A" ? [row, first] : [first, row] }];
    }
    return [{ first, all: [first] }];
  });
}

export const typesOf = (all: { qtype: string }[]) =>
  all.map(({ qtype }) => qtype).join(", ");
