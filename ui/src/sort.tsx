import type { ReactNode } from "react";

import { replaceQuery, useQueryParam } from "./router";

export type SortDir = "asc" | "desc";

export interface SortColumn<K extends string> {
  key: K;
  /** The column's title. */
  label: string;
  /** The direction of the first click: text asc, numbers and times desc. */
  first: SortDir;
}

export interface Sort<K extends string> {
  key: K;
  dir: SortDir;
  columns: readonly SortColumn<K>[];
  /** Sorts by key; the current one turns its direction. */
  set(key: K): void;
  flip(): void;
}

/**
 * The order of a table, kept in the address as sort and dir. Only what differs
 * from the standard stands there.
 */
export function useSort<K extends string>(
  columns: readonly SortColumn<K>[],
  fallback: K,
): Sort<K> {
  const sort = useQueryParam("sort");
  const given = useQueryParam("dir");
  const firstOf = (key: K) =>
    columns.find((column) => column.key === key)?.first ?? "asc";
  const key = columns.find((column) => column.key === sort)?.key ?? fallback;
  const dir = given === "asc" || given === "desc" ? given : firstOf(key);

  const write = (key: K, dir: SortDir) =>
    replaceQuery({
      sort: key === fallback ? undefined : key,
      dir: dir === firstOf(key) ? undefined : dir,
    });
  const flip = () => write(key, dir === "asc" ? "desc" : "asc");
  return {
    key,
    dir,
    columns,
    set: (next) => (next === key ? flip() : write(next, firstOf(next))),
    flip,
  };
}

const arrow = (dir: SortDir) => (
  <span className="sort-arrow" aria-hidden="true">
    {dir === "asc" ? "↑" : "↓"}
  </span>
);

/** The head of a column the table can be sorted by. */
export function SortTh<K extends string>({
  sort,
  column,
  className,
  children,
}: {
  sort: Sort<K>;
  column: K;
  className?: string;
  /** The column's label without any. */
  children?: ReactNode;
}) {
  const active = sort.key === column;
  return (
    <th
      className={className}
      aria-sort={
        active ? (sort.dir === "asc" ? "ascending" : "descending") : undefined
      }
    >
      <button
        type="button"
        className="sort-head"
        onClick={() => sort.set(column)}
      >
        {children ?? sort.columns.find(({ key }) => key === column)?.label}
        {active && arrow(sort.dir)}
      </button>
    </th>
  );
}

/** The same choice where the rows are cards and there is no head. */
export function SortBy<K extends string>({ sort }: { sort: Sort<K> }) {
  return (
    <div className="sort-by">
      <span aria-hidden="true">Sort by</span>
      <select
        className="field"
        aria-label="Sort by"
        value={sort.key}
        onChange={(event) => sort.set(event.target.value as K)}
      >
        {sort.columns.map(({ key, label }) => (
          <option key={key} value={key}>
            {label}
          </option>
        ))}
      </select>
      <button
        type="button"
        className="btn"
        aria-label={sort.dir === "asc" ? "Ascending" : "Descending"}
        onClick={sort.flip}
      >
        {arrow(sort.dir)}
      </button>
    </div>
  );
}
