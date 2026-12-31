import type { ReactNode } from "react";

import { formatInteger, withoutStop } from "./format";
import { Link } from "./router";
import type { State } from "./ui";

/** A row of StatTiles; on a narrower page they wrap. */
export function Tiles({
  label,
  children,
}: {
  /** For screen readers. */
  label: string;
  children: ReactNode;
}) {
  return (
    <section className="tiles" aria-label={label}>
      {children}
    </section>
  );
}

/** One figure with its name above and a note below. */
export function StatTile({
  label,
  value,
  unit,
  about = false,
  threat = false,
  spark = [],
  wide = false,
  to,
  children,
}: {
  label: string;
  /** The page behind the figure, if not this one: the whole tile leads there. */
  to?: string;
  value: string;
  unit?: string;
  /** The figure is an estimate. */
  about?: boolean;
  /** Red, for a threat and nothing else. */
  threat?: boolean;
  /** The course of the figure, oldest first; without one it is left out. */
  spark?: number[];
  /** Left out on a phone. */
  wide?: boolean;
  /** One line: what does not fit is cut off. */
  children: ReactNode;
}) {
  return (
    <div
      className={wide ? "tile wide" : "tile"}
      role="group"
      aria-label={label}
    >
      <div className="tile-label">
        {to ? <Link to={to}>{label}</Link> : label}
      </div>
      <div className="tile-row">
        <div className={threat ? "tile-value text-danger-ink" : "tile-value"}>
          {about && <small>about </small>}
          {value}
          {unit && <small> {unit}</small>}
        </div>
        <TileSpark values={spark} />
      </div>
      <div className="tile-note">{children}</div>
    </div>
  );
}

/**
 * At most 40 points, more would run into a band: each the mean of as many
 * values. Counted from the end, so that only the first can have fewer.
 */
function bundled(values: number[]): number[] {
  const size = Math.ceil(values.length / 40);
  const points: number[] = [];
  for (let end = values.length; end > 0; end -= size) {
    const group = values.slice(Math.max(0, end - size), end);
    points.unshift(group.reduce((sum, value) => sum + value) / group.length);
  }
  return points;
}

/**
 * A tile's small line, a long course bundled into means, its last point marked.
 * One point is no course.
 */
export function TileSpark({ values: all }: { values: number[] }) {
  if (all.length < 2) return null;
  const values = bundled(all);
  const low = Math.min(...values);
  const high = Math.max(...values);
  const x = (index: number) => 4 + (index * 76) / (values.length - 1);
  // A flat line runs through the middle.
  const y = (value: number) =>
    high > low ? 16 - ((value - low) / (high - low)) * 12 : 10;
  return (
    <svg className="tile-spark" viewBox="0 0 84 20" aria-hidden="true">
      <polyline
        points={values
          .map(
            (value, index) => `${x(index).toFixed(1)},${y(value).toFixed(1)}`,
          )
          .join(" ")}
      />
      <circle cx="80" cy={y(values[values.length - 1]!).toFixed(1)} r="4" />
    </svg>
  );
}

/** The state of things in one line. */
export function StatusLine({
  state,
  title,
  right,
  children,
}: {
  state: State;
  /** Without a full stop. */
  title: ReactNode;
  /** At the end of the line. */
  right?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div className="status-line">
      <p>
        <span className={`dot ${state}`} aria-hidden="true" />
        <b>{title}</b>
        {children && <span className="detail"> {children}</span>}
      </p>
      {right}
    </div>
  );
}

/** Every reason why detection is limited, and what the owner can do about it. */
export function LimitedBy({ reasons }: { reasons: string[] }) {
  return (
    <>
      {reasons.map(withoutStop).join(". ")}
      {/* As the server words it. */}
      {reasons.some((reason) => /^no model is set up/i.test(reason)) && (
        <>
          {" "}
          <Link to="/settings?tab=detection">Set up a model</Link>
        </>
      )}
    </>
  );
}

/** What a chart's colours mean, for the end of its section's title line. */
export function Legend({
  items,
}: {
  /** The background's class, and what it stands for. */
  items: [color: string, label: string][];
}) {
  return (
    <ul className="flex flex-wrap gap-x-4 gap-y-1 text-[13px] text-ink-dim">
      {items.map(([color, label]) => (
        <li key={label} className="flex items-center gap-[7px]">
          <span className={`size-[9px] rounded-[2px] ${color}`} aria-hidden />
          {label}
        </li>
      ))}
    </ul>
  );
}

const partColors = {
  other: "bg-other",
  blocked: "bg-s1",
  threat: "bg-danger",
} as const;

export interface BarListItem {
  key: string | number;
  name: ReactNode;
  /** Where the name leads. */
  to?: string;
  count: number;
  /** "22.1%" */
  share?: string;
  /** The bar's, one or two; the longest bar of the list fills the line. */
  parts: { value: number; color: keyof typeof partColors }[];
  /** A button at the end of the line. */
  action?: ReactNode;
}

/** Names with a count, a share and a thin bar. */
export function BarList({ items }: { items: BarListItem[] }) {
  const longest = Math.max(
    1,
    ...items.map(({ parts }) =>
      parts.reduce((sum, { value }) => sum + value, 0),
    ),
  );
  return (
    <ul className="bar-list">
      {items.map(({ key, name, to, count, share, parts, action }) => (
        <li key={key}>
          <div className="line">
            <span className="name">
              {to ? <Link to={to}>{name}</Link> : name}
            </span>{" "}
            <span className="count">{formatInteger(count)}</span>{" "}
            {share !== undefined && <span className="share">{share}</span>}
            {action}
          </div>
          <div className="track" aria-hidden="true">
            {parts
              .filter(({ value }) => value > 0)
              .map(({ value, color }) => (
                <i
                  key={color}
                  className={partColors[color]}
                  style={{ width: `${(value / longest) * 100}%` }}
                />
              ))}
          </div>
        </li>
      ))}
    </ul>
  );
}
