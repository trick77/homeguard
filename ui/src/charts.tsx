import { useEffect, useRef, useState } from "react";

import {
  counted,
  formatDateTime,
  formatDay,
  formatDuration,
  formatInteger,
  formatTime,
  formatTimeClass,
} from "./format";
import type { HourCounts, Statistics, StatisticsBucket } from "./api";

type Step = Statistics["step"];

const fullHeight = 230;
const lowHeight = 160;
const left = 56;
const top = 16;
/** Below the axis, for its labels. */
const underAxis = 34;

/** Half of "18:00" and of "27 Dec", which must not run over the right edge. */
const halfLabel: Record<Step, number> = { hour: 17, day: 20 };

/** What "27 Dec" needs with the space to the next one. */
const daySpace = 50;

/** Keeps a lone threat visible. */
const minVisible = 4;

/**
 * The width of the element ref is put on. The chart is drawn for it: scaled
 * down to a phone, one drawing for every width would have unreadable labels.
 */
function useWidth(initial: number) {
  const ref = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(initial);
  useEffect(() => {
    if (!ref.current || !("ResizeObserver" in window)) return;
    const observer = new ResizeObserver(([entry]) => {
      const now = Math.floor(entry!.contentRect.width);
      if (now > 0) setWidth(now);
    });
    observer.observe(ref.current);
    return () => observer.disconnect();
  }, []);
  return { ref, width };
}

/** The distance of the grid lines, so that three of them hold max. */
function gridStep(max: number): number {
  const wanted = Math.max(1, max / 3);
  const magnitude = 10 ** Math.floor(Math.log10(wanted));
  const factor = [1, 2, 3, 4, 5, 6, 8, 10].find((f) => f * magnitude >= wanted);
  return (factor ?? 10) * magnitude;
}

const total = <T,>(items: T[], of: (item: T) => number) =>
  items.reduce((sum, item) => sum + of(item), 0);

interface Part {
  value: number;
  fill: string;
  /** Of a part that is not 0, however small. */
  minHeight?: number;
}

interface Bar {
  /** The start of its hour or day. */
  start: string;
  /** Shows on hover. */
  title: string;
  /** Stacked, the first at the bottom. */
  parts: Part[];
}

/** One stacked bar per hour or day over a labelled axis. */
function Bars({
  bars,
  step,
  label,
  height = fullHeight,
  formatValue = formatInteger,
  emptyText,
}: {
  bars: Bar[];
  step: Step;
  /** For screen readers. */
  label: string;
  height?: number;
  /** Of the grid lines. */
  formatValue?: (value: number) => string;
  /** In place of the bars when all of them are 0. */
  emptyText?: string;
}) {
  const { ref, width } = useWidth(840);
  const right = width - 8;
  const bottom = height - underAxis;
  const highest = Math.max(
    0,
    ...bars.map((bar) => total(bar.parts, (part) => part.value)),
  );
  const empty = highest === 0;

  const lineStep = gridStep(highest);
  const scale = (bottom - top) / (3 * lineStep);
  const slot = (right - left) / Math.max(1, bars.length);
  const barWidth = slot * 0.72;

  /** The middle of a label, the last one kept off the right edge. */
  const labelX = (index: number) =>
    Math.min(left + slot * (index + 0.5), width - halfLabel[step]);
  // Counted from the end, so that today has its label.
  const everyDays = Math.ceil(daySpace / slot);
  const today = bars.length - 1;
  const axisLabel = (start: string, index: number): string | undefined => {
    if (step === "day") {
      const due = (today - index) % everyDays === 0;
      // Moved in from the edge, today's may need the place of the one before.
      const free = index === today || labelX(today) - labelX(index) >= daySpace;
      return due && free ? dayAndMonth(start) : undefined;
    }
    return new Date(start).getHours() % 6 === 0
      ? formatTime(start).slice(0, 5)
      : undefined;
  };

  return (
    <div ref={ref} className="min-w-0">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label={label}
        className="block h-auto w-full"
      >
        {!empty &&
          [1, 2, 3].map((line) => {
            const y = bottom - line * lineStep * scale;
            return (
              <g key={line}>
                <line
                  x1={left}
                  x2={right}
                  y1={y}
                  y2={y}
                  className="stroke-grid"
                />
                <text
                  x={left - 8}
                  y={y + 4}
                  textAnchor="end"
                  className="fill-muted text-[12px]"
                >
                  {formatValue(line * lineStep)}
                </text>
              </g>
            );
          })}
        {bars.map((bar, index) => {
          const slotLeft = left + slot * index;
          const text = axisLabel(bar.start, index);
          return (
            <g key={bar.start} data-hour={bar.start}>
              <title>{bar.title}</title>
              {/* The whole column answers the pointer, not only the bar. */}
              <rect
                x={slotLeft}
                y={top}
                width={slot}
                height={bottom - top}
                className="fill-transparent"
              />
              {stack(bar.parts, scale, bottom).map((part) => (
                <rect
                  key={part.fill}
                  x={slotLeft + (slot - barWidth) / 2}
                  y={part.y}
                  width={barWidth}
                  height={part.height}
                  className={part.fill}
                />
              ))}
              {text && (
                <text
                  x={labelX(index)}
                  y={bottom + 18}
                  textAnchor="middle"
                  className="fill-muted text-[12px]"
                >
                  {text}
                </text>
              )}
            </g>
          );
        })}
        <line
          x1={left}
          x2={right}
          y1={bottom}
          y2={bottom}
          className="stroke-axis"
        />
        {empty && emptyText && (
          <text
            x={width / 2}
            y={(top + bottom) / 2}
            textAnchor="middle"
            className="fill-muted text-[14px]"
          >
            {emptyText}
          </text>
        )}
      </svg>
    </div>
  );
}

/** Where the parts that are not 0 stand. */
function stack(parts: Part[], scale: number, bottom: number) {
  let y = bottom;
  return parts
    .filter((part) => part.value > 0)
    .map(({ value, fill, minHeight = 0 }) => {
      const height = Math.max(minHeight, value * scale);
      y -= height;
      return { fill, y, height };
    });
}

/** "27 Dec", without the year in January as well: the axis has no room. */
const dayAndMonth = (iso: string) => formatDay(iso, new Date(iso));

/** One stacked bar per hour: allowed, ads blocked, threats blocked. */
export function HoursChart({ hours }: { hours: HourCounts[] }) {
  const allowed = total(hours, (hour) => hour.allowed);
  const ads = total(hours, (hour) => hour.adBlocked);
  const threats = total(hours, (hour) => hour.threatBlocked);
  const label =
    allowed + ads + threats === 0
      ? "Queries per hour over the last 24 hours: no queries yet"
      : `Queries per hour over the last 24 hours: ${formatInteger(allowed)} allowed, ` +
        `${counted(ads, "ad")} blocked, ${counted(threats, "threat")} blocked`;
  return (
    <Bars
      step="hour"
      label={label}
      emptyText="No queries yet"
      bars={hours.map((hour) => ({
        start: hour.hour,
        title:
          `${formatDateTime(hour.hour)}: ${formatInteger(hour.allowed)} allowed, ` +
          `${counted(hour.adBlocked, "ad")} blocked, ` +
          `${counted(hour.threatBlocked, "threat")} blocked`,
        parts: [
          { value: hour.allowed, fill: "fill-other" },
          { value: hour.adBlocked, fill: "fill-s1" },
          {
            value: hour.threatBlocked,
            fill: "fill-danger",
            minHeight: minVisible,
          },
        ],
      }))}
    />
  );
}

interface StatisticsChart {
  /** One per step. */
  buckets: StatisticsBucket[];
  step: Step;
  /** What they cover: "24 hours". */
  span: string;
}

const over = ({ step, span }: StatisticsChart) =>
  `per ${step} over the last ${span}`;

const startOf = (bucket: StatisticsBucket, step: Step) =>
  step === "day" ? formatDay(bucket.start) : formatDateTime(bucket.start);

/** Stacked: answers from the cache, answers from an upstream. */
export function AnswersChart(props: StatisticsChart) {
  const { buckets, step } = props;
  const text = (fromCache: number, fromUpstream: number) =>
    `${formatInteger(fromCache)} from the cache, ${formatInteger(fromUpstream)} from an upstream`;
  const cache = total(buckets, (bucket) => bucket.fromCache);
  const upstream = total(buckets, (bucket) => bucket.fromUpstream);
  return (
    <Bars
      step={step}
      label={`Answers ${over(props)}: ${text(cache, upstream)}`}
      bars={buckets.map((bucket) => ({
        start: bucket.start,
        title: `${startOf(bucket, step)}: ${text(bucket.fromCache, bucket.fromUpstream)}`,
        parts: [
          { value: bucket.fromCache, fill: "fill-s1" },
          { value: bucket.fromUpstream, fill: "fill-other" },
        ],
      }))}
    />
  );
}

/** The median class of the upstreams' response time. */
export function UpstreamTimeChart(props: StatisticsChart) {
  const { buckets, step } = props;
  const measured = buckets
    .map((bucket) => bucket.upstreamClassMs)
    .filter((ms) => ms !== null);
  const [best, worst] =
    measured.length > 0
      ? [Math.min(...measured), Math.max(...measured)]
      : [null, null];
  const values =
    best === worst
      ? formatTimeClass(best)
      : `at best ${formatTimeClass(best)}, at worst ${formatTimeClass(worst)}`;
  return (
    <Bars
      step={step}
      height={lowHeight}
      label={`Median response time of the upstreams ${over(props)}: ${values}`}
      formatValue={formatDuration}
      bars={buckets.map((bucket) => ({
        start: bucket.start,
        title: `${startOf(bucket, step)}: ${formatTimeClass(bucket.upstreamClassMs)}`,
        parts: [
          {
            value: bucket.upstreamClassMs ?? 0,
            fill: "fill-s1",
            minHeight: minVisible,
          },
        ],
      }))}
    />
  );
}

/** Queries the rate limit dropped. */
export function LimitedChart(props: StatisticsChart) {
  const { buckets, step } = props;
  const dropped = total(buckets, (bucket) => bucket.limited);
  return (
    <Bars
      step={step}
      height={lowHeight}
      label={`Dropped queries ${over(props)}: ${formatInteger(dropped)} dropped`}
      bars={buckets.map((bucket) => ({
        start: bucket.start,
        title: `${startOf(bucket, step)}: ${formatInteger(bucket.limited)} dropped`,
        parts: [
          {
            value: bucket.limited,
            fill: "fill-ochre",
            minHeight: minVisible,
          },
        ],
      }))}
    />
  );
}
