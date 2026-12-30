import { type CSSProperties, useEffect, useRef, useState } from "react";

import {
  counted,
  deviceLabel,
  formatDateTime,
  formatDay,
  formatDuration,
  formatInteger,
  formatTime,
  formatTimeClass,
} from "./format";
import type { HourCounts, Mark, Statistics, StatisticsBucket } from "./api";
import { usePressOutside } from "./ui";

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
}: {
  bars: Bar[];
  step: Step;
  /** For screen readers. */
  label: string;
  height?: number;
  /** Of the grid lines. */
  formatValue?: (value: number) => string;
}) {
  const { ref, width } = useWidth(840);
  const right = width - 8;
  const bottom = height - underAxis;
  const highest = Math.max(
    0,
    ...bars.map((bar) => total(bar.parts, (part) => part.value)),
  );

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
        {highest > 0 &&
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

const clock = (iso: string) => formatTime(iso).slice(0, 5);

/** The middle of the two lanes on top of the day's chart. */
const threatLane = 16;
const signalLane = 42;
/** Between a mark's middle and what stands beside it. */
const besideMark = 13;
/** What a tooltip lists of an hour's marks. */
const marksListed = 4;

const shorten = (text: string, length: number) =>
  text.length > length ? `${text.slice(0, length - 1).trimEnd()}…` : text;

/** Rather too wide than too narrow: 12px text is not measured, only guessed. */
const textWidth = (text: string) =>
  [...text].reduce(
    (sum, char) =>
      sum + (char > "\u2e80" ? 13 : /[A-Z@%]/.test(char) ? 9 : 6.6),
    0,
  );

const nameOf = (mark: Mark) =>
  shorten(deviceLabel(mark.deviceName, mark.deviceIp), 24);

/**
 * The day by the hour: allowed upwards, blocked downwards from an axis of its
 * own at the same scale. On top what stood out, in the hour it happened.
 */
export function DayChart({
  hours,
  marks,
  startedAt,
}: {
  hours: HourCounts[];
  marks: Mark[];
  startedAt: string;
}) {
  const { ref, width } = useWidth(840);
  const [shown, setShown] = useState<number>();
  // A finger that lifts leaves the tooltip open, until it presses elsewhere.
  usePressOutside(ref, () => setShown(undefined));

  const narrow = width < 600;
  const height = narrow ? 330 : 390;
  const left = narrow ? 52 : 66;
  const slot = (width - left) / Math.max(1, hours.length);
  const barWidth = Math.min(slot * 0.76, 44);
  const middle = (index: number) => left + slot * (index + 0.5);

  /** -1 for a time outside of the chart. */
  const hourOf = (at: string) => {
    const since = (hour: HourCounts) => Date.parse(at) - Date.parse(hour.hour);
    return hours.findIndex(
      (hour) => since(hour) >= 0 && since(hour) < 3_600_000,
    );
  };
  const placed = marks
    .map((mark) => ({ ...mark, hour: hourOf(mark.at) }))
    .filter(({ hour }) => hour >= 0);
  const isThreat = (mark: Mark) => mark.kind === "threat";
  const threats = placed.filter(isThreat);
  const signals = placed.filter((mark) => !isThreat(mark));
  // A blocked threat counts, also when no mark tells of it.
  const threatHours = hours.flatMap(({ threatBlocked }, index) =>
    threatBlocked > 0 || threats.some(({ hour }) => hour === index)
      ? [index]
      : [],
  );
  const signalHours = hours.flatMap((_, index) =>
    signals.some(({ hour }) => hour === index) ? [index] : [],
  );
  const start = hourOf(startedAt);
  // With queries before it, it was only an update.
  const showsStart =
    start > 0 &&
    hours
      .slice(0, start)
      .every(
        (hour) => hour.allowed + hour.adBlocked + hour.threatBlocked === 0,
      );

  const blocked = (hour: HourCounts) => hour.adBlocked + hour.threatBlocked;
  const up = Math.max(0, ...hours.map(({ allowed }) => allowed));
  const down = Math.max(0, ...hours.map(blocked));
  const empty = up + down === 0;
  // Between the lanes and the bars a line for the start, if it shows.
  const plotTop = showsStart ? 80 : 62;
  const axes = 26; // from one to the other, the hours between them
  // Below the longest bar room for a threat drawn higher than it counts.
  const room = height - plotTop - axes - 8;
  const scale = empty ? 0 : room / (up + down);
  const upper = plotTop + (empty ? room * 0.75 : up * scale);
  const lower = upper + axes;
  const lineStep = gridStep(Math.max(up, down));
  const lines = (highest: number) =>
    empty
      ? []
      : [1, 2, 3].map((n) => n * lineStep).filter((value) => value <= highest);
  const barTop = (index: number) => upper - hours[index]!.allowed * scale;

  const all = {
    allowed: total(hours, ({ allowed }) => allowed),
    ads: total(hours, ({ adBlocked }) => adBlocked),
    threats: total(hours, ({ threatBlocked }) => threatBlocked),
  };
  const label = empty
    ? "Queries per hour over the last 24 hours: no queries yet"
    : `Queries per hour over the last 24 hours: ${formatInteger(all.allowed)} allowed, ` +
      `${counted(all.ads, "ad")} blocked, ${counted(all.threats, "threat")} blocked`;

  return (
    <div ref={ref} className="relative min-w-0">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label={label}
        className="block h-auto w-full"
        onPointerLeave={(event) => {
          if (event.pointerType !== "touch") setShown(undefined);
        }}
      >
        {[
          ...lines(up).map((value) => ({ value, y: upper - value * scale })),
          ...lines(down).map((value) => ({ value, y: lower + value * scale })),
        ].map(({ value, y }) => (
          <g key={y}>
            <line
              x1={left}
              x2={width}
              y1={y}
              y2={y}
              className="stroke-grid-minor"
            />
            <text
              x={left - 10}
              y={y + 4}
              textAnchor="end"
              className="fill-muted text-[12px] tabular-nums"
            >
              {formatInteger(value)}
            </text>
          </g>
        ))}
        {[
          { name: "Threats", y: threatLane },
          { name: "Signals", y: signalLane },
        ].map(({ name, y }) => (
          <g key={name}>
            <text x={0} y={y + 4} className="fill-muted text-[12px]">
              {name}
            </text>
            <line
              x1={left}
              x2={width}
              y1={y}
              y2={y}
              className="stroke-grid-minor"
            />
          </g>
        ))}
        {hours.map((hour, index) => {
          const x = middle(index) - barWidth / 2;
          const adHeight = hour.adBlocked * scale;
          return (
            <g key={hour.hour}>
              {hour.allowed > 0 && (
                <rect
                  x={x}
                  y={barTop(index)}
                  width={barWidth}
                  height={hour.allowed * scale}
                  className="fill-other"
                />
              )}
              {hour.adBlocked > 0 && (
                <rect
                  x={x}
                  y={lower}
                  width={barWidth}
                  height={adHeight}
                  className="fill-s1"
                />
              )}
              {hour.threatBlocked > 0 && (
                <rect
                  x={x}
                  y={lower + adHeight + (hour.adBlocked > 0 ? 2 : 0)}
                  width={barWidth}
                  height={Math.max(minVisible, hour.threatBlocked * scale)}
                  className="fill-danger"
                />
              )}
              {new Date(hour.hour).getHours() % (narrow ? 6 : 3) === 0 && (
                <text
                  x={Math.min(middle(index), width - halfLabel.hour)}
                  y={upper + 17}
                  textAnchor="middle"
                  className="fill-muted text-[12px] tabular-nums"
                >
                  {clock(hour.hour)}
                </text>
              )}
            </g>
          );
        })}
        {[upper, lower].map((y) => (
          <line
            key={y}
            x1={left}
            x2={width}
            y1={y}
            y2={y}
            className="stroke-axis"
          />
        ))}
        {empty && (
          <text
            x={(left + width) / 2}
            y={(plotTop + upper) / 2}
            textAnchor="middle"
            className="fill-muted text-[14px]"
          >
            No queries yet
          </text>
        )}
        {/* All stems first: none may cross a mark. */}
        {[
          { of: threatHours, from: threatLane, stroke: "stroke-danger" },
          { of: signalHours, from: signalLane, stroke: "stroke-ochre" },
        ].map(({ of, from, stroke }) =>
          of.map((index) => (
            <line
              key={`${from} ${index}`}
              x1={middle(index)}
              x2={middle(index)}
              y1={from}
              y2={Math.max(from, barTop(index) - 4)}
              strokeOpacity={0.45}
              className={stroke}
            />
          )),
        )}
        {showsStart && (
          <Start
            at={startedAt}
            x={left + slot * start}
            y={plotTop - 14}
            bottom={upper}
            // Where there is more room.
            before={start > hours.length / 2}
          />
        )}
        <LaneLabel
          marks={threats}
          hours={threatHours}
          y={threatLane}
          middle={middle}
          from={left}
          to={width}
        />
        <LaneLabel
          marks={signals}
          hours={signalHours}
          y={signalLane}
          middle={middle}
          from={left}
          to={width}
        />
        {threatHours.map((index) => (
          <rect
            key={index}
            data-mark="threat"
            x={middle(index) - 5}
            y={threatLane - 5}
            width={10}
            height={10}
            transform={`rotate(45 ${middle(index)} ${threatLane})`}
            className="fill-danger"
          />
        ))}
        {signalHours.map((index) => (
          <circle
            key={index}
            data-mark="signal"
            cx={middle(index)}
            cy={signalLane}
            r={5}
            strokeWidth={2}
            className="fill-bg stroke-ochre"
          />
        ))}
        {/* The whole column answers the pointer, not only the bar. */}
        {hours.map((hour, index) => (
          <rect
            key={hour.hour}
            data-hour={hour.hour}
            x={left + slot * index}
            y={0}
            width={slot}
            height={height}
            className={shown === index ? "fill-ink/5" : "fill-transparent"}
            onPointerEnter={() => setShown(index)}
          />
        ))}
      </svg>
      {shown !== undefined && hours[shown] && (
        <HourTip
          hour={hours[shown]}
          // Threats first: the list is cut off.
          marks={[...threats, ...signals].filter(({ hour }) => hour === shown)}
          style={
            // On the side with more room, and never wider than that.
            shown < hours.length / 2
              ? {
                  left: left + slot * (shown + 1) + 8,
                  maxWidth: width - left - slot * (shown + 1) - 8,
                }
              : {
                  right: width - left - slot * shown + 8,
                  maxWidth: left + slot * shown - 8,
                }
          }
        />
      )}
    </div>
  );
}

/** Where Homeguard started: what lies before may be missing. */
function Start({
  at,
  x,
  y,
  bottom,
  before,
}: {
  at: string;
  x: number;
  y: number;
  bottom: number;
  /** The text stands before the line, not after it. */
  before: boolean;
}) {
  return (
    <g>
      <line
        x1={x}
        x2={x}
        y1={y - 7}
        y2={bottom}
        strokeDasharray="3 4"
        className="stroke-axis"
      />
      <text
        x={before ? x - 10 : x + 10}
        y={y + 4}
        textAnchor={before ? "end" : "start"}
        // Its ground hides the stem of a mark that would run through it.
        strokeWidth={6}
        paintOrder="stroke"
        className="fill-muted stroke-bg text-[12px]"
      >
        Homeguard started at {clock(at)}
      </text>
    </g>
  );
}

/**
 * Names a lane's latest mark: right of it, or left of the marks in the hours
 * next to it. Away where it would cover another one.
 */
function LaneLabel({
  marks,
  hours,
  y,
  middle,
  from,
  to,
}: {
  /** Oldest first. */
  marks: (Mark & { hour: number })[];
  /** Those with a mark in this lane, in order, also one nobody is known of. */
  hours: number[];
  y: number;
  middle: (index: number) => number;
  /** The lane's ends. */
  from: number;
  to: number;
}) {
  if (hours.length === 0)
    return <LaneText x={from} y={y} text="None" className="fill-muted" />;
  const mark = marks
    .filter(({ deviceName, deviceIp }) => deviceName || deviceIp)
    .pop();
  if (!mark) return null;
  let first = mark.hour;
  while (hours.includes(first - 1)) first--;
  let last = mark.hour;
  while (hours.includes(last + 1)) last++;
  const before = hours.filter((hour) => hour < first).pop();
  const after = hours.find((hour) => hour > last);
  const start = middle(first) - besideMark;
  const end = middle(last) + besideMark;
  const roomBefore =
    start - (before === undefined ? from : middle(before) + besideMark);
  // Behind a later mark it would name that one.
  const roomAfter =
    last > mark.hour
      ? 0
      : (after === undefined ? to : middle(after) - besideMark) - end;
  const others = new Set(
    marks
      .filter(({ hour }) => hour >= first && hour <= last)
      .map(({ deviceId }) => deviceId),
  );
  others.delete(mark.deviceId);
  const texts =
    others.size > 0
      ? [`${nameOf(mark)} and ${formatInteger(others.size)} more`]
      : [`${nameOf(mark)}: ${shorten(mark.text, 60)}`, nameOf(mark)];
  for (const text of texts) {
    const needed = textWidth(text);
    if (needed <= roomAfter) return <LaneText x={end} y={y} text={text} />;
    if (needed <= roomBefore)
      return <LaneText x={start} y={y} text={text} end />;
  }
  return null;
}

/** On a ground of its own, so that the lane does not strike it through. */
function LaneText({
  x,
  y,
  text,
  end = false,
  className = "fill-ink-dim",
}: {
  x: number;
  y: number;
  text: string;
  /** x is where it ends. */
  end?: boolean;
  className?: string;
}) {
  return (
    <text
      x={x}
      y={y + 4}
      textAnchor={end ? "end" : "start"}
      strokeWidth={8}
      paintOrder="stroke"
      className={`stroke-bg text-[12px] ${className}`}
    >
      {text}
    </text>
  );
}

function HourTip({
  hour,
  marks,
  style,
}: {
  hour: HourCounts;
  marks: Mark[];
  style: CSSProperties;
}) {
  const more = marks.length - marksListed;
  return (
    <div className="chart-tip" style={style}>
      <b>{formatDateTime(hour.hour)}</b>
      <span>{formatInteger(hour.allowed)} allowed</span>
      <span>{counted(hour.adBlocked, "ad")} blocked</span>
      <span>{counted(hour.threatBlocked, "threat")} blocked</span>
      {marks.slice(0, marksListed).map((mark, index) => (
        <span
          key={index}
          className={mark.kind === "threat" ? "text-danger-ink" : "text-ochre"}
        >
          {clock(mark.at)} {nameOf(mark)}: {shorten(mark.text, 80)}
        </span>
      ))}
      {more > 0 && <span>and {formatInteger(more)} more</span>}
    </div>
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
