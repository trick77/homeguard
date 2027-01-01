import {
  type PointerEvent,
  type ReactNode,
  type RefObject,
  useEffect,
  useRef,
  useState,
} from "react";

import {
  counted,
  deviceLabel,
  formatDay,
  formatDuration,
  formatInteger,
  formatPercent,
  formatShort,
  formatSpan,
  formatStep,
  formatTime,
  formatTimeClass,
} from "./format";
import type { Mark, StatisticsBucket, StepCounts, TimeClassCount } from "./api";
import { usePressOutside } from "./ui";

const fullHeight = 230;
const lowHeight = 160;
const left = 56;
const top = 16;
/** Below the axis, for its labels. */
const underAxis = 34;

/** Half of "18:00" and of "27 Dec", which must not run over the right edge. */
const halfClock = 17;
const halfDay = 20;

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

/** The distance of the grid lines, so that three to five lie up to max. */
function innerStep(max: number): number {
  const widest = max / 3;
  const magnitude = 10 ** Math.floor(Math.log10(widest));
  const factor = [8, 6, 5, 4, 3, 2].find((f) => f * magnitude <= widest);
  // Queries come whole.
  return Math.max(1, (factor ?? 1) * magnitude);
}

const total = <T,>(items: T[], of: (item: T) => number) =>
  items.reduce((sum, item) => sum + of(item), 0);

/** What a chart has one column for. */
interface Step {
  start: string;
}

/** Where the steps stand in a drawing. */
interface Columns {
  steps: Step[];
  /** How long one is. */
  stepMinutes: number;
  /** Of the drawing. */
  width: number;
  /** Where the first one begins. */
  left: number;
  /** The width of one. */
  slot: number;
}

/** Between the parts of a wide bar. */
const partGap = 2;

interface Extent {
  y: number;
  height: number;
}

/** Whether another part of the same bar touches this one. */
interface Neighbours {
  above: boolean;
  below: boolean;
}

/**
 * Where a step's bar stands. With room it takes a share of its slot; below 4 px
 * it fills the slot, on whole pixels, so that neighbours neither leave a seam
 * nor overlap.
 */
function barsIn({ left, slot }: Columns, slimShare: number) {
  const dense = slot < 4;
  /** With room for it a bar's parts stand apart, each rounded. */
  const apart = slot >= 20;
  const share = apart ? 0.62 : slimShare;
  return {
    /** For the group around the bars. */
    rendering: dense ? ("crispEdges" as const) : undefined,
    dense,
    /** How a part is drawn that takes y and height; in a slim bar only the top is rounded. */
    part({ y, height, above, below }: Extent & Neighbours) {
      if (!apart) return { y, height, rx: dense || above ? undefined : 1.5 };
      const drawn = below ? Math.max(3, height - partGap) : height;
      return { y, height: drawn, rx: Math.min(4, drawn / 2) };
    },
    of(index: number) {
      if (!dense)
        return {
          x: left + slot * (index + (1 - share) / 2),
          width: slot * share,
        };
      const x = Math.round(left + slot * index);
      const end = Math.round(left + slot * (index + 1));
      return { x, width: Math.max(1, end - x) };
    },
  };
}

/**
 * The labels below the axis: clock times within a day, else dates, each with a
 * faint line where its day begins.
 */
function TimeAxis({
  columns: { steps, stepMinutes, width, left, slot },
  top,
  bottom,
  dy,
}: {
  columns: Columns;
  top: number;
  bottom: number;
  /** The labels' baseline below the axis. */
  dy: number;
}) {
  const label = (key: string, x: number, text: string) => (
    <text
      key={key}
      x={x}
      y={bottom + dy}
      textAnchor="middle"
      className="fill-muted text-[12px] tabular-nums"
    >
      {text}
    </text>
  );
  if (stepMinutes < 60) {
    const every = width < 600 ? 6 : 3;
    return steps.map(({ start }, index) => {
      const at = new Date(start);
      // The hour's first step.
      return at.getHours() % every === 0 && at.getMinutes() < stepMinutes
        ? label(
            start,
            Math.min(left + slot * (index + 0.5), width - halfClock),
            clock(start),
          )
        : null;
    });
  }
  const daily = stepMinutes === 24 * 60;
  // By the date, not by 00:00: some days begin at another time.
  const days = steps.flatMap(({ start }, index) => {
    const at = new Date(start);
    const begins =
      index === 0
        ? at.getHours() === 0
        : at.getDate() !== new Date(steps[index - 1]!.start).getDate();
    // One bar a day has its date below it, not where it begins.
    return begins
      ? [{ start, x: left + slot * (index + (daily ? 0.5 : 0)) }]
      : [];
  });
  const every = Math.ceil((daySpace * stepMinutes) / (slot * 24 * 60));
  const labelX = (x: number) => Math.min(x, width - halfDay);
  const today = days.length - 1;
  return days
    .filter(
      ({ x }, index) =>
        // Counted from the end, so that today has its label. Moved in from the
        // edge, it may need the place of the one before.
        index === today ||
        ((today - index) % every === 0 &&
          labelX(days[today]!.x) - labelX(x) >= daySpace),
    )
    .map(({ start, x }) => (
      <g key={start}>
        {!daily && (
          <line
            x1={x}
            x2={x}
            y1={top}
            y2={bottom + 5}
            className="stroke-grid-minor"
          />
        )}
        {label(start, labelX(x), dayAndMonth(start))}
      </g>
    ));
}

/** Where the next one begins: the first can be cut, a day have 23 hours. */
function endOf({ steps, stepMinutes }: Columns, index: number): Date {
  const next = steps[index + 1];
  if (next) return new Date(next.start);
  const end = new Date(steps[index]!.start);
  end.setMinutes(end.getMinutes() + stepMinutes);
  return end;
}

/**
 * The frame of a chart with one column per step. The whole column answers the
 * pointer, not only the bar: it is marked, its tooltip stands beside it.
 */
function Plot({
  chart,
  columns,
  height,
  marked: [markTop, markBottom],
  label,
  tipTop,
  tip,
  markAt,
  cells,
  children,
}: {
  /** The element the width is measured of. */
  chart: RefObject<HTMLDivElement | null>;
  columns: Columns;
  height: number;
  /** From where to where the column under the pointer is marked. */
  marked: [top: number, bottom: number];
  /** For screen readers. */
  label: string;
  tipTop: number | ((index: number) => number);
  /** What the tooltip says of a step below its time. */
  tip: (index: number) => ReactNode;
  /** The step whose mark lies at a point: a mark is wider than its step. */
  markAt?: (x: number, y: number) => number | undefined;
  /** For steps that stand in rows too, not in a column each. */
  cells?: {
    /** -1 for none. */
    at: (x: number, y: number) => number;
    of: (index: number) => Extent & { x: number };
  };
  children: ReactNode;
}) {
  const { steps, width, left, slot } = columns;
  // Not above: the pointer must not draw all the bars again.
  const [shown, setShown] = useState<number>();
  // A finger that lifts leaves the tooltip open, until it presses elsewhere.
  usePressOutside(chart, () => setShown(undefined));

  const show = (event: PointerEvent<SVGSVGElement>) => {
    const box = event.currentTarget.getBoundingClientRect();
    const x = ((event.clientX - box.left) * width) / box.width;
    const y = ((event.clientY - box.top) * height) / box.height;
    const index = cells
      ? cells.at(x, y)
      : (markAt?.(x, y) ?? Math.floor((x - left) / slot));
    setShown(index >= 0 && index < steps.length ? index : undefined);
  };

  const step = shown === undefined ? undefined : steps[shown];
  const cell = step && cells?.of(shown!);
  const from = cell?.x ?? left + slot * (shown ?? 0);
  const markWidth = Math.max(slot, 2);
  return (
    <div ref={chart} className="relative min-w-0">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label={label}
        // A finger moves along the steps, the page still scrolls.
        className="block h-auto w-full touch-pan-y"
        onPointerMove={show}
        onPointerDown={show}
        onPointerLeave={(event) => {
          if (event.pointerType !== "touch") setShown(undefined);
        }}
      >
        {children}
        {step && (
          <rect
            data-shown={step.start}
            x={from + (slot - markWidth) / 2}
            y={cell?.y ?? markTop}
            width={markWidth}
            height={cell?.height ?? markBottom - markTop}
            // A small one would go unseen.
            opacity={cell ? 0.5 : slot < 8 ? 0.2 : 0.06}
            className="fill-ink"
          />
        )}
      </svg>
      {step && (
        <div
          className="chart-tip"
          style={{
            top: typeof tipTop === "number" ? tipTop : tipTop(shown!),
            // On the side with more room, and never wider than that.
            ...(from + slot / 2 < width / 2
              ? {
                  left: from + slot + 8,
                  maxWidth: width - from - slot - 8,
                }
              : { right: width - from + 8, maxWidth: from - 8 }),
          }}
        >
          <b>{formatSpan(new Date(step.start), endOf(columns, shown!))}</b>
          {tip(shown!)}
        </div>
      )}
    </div>
  );
}

interface Part {
  value: number;
  fill: string;
  /** Of a part that is not 0, however small. */
  minHeight?: number;
}

interface Bar extends Step {
  /** Stacked, the first at the bottom. */
  parts: Part[];
}

/** One stacked bar per step over a labelled axis. */
function Bars({
  bars,
  stepMinutes,
  label,
  tip,
  height = fullHeight,
}: {
  bars: Bar[];
  stepMinutes: number;
  /** For screen readers. */
  label: string;
  tip: (index: number) => ReactNode;
  height?: number;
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
  const columns = { steps: bars, stepMinutes, width, left, slot };
  const bar = barsIn(columns, 0.72);

  return (
    <Plot
      chart={ref}
      columns={columns}
      height={height}
      marked={[top, bottom]}
      label={label}
      tipTop={6}
      tip={tip}
    >
      {highest > 0 &&
        [1, 2, 3].map((line) => (
          <GridLine
            key={line}
            y={bottom - line * lineStep * scale}
            right={right}
            text={formatInteger(line * lineStep)}
          />
        ))}
      <TimeAxis columns={columns} top={top} bottom={bottom} dy={18} />
      <g shapeRendering={bar.rendering}>
        {bars.map(({ start, parts }, index) =>
          stack(parts, scale, bottom).map((part) => (
            <rect
              key={`${start} ${part.fill}`}
              {...bar.of(index)}
              {...bar.part(part)}
              className={part.fill}
            />
          )),
        )}
      </g>
      <line
        x1={left}
        x2={right}
        y1={bottom}
        y2={bottom}
        className="stroke-axis"
      />
    </Plot>
  );
}

function GridLine({
  y,
  right,
  text,
}: {
  y: number;
  right: number;
  text: string;
}) {
  return (
    <g>
      <line x1={left} x2={right} y1={y} y2={y} className="stroke-grid" />
      <text
        x={left - 8}
        y={y + 4}
        textAnchor="end"
        className="fill-muted text-[12px]"
      >
        {text}
      </text>
    </g>
  );
}

/** Where the parts that are not 0 stand. */
function stack(parts: Part[], scale: number, bottom: number) {
  let y = bottom;
  return parts
    .filter((part) => part.value > 0)
    .map(({ value, fill, minHeight = 0 }, index, { length }) => {
      const height = Math.max(minHeight, value * scale);
      y -= height;
      return { fill, y, height, above: index < length - 1, below: index > 0 };
    });
}

/** "27 Dec", without the year in January as well: the axis has no room. */
const dayAndMonth = (iso: string) => formatDay(iso, new Date(iso));

const clock = (iso: string) => formatTime(iso).slice(0, 5);

/** The middle of the two lanes on top of the day's chart. */
const threatLane = 16;
const signalLane = 42;
/** Half the height of a lane, they touch. */
const halfLane = (signalLane - threatLane) / 2;
/** From a mark's middle to its outer edge: a diamond's corner, a ring's line. */
const threatRadius = 7;
const signalRadius = 6;
/** Between a mark's middle and what stands beside it. */
const besideMark = 13;
/** What a tooltip lists of a step's marks. */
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

/** What the API puts between a name two devices have and what tells them apart. */
const twinSeparator = "\u2002·\u2002";

function nameOf(mark: Mark): string {
  const label = deviceLabel(mark.deviceName, mark.deviceIp);
  const at = label.lastIndexOf(twinSeparator);
  if (at < 0) return shorten(label, 24);
  const end = label.slice(at + twinSeparator.length);
  // An address says more at its end.
  const cut = end.length > 15 ? `…${end.slice(-9)}` : end;
  return shorten(label.slice(0, at), 16) + twinSeparator + cut;
}

/**
 * The day by the step, what was blocked stacked on what was allowed. On top
 * what stood out, in the step it happened.
 */
export function DayChart({
  steps,
  stepMinutes,
  marks,
  startedAt,
}: {
  steps: StepCounts[];
  stepMinutes: number;
  marks: Mark[];
  startedAt: string;
}) {
  const { ref, width } = useWidth(840);

  const narrow = width < 600;
  const height = narrow ? 280 : 320;
  const left = narrow ? 52 : 66;
  // Room for the running step's mark, which is wider than the step.
  const right = width - 8;
  const slot = (right - left) / Math.max(1, steps.length);
  const columns = { steps, stepMinutes, width, left, slot };
  const bar = barsIn(columns, 0.76);
  const middle = (index: number) => left + slot * (index + 0.5);

  /** -1 for a time outside of the chart. */
  const stepOf = (at: string) =>
    steps.findIndex(({ start }) => {
      const since = Date.parse(at) - Date.parse(start);
      return since >= 0 && since < stepMinutes * 60_000;
    });
  const placed = marks
    .map((mark) => ({ ...mark, step: stepOf(mark.at) }))
    .filter(({ step }) => step >= 0);
  const isThreat = (mark: Mark) => mark.kind === "threat";
  const threats = placed.filter(isThreat);
  const signals = placed.filter((mark) => !isThreat(mark));
  // A blocked threat counts, also when no mark tells of it. Not an estimated
  // one: nobody knows that it was in this step.
  const threatSteps = steps.flatMap(({ threatBlocked, estimated }, index) =>
    (threatBlocked > 0 && !estimated) ||
    threats.some(({ step }) => step === index)
      ? [index]
      : [],
  );
  const signalSteps = steps.flatMap((_, index) =>
    signals.some(({ step }) => step === index) ? [index] : [],
  );
  const markAt = (x: number, y: number) => {
    if (y >= signalLane + halfLane) return undefined;
    const nearest = (of: number[], radius: number) => {
      const away = (index: number) => Math.abs(middle(index) - x);
      return of
        .filter((index) => away(index) <= radius)
        .sort((a, b) => away(a) - away(b))[0];
    };
    const threat = nearest(threatSteps, threatRadius);
    const signal = nearest(signalSteps, signalRadius);
    // The pointer's own lane first.
    return y < threatLane + halfLane ? (threat ?? signal) : (signal ?? threat);
  };
  const queries = steps.map(
    (step) => step.allowed + step.blocked + step.threatBlocked,
  );
  const start = stepOf(startedAt);
  // With queries before it, it was only an update.
  const showsStart =
    start > 0 && queries.slice(0, start).every((count) => count === 0);

  const highest = Math.max(0, ...queries);
  const empty = highest === 0;
  // Between the lanes and the bars a line for the start, if it shows.
  const plotTop = showsStart ? 80 : 62;
  const bottom = height - 28;
  // On the longest bar room for a threat drawn higher than it counts.
  const scale = empty ? 0 : (bottom - plotTop - minVisible) / highest;
  const lineStep = empty ? 1 : innerStep(highest);
  const lines = Array.from(
    { length: Math.floor(highest / lineStep) },
    (_, index) => (index + 1) * lineStep,
  );
  const bars = steps.map((step) =>
    stack(
      [
        { value: step.allowed, fill: "fill-other" },
        { value: step.blocked, fill: "fill-s1" },
        {
          value: step.threatBlocked,
          fill: "fill-danger",
          minHeight: minVisible,
        },
      ],
      scale,
      bottom,
    ),
  );
  const barTop = (index: number) =>
    Math.min(bottom, ...bars[index]!.map(({ y }) => y));

  const all = {
    allowed: total(steps, ({ allowed }) => allowed),
    blocked: total(steps, ({ blocked }) => blocked),
    threats: total(steps, ({ threatBlocked }) => threatBlocked),
  };
  const over = `Queries per ${formatStep(stepMinutes)} over the last 24 hours`;
  const label = empty
    ? `${over}: no queries yet`
    : `${over}: ${formatInteger(all.allowed)} allowed, ` +
      `${formatInteger(all.blocked)} blocked, ${counted(all.threats, "threat")} blocked`;

  return (
    <Plot
      chart={ref}
      columns={columns}
      height={height}
      marked={[0, height]}
      label={label}
      // Below the lanes.
      tipTop={58}
      markAt={markAt}
      tip={(index) => (
        <DayTip
          step={steps[index]!}
          // Threats first: the list is cut off.
          marks={[...threats, ...signals].filter(({ step }) => step === index)}
        />
      )}
    >
      {lines.map((value) => (
        <g key={value}>
          <line
            x1={left}
            x2={right}
            y1={bottom - value * scale}
            y2={bottom - value * scale}
            className="stroke-grid-minor"
          />
          <text
            x={left - 10}
            y={bottom - value * scale + 4}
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
            x2={right}
            y1={y}
            y2={y}
            className="stroke-grid-minor"
          />
        </g>
      ))}
      <g shapeRendering={bar.rendering}>
        {steps.map((step, index) =>
          bars[index]!.map((part) => (
            <rect
              key={`${step.start} ${part.fill}`}
              {...bar.of(index)}
              {...bar.part(part)}
              className={part.fill}
            />
          )),
        )}
      </g>
      <TimeAxis columns={columns} top={plotTop} bottom={bottom} dy={17} />
      <line
        x1={left}
        x2={right}
        y1={bottom}
        y2={bottom}
        className="stroke-axis"
      />
      {empty && (
        <text
          x={(left + right) / 2}
          y={(plotTop + bottom) / 2}
          textAnchor="middle"
          className="fill-muted text-[14px]"
        >
          No queries yet
        </text>
      )}
      {/* All stems first: none may cross a mark. */}
      {[
        { of: threatSteps, from: threatLane, stroke: "stroke-danger" },
        { of: signalSteps, from: signalLane, stroke: "stroke-ochre" },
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
          bottom={bottom}
          // Where there is more room.
          before={start > steps.length / 2}
        />
      )}
      {/* Not "None" when there were some, only nobody knows when. */}
      {(threatSteps.length > 0 || all.threats === 0) && (
        <LaneLabel
          marks={threats}
          steps={threatSteps}
          y={threatLane}
          middle={middle}
          from={left}
          to={right}
        />
      )}
      <LaneLabel
        marks={signals}
        steps={signalSteps}
        y={signalLane}
        middle={middle}
        from={left}
        to={right}
      />
      {threatSteps.map((index) => (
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
      {signalSteps.map((index) => (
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
    </Plot>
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
 * Names a lane's latest mark: right of it, or left of the marks too close to it
 * for a name in between. Away where it would cover another one.
 */
function LaneLabel({
  marks,
  steps,
  y,
  middle,
  from,
  to,
}: {
  /** Oldest first. */
  marks: (Mark & { step: number })[];
  /** Those with a mark in this lane, in order, also one nobody is known of. */
  steps: number[];
  y: number;
  middle: (index: number) => number;
  /** The lane's ends. */
  from: number;
  to: number;
}) {
  if (steps.length === 0)
    return <LaneText x={from} y={y} text="None" className="fill-muted" />;
  const mark = marks
    .filter(({ deviceName, deviceIp }) => deviceName || deviceIp)
    .pop();
  if (!mark) return null;
  /** Whether the lane's mark number n stands close to the one before it. */
  const close = (n: number) =>
    n > 0 &&
    n < steps.length &&
    middle(steps[n]!) - middle(steps[n - 1]!) < 2 * besideMark;
  let first = steps.indexOf(mark.step);
  let last = first;
  while (close(first)) first--;
  while (close(last + 1)) last++;
  const before = steps[first - 1];
  const after = steps[last + 1];
  const start = middle(steps[first]!) - besideMark;
  const end = middle(steps[last]!) + besideMark;
  const roomBefore =
    start - (before === undefined ? from : middle(before) + besideMark);
  // Behind a later mark it would name that one.
  const roomAfter =
    steps[last]! > mark.step
      ? 0
      : (after === undefined ? to : middle(after) - besideMark) - end;
  const others = new Set(
    marks
      .filter(({ step }) => step >= steps[first]! && step <= steps[last]!)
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

function DayTip({ step, marks }: { step: StepCounts; marks: Mark[] }) {
  const more = marks.length - marksListed;
  return (
    <>
      <span>{formatInteger(step.allowed)} allowed</span>
      <span>{formatInteger(step.blocked)} blocked</span>
      <span>{counted(step.threatBlocked, "threat")} blocked</span>
      {step.estimated && (
        <span className="text-muted">
          The hour&apos;s count, spread over its steps
        </span>
      )}
      {marks.slice(0, marksListed).map((mark, index) => (
        <span
          key={index}
          className={mark.kind === "threat" ? "text-danger-ink" : "text-ochre"}
        >
          {clock(mark.at)} {nameOf(mark)}: {shorten(mark.text, 80)}
        </span>
      ))}
      {more > 0 && <span>and {formatInteger(more)} more</span>}
    </>
  );
}

interface StatisticsChart {
  /** One per step. */
  buckets: StatisticsBucket[];
  stepMinutes: number;
  /** What they cover: "24 hours". */
  span: string;
}

const over = ({ stepMinutes, span }: StatisticsChart) =>
  `per ${formatStep(stepMinutes)} over the last ${span}`;

/** Stacked as in DayChart, without what stood out: the API has only the latest. */
export function UsageChart(props: StatisticsChart) {
  const { buckets, stepMinutes } = props;
  const allowed = total(buckets, (bucket) => bucket.allowed);
  const blocked = total(buckets, (bucket) => bucket.blocked);
  const threats = total(buckets, (bucket) => bucket.threatBlocked);
  return (
    <Bars
      stepMinutes={stepMinutes}
      label={
        `Queries ${over(props)}: ${formatInteger(allowed)} allowed, ` +
        `${formatInteger(blocked)} blocked, ${counted(threats, "threat")} blocked`
      }
      bars={buckets.map((bucket) => ({
        start: bucket.start,
        parts: [
          { value: bucket.allowed, fill: "fill-other" },
          { value: bucket.blocked, fill: "fill-s1" },
          {
            value: bucket.threatBlocked,
            fill: "fill-danger",
            minHeight: minVisible,
          },
        ],
      }))}
      tip={(index) => <UsageTip bucket={buckets[index]!} />}
    />
  );
}

function UsageTip({ bucket }: { bucket: StatisticsBucket }) {
  const stopped = bucket.blocked + bucket.threatBlocked;
  const all = bucket.allowed + stopped;
  return (
    <>
      <span>{formatInteger(bucket.allowed)} allowed</span>
      <span>{formatInteger(bucket.blocked)} blocked</span>
      <span>{counted(bucket.threatBlocked, "threat")} blocked</span>
      {all > 0 && (
        <span className="text-muted">
          {formatPercent(stopped, all)} blocked in all
        </span>
      )}
    </>
  );
}

/** The height of an hour in the map. */
const hourRow = 11;
/** Enough for its tooltip, which must not hang out at the bottom. */
const mapTipHeight = 110;

/**
 * A column per day, a row per hour of it, the more queries the denser. An hour
 * with a threat is red, however few queries it had.
 */
export function HourMap({
  buckets,
  span,
}: {
  /** One per hour of a day at most. */
  buckets: StatisticsBucket[];
  span: string;
}) {
  const { ref, width } = useWidth(840);
  const right = width - 8;
  const bottom = 24 * hourRow;
  const places = new Map<string, number>();
  const days: Step[] = [];
  const cells = buckets.map(({ start }) => {
    const at = new Date(start);
    const date = at.toDateString();
    if (!places.has(date)) {
      places.set(date, days.length);
      days.push({ start });
    }
    return { day: places.get(date)!, hour: at.getHours() };
  });
  const slot = (right - left) / Math.max(1, days.length);
  const queries = buckets.map(
    (bucket) => bucket.allowed + bucket.blocked + bucket.threatBlocked,
  );
  const most = Math.max(1, ...queries);
  // Not the highest: one burst would dim all the others.
  const busy = queries.filter((count) => count > 0).sort((a, b) => a - b);
  const densest = busy[Math.floor((busy.length - 1) * 0.98)] ?? 1;
  const busiest = buckets[queries.indexOf(most)];
  const extent = (index: number) => ({
    x: left + slot * cells[index]!.day,
    y: cells[index]!.hour * hourRow,
    height: hourRow,
  });
  const columns = { steps: buckets, stepMinutes: 60, width, left, slot };
  return (
    <Plot
      chart={ref}
      columns={columns}
      height={bottom + underAxis}
      marked={[0, bottom]}
      label={
        `Queries by day and hour over the last ${span}` +
        (busiest
          ? `: ${formatInteger(most)} at most, ${dayAndMonth(busiest.start)} ${clock(busiest.start)}`
          : "")
      }
      tipTop={(index) =>
        Math.min(cells[index]!.hour * hourRow, bottom - mapTipHeight)
      }
      tip={(index) => <UsageTip bucket={buckets[index]!} />}
      cells={{
        at: (x, y) => {
          const day = Math.floor((x - left) / slot);
          const hour = Math.floor(y / hourRow);
          return cells.findIndex(
            (cell) => cell.day === day && cell.hour === hour,
          );
        },
        of: extent,
      }}
    >
      {[0, 6, 12, 18].map((hour) => (
        <text
          key={hour}
          x={left - 8}
          y={(hour + 1) * hourRow - 1}
          textAnchor="end"
          className="fill-muted text-[12px] tabular-nums"
        >
          {String(hour).padStart(2, "0")}:00
        </text>
      ))}
      {buckets.map(({ start, threatBlocked }, index) => {
        const { x, y } = extent(index);
        const threat = threatBlocked > 0;
        return (
          <rect
            key={start}
            x={x + 1}
            y={y + 1}
            width={Math.max(1, slot - 2)}
            height={hourRow - 2}
            rx={2}
            opacity={
              threat ? 1 : 0.08 + 0.92 * Math.min(1, queries[index]! / densest)
            }
            className={threat ? "fill-danger" : "fill-s1"}
          />
        );
      })}
      <TimeAxis
        columns={{ ...columns, steps: days, stepMinutes: 24 * 60 }}
        top={0}
        bottom={bottom}
        dy={18}
      />
    </Plot>
  );
}

/** Stacked: answers from the cache, answers from an upstream. */
export function AnswersChart(props: StatisticsChart) {
  const { buckets, stepMinutes } = props;
  const cache = total(buckets, (bucket) => bucket.fromCache);
  const upstream = total(buckets, (bucket) => bucket.fromUpstream);
  return (
    <Bars
      stepMinutes={stepMinutes}
      label={`Answers ${over(props)}: ${formatInteger(cache)} from the cache, ${formatInteger(upstream)} from an upstream`}
      bars={buckets.map((bucket) => ({
        start: bucket.start,
        parts: [
          { value: bucket.fromCache, fill: "fill-s1" },
          { value: bucket.fromUpstream, fill: "fill-other" },
        ],
      }))}
      tip={(index) => {
        const { fromCache, fromUpstream } = buckets[index]!;
        const answers = fromCache + fromUpstream;
        return (
          <>
            <span>{formatInteger(fromCache)} from the cache</span>
            <span>{formatInteger(fromUpstream)} from an upstream</span>
            {answers > 0 && (
              <span className="text-muted">
                {formatPercent(fromCache, answers)} from the cache
              </span>
            )}
          </>
        );
      }}
    />
  );
}

/** The bounds of the response time classes in ms; one more class lies above. */
const classBounds = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1_000, 2_000, 5_000];
const longest = classBounds[classBounds.length - 1]!;
/** What the scale shows below the first class and above the last one. */
const fastestShown = 0.5;
const slowestShown = 10_000;

const lowerOf = (ms: number) =>
  classBounds.filter((bound) => bound < ms).pop() ?? fastestShown;
const upperOf = (ms: number) => (ms > longest ? slowestShown : ms);

/** "10–20 ms", "500 ms–1 s" */
function classSpan(ms: number): string {
  if (ms > longest) return `over ${formatDuration(longest)}`;
  const high = formatDuration(ms);
  if (ms <= classBounds[0]!) return `up to ${high}`;
  const low = formatDuration(lowerOf(ms));
  const unit = / \S+$/.exec(high)![0];
  return `${low.endsWith(unit) ? low.slice(0, -unit.length) : low}–${high}`;
}

/**
 * The class that so many percent of the answers lie within, and which part of
 * the class it takes for that; undefined without an answer.
 */
export function classAt(
  classes: TimeClassCount[],
  percent: number,
): { ms: number; part: number } | undefined {
  const wanted = (total(classes, ({ count }) => count) * percent) / 100;
  let passed = 0;
  for (const { ms, count } of classes) {
    if (count > 0 && passed + count >= wanted)
      return { ms, part: (wanted - passed) / count };
    passed += count;
  }
  return undefined;
}

/**
 * The median, placed in its class as if the answers lay evenly in it. The
 * class above the last bound has no end to place it by: its lower edge.
 */
function medianOf(classes: TimeClassCount[]): number | undefined {
  const found = classAt(classes, 50);
  if (!found) return undefined;
  const low = lowerOf(found.ms);
  if (found.ms > longest) return low;
  return low * (found.ms / low) ** found.part;
}

/**
 * How the upstreams' response times spread: each class shaded by its share of
 * the step's answers, the median a mark on top. The scale is logarithmic.
 */
export function UpstreamTimeChart(props: StatisticsChart) {
  const { buckets, stepMinutes } = props;
  const { ref, width } = useWidth(840);
  const right = width - 8;
  const bottom = fullHeight - underAxis;
  const slot = (right - left) / Math.max(1, buckets.length);
  const columns = { steps: buckets, stepMinutes, width, left, slot };
  const bar = barsIn(columns, 0.72);
  const y = (ms: number) =>
    bottom -
    (Math.log(ms / fastestShown) / Math.log(slowestShown / fastestShown)) *
      (bottom - top);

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
    <Plot
      chart={ref}
      columns={columns}
      height={fullHeight}
      marked={[top, bottom]}
      label={`Median response time of the upstreams ${over(props)}: ${values}`}
      tipTop={6}
      tip={(index) => <TimeTip classes={buckets[index]!.upstreamClasses} />}
    >
      {[1, 10, 100, 1_000, longest].map((ms) => (
        <GridLine
          key={ms}
          y={Math.round(y(ms))}
          right={right}
          text={formatDuration(ms)}
        />
      ))}
      <TimeAxis columns={columns} top={top} bottom={bottom} dy={18} />
      <g shapeRendering={bar.rendering}>
        {buckets.map(({ start, upstreamClasses: classes }, index) => {
          const answers = total(classes, ({ count }) => count);
          return classes.map(({ ms, count }, place) => {
            // On whole pixels: a class has the same edges in every column.
            const from = Math.round(y(upperOf(ms)));
            const until = Math.round(y(lowerOf(ms)));
            return (
              <rect
                key={`${start} ${ms}`}
                {...bar.of(index)}
                {...bar.part({
                  y: from,
                  height: until - from,
                  above: lowerOf(classes[place + 1]?.ms ?? 0) === ms,
                  below: classes[place - 1]?.ms === lowerOf(ms),
                })}
                // Not in proportion: a small share would go unseen.
                opacity={Math.min(1, 0.09 + 0.9 * (count / answers) ** 0.6)}
                className="fill-s1"
              />
            );
          });
        })}
      </g>
      <g shapeRendering={bar.rendering}>
        {buckets.map(({ start, upstreamClasses }, index) => {
          const median = medianOf(upstreamClasses);
          if (median === undefined) return null;
          const at = y(median);
          return (
            <rect
              key={start}
              data-mark="median"
              {...bar.of(index)}
              y={bar.dense ? Math.round(at) - 1 : at - 1.25}
              height={bar.dense ? 2 : 2.5}
              className="fill-ink"
            />
          );
        })}
      </g>
      <line
        x1={left}
        x2={right}
        y1={bottom}
        y2={bottom}
        className="stroke-axis"
      />
    </Plot>
  );
}

/** How many classes a tooltip lists. */
const classesListed = 3;

function TimeTip({ classes }: { classes: TimeClassCount[] }) {
  const median = medianOf(classes);
  const slow = classAt(classes, 95);
  if (median === undefined || !slow)
    return <span>No answer from upstream</span>;
  const answers = total(classes, ({ count }) => count);
  return (
    <>
      <span>
        {classAt(classes, 50)!.ms > longest
          ? `Median over ${formatDuration(longest)}`
          : `Median about ${median < 10 ? `${formatShort(median)} ms` : formatDuration(median)}`}
      </span>
      <span>
        {slow.ms > longest
          ? `Slowest 5% over ${formatDuration(longest)}`
          : `95% within ${formatDuration(slow.ms)}`}
      </span>
      <span>{counted(answers, "answer")} from upstream</span>
      {[...classes]
        .sort((a, b) => b.count - a.count)
        .slice(0, classesListed)
        .map(({ ms, count }) => (
          <span key={ms} className="text-muted">
            {classSpan(ms)}: {formatPercent(count, answers)}
          </span>
        ))}
    </>
  );
}

/** Queries the rate limit dropped. */
export function LimitedChart(props: StatisticsChart) {
  const { buckets, stepMinutes } = props;
  const dropped = total(buckets, (bucket) => bucket.limited);
  return (
    <Bars
      stepMinutes={stepMinutes}
      height={lowHeight}
      label={`Dropped queries ${over(props)}: ${formatInteger(dropped)} dropped`}
      bars={buckets.map((bucket) => ({
        start: bucket.start,
        parts: [
          {
            value: bucket.limited,
            fill: "fill-ochre",
            minHeight: minVisible,
          },
        ],
      }))}
      tip={(index) => (
        <span>{formatInteger(buckets[index]!.limited)} dropped</span>
      )}
    />
  );
}
