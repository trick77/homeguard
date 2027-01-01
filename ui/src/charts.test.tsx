import { act, fireEvent, render, screen } from "@testing-library/react";

import type { Mark, StatisticsBucket, StepCounts } from "./api";
import {
  AnswersChart,
  classAt,
  DayChart,
  HourMap,
  LimitedChart,
  UpstreamTimeChart,
  UsageChart,
} from "./charts";

let resize!: (width: number) => void;
const disconnect = vi.fn();

beforeEach(() => {
  vi.stubGlobal(
    "ResizeObserver",
    class {
      constructor(callback: (entries: unknown[]) => void) {
        resize = (width) => act(() => callback([{ contentRect: { width } }]));
      }
      observe() {}
      disconnect = disconnect;
    },
  );
  // On the page a chart is as wide as it is drawn.
  vi.spyOn(Element.prototype, "getBoundingClientRect").mockImplementation(
    function (this: Element) {
      const [, , width, height] = (this.getAttribute("viewBox") ?? "0 0 0 0")
        .split(" ")
        .map(Number);
      return new DOMRect(0, 0, width, height);
    },
  );
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

/** The number of the step a time of the day lies in. */
const at = (hour: number, minute = 0) => hour * 6 + Math.floor(minute / 10);

const steps = (change: (index: number) => Partial<StepCounts> = () => ({})) =>
  Array.from({ length: 144 }, (_, index): StepCounts => ({
    start: new Date(2026, 11, 27, 0, index * 10).toISOString(),
    allowed: 0,
    blocked: 0,
    threatBlocked: 0,
    cached: 0,
    estimated: false,
    ...change(index),
  }));

/** Of the bars, not of the marks above them. */
const barsOf = (container: HTMLElement, fill: string) => [
  ...container.querySelectorAll(`rect.${fill}:not([data-mark])`),
];
const heights = (container: HTMLElement, fill: string) =>
  barsOf(container, fill).map((rect) => Number(rect.getAttribute("height")));

const mark = (hour: number, change: Partial<Mark> = {}, minute = 26): Mark => ({
  at: new Date(2026, 11, 27, hour, minute).toISOString(),
  kind: "signal",
  deviceId: 1,
  deviceName: "vacuum",
  deviceIp: "192.0.2.7",
  text: "new destination",
  blocked: false,
  ...change,
});

/** On a day Homeguard ran through. */
function day(change: Partial<Parameters<typeof DayChart>[0]> = {}) {
  return (
    <DayChart
      steps={steps(() => ({ allowed: 1_000, blocked: 250 }))}
      stepMinutes={10}
      marks={[]}
      startedAt={new Date(2026, 11, 1).toISOString()}
      {...change}
    />
  );
}

const marked = (container: HTMLElement, kind: "threat" | "signal" | "median") =>
  container.querySelectorAll(`[data-mark=${kind}]`);
const tip = (container: HTMLElement) =>
  container.querySelector<HTMLElement>(".chart-tip");

/** Moves the pointer to the middle of a chart's column, below the lanes. */
function hover(index: number, count = 144, clientY = 150) {
  const svg = screen.getByRole("img");
  const [width, height] = svg
    .getAttribute("viewBox")!
    .split(" ")
    .slice(2)
    .map(Number);
  // The lanes make it higher than the charts of the statistics.
  const isDay =
    height !== 230 && svg.getAttribute("aria-label")!.startsWith("Queries per");
  const left = !isDay ? 56 : width! < 600 ? 52 : 66;
  fireEvent.pointerMove(svg, {
    clientX: left + ((width! - 8 - left) * (index + 0.5)) / count,
    clientY,
  });
}

const top = (container: HTMLElement, fill: string) =>
  Number(barsOf(container, fill)[0]!.getAttribute("y"));

test("stacks blocked on allowed over one axis", () => {
  const { container } = render(day());
  const allowed = heights(container, "fill-other");
  const blocked = heights(container, "fill-s1");
  expect(allowed).toHaveLength(144);
  expect(blocked).toHaveLength(144);
  expect(heights(container, "fill-danger")).toHaveLength(0);
  expect(allowed[0]! / blocked[0]!).toBeCloseTo(4);
  const axes = container.querySelectorAll("line.stroke-axis");
  expect(axes).toHaveLength(1);
  expect(top(container, "fill-other") + allowed[0]!).toBeCloseTo(
    Number(axes[0]!.getAttribute("y1")),
  );
  expect(top(container, "fill-s1") + blocked[0]!).toBeCloseTo(
    top(container, "fill-other"),
  );
  expect(
    screen.getByRole("img", {
      name: "Queries per 10 minutes over the last 24 hours: 144,000 allowed, 36,000 blocked, 0 threats blocked",
    }),
  ).toBeInTheDocument();
  for (const label of ["400", "1,200"])
    expect(screen.getByText(label)).toBeInTheDocument();
  const clocks = () =>
    screen.getAllByText(/^\d\d:\d\d$/).map((label) => label.textContent);
  expect(clocks()).toEqual(
    ["00", "03", "06", "09", "12", "15", "18", "21"].map((h) => `${h}:00`),
  );
  resize(326);
  expect(clocks()).toEqual(["00:00", "06:00", "12:00", "18:00"]);
  expect(screen.getAllByText("None")).toHaveLength(2);
});

test("three to five lines name amounts, however high the bars are", () => {
  const { container, rerender } = render(day());
  const labels = () =>
    [...container.querySelectorAll("text")]
      .filter((text) => text.getAttribute("text-anchor") === "end")
      .map((text) => text.textContent);
  const highest = (allowed: number, blocked = 0) =>
    rerender(
      day({
        steps: steps((index) => (index === 22 ? { allowed, blocked } : {})),
      }),
    );
  highest(6_070, 2_920);
  expect(labels()).toEqual(["2,000", "4,000", "6,000", "8,000"]);
  highest(2);
  expect(labels()).toEqual(["1", "2"]);
  for (const count of [3, 7, 10, 29, 30, 99, 1_000, 3_550, 5_999, 123_456]) {
    highest(count);
    expect(labels().length).toBeGreaterThanOrEqual(3);
    expect(labels().length).toBeLessThanOrEqual(5);
  }
});

test("a lone threat on the highest bar stays clear of the lanes", () => {
  const { container } = render(
    day({
      steps: steps((index) => ({
        allowed: 90_000,
        threatBlocked: index === 5 ? 1 : 0,
      })),
    }),
  );
  expect(top(container, "fill-danger")).toBeGreaterThanOrEqual(62);
  const stem = container.querySelector("line.stroke-danger")!;
  expect(Number(stem.getAttribute("y2"))).toBeLessThan(
    top(container, "fill-danger"),
  );
});

test("one threat among many queries stays visible, and gets its mark", () => {
  const { container } = render(
    day({
      steps: steps((index) => ({
        allowed: 90_000,
        threatBlocked: index === 5 ? 1 : 0,
      })),
    }),
  );
  const threats = heights(container, "fill-danger");
  expect(threats).toHaveLength(1);
  expect(threats[0]).toBeGreaterThanOrEqual(3);
  expect(marked(container, "threat")).toHaveLength(1);
  // Nobody knows whose it was.
  expect(screen.getAllByText("None")).toHaveLength(1);
});

test("a day of blocked queries only is no wall of grid lines", () => {
  const { container } = render(
    day({
      steps: steps((index) => ({
        allowed: index === 3 ? 1 : 0,
        blocked: 9_000,
      })),
    }),
  );
  expect(
    screen.getAllByText(/^\d,000$/, { selector: "text" }).length,
  ).toBeLessThanOrEqual(5);
  const height = Number(
    container.querySelector("svg")!.getAttribute("viewBox")!.split(" ")[3],
  );
  const bar = container.querySelector("rect.fill-s1")!;
  expect(
    Number(bar.getAttribute("y")) + Number(bar.getAttribute("height")),
  ).toBeLessThanOrEqual(height);
});

test("behaviour is a signal in the lanes, never a threat", () => {
  const { container } = render(
    day({
      marks: [
        // Before the first step.
        { ...mark(0), at: new Date(2026, 11, 26, 23, 59).toISOString() },
        mark(4),
        mark(9, { kind: "behaviour", text: "several unusual signals" }),
        mark(12, { kind: "threat", text: "asked for a known threat" }),
      ],
    }),
  );
  expect(marked(container, "signal")).toHaveLength(2);
  for (const ring of marked(container, "signal"))
    expect(ring).toHaveClass("stroke-ochre");
  expect(marked(container, "threat")).toHaveLength(1);
  expect(
    screen.getByText("vacuum: several unusual signals"),
  ).toBeInTheDocument();
  expect(
    screen.getByText("vacuum: asked for a known threat"),
  ).toBeInTheDocument();
  // Only the latest of each lane is named.
  expect(screen.queryByText("vacuum: new destination")).toBeNull();
});

test("a mark stands above the 10 minutes it happened in", () => {
  const { container } = render(
    day({ marks: [mark(9, {}, 20), mark(9, {}, 29), mark(9, {}, 30)] }),
  );
  const rings = [...marked(container, "signal")];
  const bars = barsOf(container, "fill-other");
  expect(rings).toHaveLength(2);
  for (const [n, index] of [at(9, 20), at(9, 30)].entries()) {
    const x = Number(bars[index]!.getAttribute("x"));
    const width = Number(bars[index]!.getAttribute("width"));
    expect(Number(rings[n]!.getAttribute("cx"))).toBeCloseTo(x + width / 2);
  }
});

test("the label goes where there is room, or away", () => {
  const label = () => screen.queryByText(/^vacuum/, { selector: "text" });
  const { rerender } = render(day({ marks: [mark(12)] }));
  expect(label()).toHaveAttribute("text-anchor", "start");
  rerender(day({ marks: [mark(23)] }));
  expect(label()).toHaveAttribute("text-anchor", "end");
  // Three hours to the mark before: the name alone fits.
  rerender(day({ marks: [mark(20), mark(23)] }));
  expect(label()).toHaveTextContent(/^vacuum$/);
  expect(label()).toHaveAttribute("text-anchor", "end");
  // Across the whole lane, no room on either side.
  rerender(day({ marks: Array.from({ length: 24 }, (_, hour) => mark(hour)) }));
  expect(label()).toBeNull();
});

test("the label stands left of the marks close by", () => {
  const { container, rerender } = render(
    // A step without a mark lies in between.
    day({ marks: [mark(23), mark(23, {}, 46)] }),
  );
  const x = (of: Element) => Number(of.getAttribute("x"));
  const label = () => screen.getByText(/^(vacuum|tv)/, { selector: "text" });
  const ring = (index: number) =>
    Number(marked(container, "signal")[index]!.getAttribute("cx"));
  expect(label()).toHaveTextContent("vacuum: new destination");
  expect(label()).toHaveAttribute("text-anchor", "end");
  expect(x(label())).toBeLessThan(ring(0));

  // The steps after it have a threat too, nobody knows whose.
  rerender(
    day({
      steps: steps((index) => ({ threatBlocked: index >= at(10) ? 1 : 0 })),
      marks: [10, 11].map((hour) => mark(hour, { kind: "threat" })),
    }),
  );
  expect(label()).toHaveTextContent("vacuum: new destination");
  expect(label()).toHaveAttribute("text-anchor", "end");
  expect(x(label())).toBeLessThan(x(marked(container, "threat")[0]!));

  // Several devices: the latest one is named, the others are counted.
  const tv = { deviceId: 2, deviceName: "tv" };
  rerender(
    day({
      marks: [
        mark(3),
        mark(22, { deviceId: 3 }, 6),
        mark(22),
        mark(22, tv, 46),
      ],
    }),
  );
  expect(label()).toHaveTextContent(/^tv and 2 more$/);
  // One without a name or an address names nobody.
  const nobody = { deviceId: 4, deviceName: "", deviceIp: "" };
  rerender(day({ marks: [mark(12, tv), mark(12, nobody, 46)] }));
  expect(label()).toHaveTextContent(/^tv and 1 more$/);
  expect(x(label())).toBeLessThan(ring(0));
});

test("a long name that two devices have keeps what tells them apart", () => {
  render(
    day({
      marks: [
        mark(12, {
          deviceName: "kueche-lautsprecher.lan\u2002·\u20023c:1f",
        }),
      ],
    }),
  );
  expect(
    screen.getByText(/^kueche-lautspre…\s·\s3c:1f: new destination$/),
  ).toBeInTheDocument();
});

test("a long device name is cut short", () => {
  const { container } = render(
    day({ marks: [mark(12, { deviceName: "n".repeat(200) })] }),
  );
  const cut = `${"n".repeat(23)}…`;
  expect(screen.getByText(`${cut}: new destination`)).toBeInTheDocument();
  hover(at(12, 26));
  expect(tip(container)).toHaveTextContent(`12:26 ${cut}: new destination`);
});

test("several marks in one step are one, the tooltip lists them", () => {
  const { container } = render(
    day({
      marks: [
        ...Array.from({ length: 6 }, () => mark(9)),
        mark(9, {
          kind: "threat",
          deviceName: "",
          text: "asked for a known threat",
        }),
      ],
    }),
  );
  expect(marked(container, "signal")).toHaveLength(1);
  expect(marked(container, "threat")).toHaveLength(1);
  expect(tip(container)).toBeNull();
  hover(at(9, 26));
  const text = tip(container)!;
  expect(text).toHaveTextContent(
    /^27 Dec, 09:20–09:301,000 allowed250 blocked0 threats blocked/,
  );
  expect(screen.getAllByText("09:26 vacuum: new destination")).toHaveLength(3);
  // First, however many signals there are.
  expect(
    screen.getByText("09:26 192.0.2.7: asked for a known threat"),
  ).toHaveClass("text-danger-ink");
  expect(text).toHaveTextContent(/and 3 more$/);
  hover(at(9, 30));
  expect(tip(container)).toHaveTextContent(/09:30–09:40.*0 threats blocked$/);
  // Up to midnight, which would read as the day's beginning.
  hover(143);
  expect(tip(container)).toHaveTextContent(/^27 Dec, 23:50–24:00/);
});

test("the tooltip goes with the mouse, and stays for a finger", () => {
  const { container } = render(day());
  const svg = screen.getByRole("img");
  const column = () => container.querySelector("[data-shown]");
  hover(3);
  expect(column()).toHaveAttribute("data-shown", steps()[3]!.start);
  fireEvent.pointerOut(svg, { pointerType: "touch" });
  expect(tip(container)).toBeInTheDocument();
  fireEvent.pointerDown(svg, { clientX: 400 });
  expect(tip(container)).toBeInTheDocument();
  fireEvent.pointerDown(document.body);
  expect(tip(container)).toBeNull();
  expect(column()).toBeNull();
  hover(3);
  fireEvent.pointerOut(svg, { pointerType: "mouse" });
  expect(tip(container)).toBeNull();
  hover(3);
  // Over the axis' amounts.
  fireEvent.pointerMove(svg, { clientX: 5 });
  expect(tip(container)).toBeNull();
});

test("a mark answers the pointer as wide as it is drawn", () => {
  const { container } = render(
    day({
      marks: [mark(9, { kind: "threat" }, 20), mark(9, {}, 30), mark(12)],
    }),
  );
  const svg = screen.getByRole("img");
  const shown = () =>
    container.querySelector("[data-shown]")!.getAttribute("data-shown");
  const start = (hour: number, minute: number) =>
    steps()[at(hour, minute)]!.start;
  for (const width of [840, 326]) {
    resize(width);
    const [first, second] = [...marked(container, "signal")].map((ring) =>
      Number(ring.getAttribute("cx")),
    );
    const threat =
      Number(marked(container, "threat")[0]!.getAttribute("x")) + 5;
    for (const move of [fireEvent.pointerMove, fireEvent.pointerDown]) {
      for (const by of [-5.5, 0, 5.5]) {
        move(svg, { clientX: second! + by, clientY: 42 });
        expect(shown()).toBe(start(12, 20));
        // Each lane has its own, also where the other's is as near.
        move(svg, { clientX: threat + by, clientY: 16 });
        expect(shown()).toBe(start(9, 20));
        move(svg, { clientX: first! + by, clientY: 42 });
        expect(shown()).toBe(start(9, 30));
      }
      // Beside it, and below the lanes, the step under the pointer.
      move(svg, { clientX: second! + 7, clientY: 42 });
      expect(shown()).not.toBe(start(12, 20));
      move(svg, { clientX: second! + 5.5, clientY: 60 });
      expect(shown()).not.toBe(start(12, 20));
    }
  }
});

test("the running step's marks are not cut off", () => {
  const { container } = render(
    day({ marks: [mark(23, {}, 55), mark(23, { kind: "threat" }, 55)] }),
  );
  for (const width of [840, 326]) {
    resize(width);
    const ring = marked(container, "signal")[0]!;
    expect(Number(ring.getAttribute("cx")) + 7.1).toBeLessThanOrEqual(width);
    const diamond = marked(container, "threat")[0]!;
    expect(
      Number(diamond.getAttribute("x")) + 5 + 5 * Math.SQRT2,
    ).toBeLessThanOrEqual(width);
    for (const line of container.querySelectorAll(
      "line.stroke-axis, line.stroke-grid-minor",
    ))
      expect(Number(line.getAttribute("x2"))).toBeLessThanOrEqual(width - 8);
  }
});

test("an estimated threat has no mark, its time is not known", () => {
  const spread = steps((index) => ({
    allowed: 10,
    threatBlocked: index === at(10) ? 1 : 0,
    estimated: index < at(11),
  }));
  const { container, rerender } = render(day({ steps: spread }));
  expect(marked(container, "threat")).toHaveLength(0);
  expect(heights(container, "fill-danger")).toHaveLength(1);
  // Of the signals only: there was a threat.
  expect(screen.getAllByText("None")).toHaveLength(1);
  hover(at(10));
  expect(tip(container)).toHaveTextContent(
    /1 threat blockedThe hour's count, spread over its steps$/,
  );
  expect(screen.getByText(/spread over its steps$/)).toHaveClass("text-muted");
  hover(at(11));
  expect(tip(container)).toHaveTextContent(/0 threats blocked$/);

  // The incident's own one stands where it happened.
  rerender(day({ steps: spread, marks: [mark(10, { kind: "threat" }, 52)] }));
  const threats = marked(container, "threat");
  expect(threats).toHaveLength(1);
  const bar = barsOf(container, "fill-other")[at(10, 50)]!;
  expect(Number(threats[0]!.getAttribute("x")) + 5).toBeCloseTo(
    Number(bar.getAttribute("x")) + Number(bar.getAttribute("width")) / 2,
  );
});

test("the tooltip stays inside the chart and has room, at any width", () => {
  const { container } = render(day());
  for (const width of [326, 840]) {
    resize(width);
    for (let index = 0; index < 144; index++) {
      hover(index);
      const style = tip(container)!.style;
      const beside = parseFloat(style.left || style.right);
      const room = parseFloat(style.maxWidth);
      expect(beside).toBeGreaterThanOrEqual(0);
      expect(beside + room).toBeCloseTo(width);
      expect(room).toBeGreaterThan(150);
    }
  }
});

test("says when Homeguard started within the day", () => {
  const started = (hour: number, first = at(hour)) => ({
    startedAt: new Date(2026, 11, 27, hour, 2).toISOString(),
    steps: steps((index) => ({ allowed: index >= first ? 10 : 0 })),
  });
  const { rerender } = render(day(started(14)));
  expect(screen.getByText("Homeguard started at 14:02")).toHaveAttribute(
    "text-anchor",
    "end",
  );
  rerender(day(started(2)));
  expect(screen.getByText("Homeguard started at 02:02")).toHaveAttribute(
    "text-anchor",
    "start",
  );
  rerender(day());
  expect(screen.queryByText(/started at/)).toBeNull();
  // An update: there are queries from before it.
  rerender(day(started(14, at(13, 50))));
  expect(screen.queryByText(/started at/)).toBeNull();
  // Nothing of the chart lies before it.
  rerender(day(started(0)));
  expect(screen.queryByText(/started at/)).toBeNull();
});

test("is drawn for the width it has, down to the running step", () => {
  // The last step is one with a label.
  const late = steps(() => ({ allowed: 10 })).map((step, index) => ({
    ...step,
    start: new Date(2026, 11, 26, 18, 10 + index * 10).toISOString(),
  }));
  const { container, unmount } = render(day({ steps: late }));
  resize(326.4);
  resize(0); // hidden: keeps the last one
  const svg = screen.getByRole("img");
  expect(svg).toHaveAttribute("viewBox", "0 0 326 280");
  const bars = barsOf(container, "fill-other").map((rect) => ({
    x: Number(rect.getAttribute("x")),
    width: Number(rect.getAttribute("width")),
  }));
  expect(bars).toHaveLength(144);
  // No room for gaps: each bar begins where the one before ends.
  for (let i = 1; i < bars.length; i++)
    expect(bars[i]!.x).toBe(bars[i - 1]!.x + bars[i - 1]!.width);
  expect(bars[143]!.x + bars[143]!.width).toBe(326 - 8);
  const label = screen.getByText("18:00");
  expect(Number(label.getAttribute("x"))).toBeLessThanOrEqual(326 - 17);
  unmount();
  expect(disconnect).toHaveBeenCalled();
});

test("without queries only the lanes and the axis stand", () => {
  const { container } = render(day({ steps: steps() }));
  expect(screen.getByText("No queries yet")).toHaveAttribute(
    "text-anchor",
    "middle",
  );
  expect(
    screen.getByRole("img", { name: /24 hours: no queries yet$/ }),
  ).toBeInTheDocument();
  expect(container.querySelectorAll("line.stroke-axis")).toHaveLength(1);
  expect(container.querySelectorAll("line.stroke-grid-minor")).toHaveLength(2);
  expect(container.innerHTML).not.toContain("NaN");
});

const buckets = (
  count: number,
  start: (index: number) => Date,
  change: (index: number) => Partial<StatisticsBucket>,
) =>
  Array.from({ length: count }, (_, index): StatisticsBucket => ({
    start: start(index).toISOString(),
    allowed: 0,
    blocked: 0,
    threatBlocked: 0,
    fromCache: 0,
    fromUpstream: 0,
    upstreamClassMs: null,
    upstreamClasses: [],
    limited: 0,
    ...change(index),
  }));
const tenMinutes = (index: number) => new Date(2026, 11, 27, 0, 10 * index);
// The last one is 27 Dec 15:00.
const hourly = (index: number) => new Date(2026, 11, 20, 16 + index);
// The last one is 31 Dec 00:00, at the right edge.
const fourHours = (index: number) => new Date(2026, 11, 1, 4 * index);

const x = (of: Element) => Number(of.getAttribute("x"));
const dates = () => screen.getAllByText(/^\d+ Dec$/, { selector: "text" });

test("answers stack the cache under the upstream", () => {
  const { container } = render(
    <AnswersChart
      stepMinutes={10}
      span="24 hours"
      buckets={buckets(144, tenMinutes, (index) =>
        index === 0 ? {} : { fromCache: 1_000, fromUpstream: 250 },
      )}
    />,
  );
  expect(
    screen.getByRole("img", {
      name: "Answers per 10 minutes over the last 24 hours: 143,000 from the cache, 35,750 from an upstream",
    }),
  ).toHaveAttribute("viewBox", "0 0 840 230");
  hover(at(14));
  expect(tip(container)).toHaveTextContent(
    /^27 Dec, 14:00–14:101,000 from the cache250 from an upstream80% from the cache$/,
  );
  hover(0);
  expect(tip(container)).toHaveTextContent(
    /^27 Dec, 00:00–00:100 from the cache0 from an upstream$/,
  );
  expect(top(container, "fill-s1") + heights(container, "fill-s1")[0]!).toBe(
    196,
  );
  expect(
    top(container, "fill-other") + heights(container, "fill-other")[0]!,
  ).toBeCloseTo(top(container, "fill-s1"));
});

const number = (of: Element, name: string) => Number(of.getAttribute(name));

test("a bar per day has its parts apart, rounded, and its date below", () => {
  const { container } = render(
    <UsageChart
      stepMinutes={24 * 60}
      span="30 days"
      buckets={buckets(
        31,
        (index) => new Date(2026, 11, 1 + index),
        (index) => ({
          allowed: 800,
          blocked: 200,
          threatBlocked: index === 4 ? 1 : 0,
        }),
      )}
    />,
  );
  expect(
    screen.getByRole("img", {
      name: "Queries per day over the last 30 days: 24,800 allowed, 6,200 blocked, 1 threat blocked",
    }),
  ).toBeInTheDocument();
  const allowed = barsOf(container, "fill-other")[4]!;
  const blocked = barsOf(container, "fill-s1")[4]!;
  const threat = barsOf(container, "fill-danger")[0]!;
  const bottom = (of: Element) => number(of, "y") + number(of, "height");
  expect(bottom(allowed)).toBeCloseTo(196);
  expect(bottom(blocked)).toBeCloseTo(number(allowed, "y") - 2);
  expect(number(allowed, "rx")).toBe(4);
  // One among 1,000 still shows.
  expect(number(threat, "height")).toBeGreaterThanOrEqual(3);
  expect(bottom(threat)).toBeLessThanOrEqual(number(blocked, "y"));
  expect(container.querySelectorAll("line.stroke-grid-minor")).toHaveLength(0);
  const fifth = screen.getByText("5 Dec");
  expect(x(fifth)).toBeCloseTo(x(allowed) + number(allowed, "width") / 2);
  hover(4, 31);
  expect(tip(container)).toHaveTextContent(
    /^5 Dec800 allowed200 blocked1 threat blocked20.1% blocked in all$/,
  );
});

test("only the top of a slim bar is rounded", () => {
  const { container } = render(
    <UsageChart
      stepMinutes={10}
      span="24 hours"
      buckets={buckets(144, tenMinutes, () => ({ allowed: 80, blocked: 20 }))}
    />,
  );
  const allowed = barsOf(container, "fill-other")[0]!;
  const blocked = barsOf(container, "fill-s1")[0]!;
  expect(allowed).not.toHaveAttribute("rx");
  expect(blocked).toHaveAttribute("rx", "1.5");
  expect(number(blocked, "y") + number(blocked, "height")).toBeCloseTo(
    number(allowed, "y"),
  );
});

test("the map has a column per day and a row per hour", () => {
  const { container } = render(
    <HourMap
      span="30 days"
      // From 1 Dec 18:00 to 4 Dec 00:00.
      buckets={buckets(
        55,
        (index) => new Date(2026, 11, 1, 18 + index),
        (index) => ({
          allowed: index === 30 ? 500 : index === 29 ? 50 : 100,
          threatBlocked: index === 7 ? 1 : 0,
        }),
      )}
    />,
  );
  expect(screen.getByRole("img")).toHaveAccessibleName(
    "Queries by day and hour over the last 30 days: 500 at most, 3 Dec 00:00",
  );
  const cells = [...container.querySelectorAll("rect")];
  expect(cells).toHaveLength(55);
  // 2 Dec 00:00 stands at the top of the second column, 18:00 before it below.
  expect(number(cells[6]!, "y")).toBeLessThan(number(cells[0]!, "y"));
  expect(x(cells[6]!)).toBeGreaterThan(x(cells[0]!));
  expect(x(cells[6]!)).toBe(x(cells[29]!));
  expect(number(cells[30]!, "opacity")).toBeGreaterThan(
    number(cells[29]!, "opacity"),
  );
  // Red and dense, however few queries.
  expect(cells[7]).toHaveClass("fill-danger");
  expect(cells[7]).toHaveAttribute("opacity", "1");

  hover(1, 4, 11 + 5);
  expect(tip(container)).toHaveTextContent(
    /^2 Dec, 01:00–02:00100 allowed0 blocked1 threat blocked/,
  );
  // Before the first hour there is nothing.
  hover(0, 4, 5);
  expect(tip(container)).toBeNull();
});

test("a week has a line and a date where each day begins", () => {
  const { container } = render(
    <LimitedChart
      stepMinutes={60}
      span="7 days"
      buckets={buckets(168, hourly, (index) => ({
        limited: index === 3 ? 1 : index === 4 ? 90_000 : 0,
      }))}
    />,
  );
  expect(
    screen.getByRole("img", {
      name: "Dropped queries per hour over the last 7 days: 90,001 dropped",
    }),
  ).toBeInTheDocument();
  const bars = heights(container, "fill-ochre");
  expect(bars).toHaveLength(2);
  // The lone one beside 90,000 still shows.
  expect(bars[0]).toBeGreaterThanOrEqual(3);
  const shown = () => dates().map((label) => parseInt(label.textContent!));
  expect(shown()).toEqual([21, 22, 23, 24, 25, 26, 27]);
  // Its first hour's column begins at the line.
  const lines = container.querySelectorAll("line.stroke-grid-minor");
  expect(lines).toHaveLength(7);
  expect(Number(lines[0]!.getAttribute("x1"))).toBeCloseTo(
    56 + (776 / 168) * 8,
  );
  hover(3, 168);
  expect(tip(container)).toHaveTextContent(/^20 Dec, 19:00–20:001 dropped$/);
  resize(326);
  expect(shown()).toEqual([21, 23, 25, 27]);
});

test("a month has as many dates as fit, the last day's always", () => {
  render(
    <LimitedChart
      stepMinutes={240}
      span="30 days"
      buckets={buckets(181, fourHours, () => ({ limited: 1 }))}
    />,
  );
  for (const width of [280, 326, 358, 400, 480, 840]) {
    resize(width);
    const labels = dates();
    expect(labels.length).toBeGreaterThan(2);
    const last = labels[labels.length - 1]!;
    expect(last).toHaveTextContent("31 Dec");
    expect(x(last)).toBeLessThanOrEqual(width - 20);
    for (let i = 1; i < labels.length; i++)
      expect(x(labels[i]!) - x(labels[i - 1]!)).toBeGreaterThanOrEqual(50);
  }
});

test("a step ends where the next begins, the last one by its length", () => {
  const { container } = render(
    <LimitedChart
      stepMinutes={240}
      span="30 days"
      // The first one is cut: it has two hours.
      buckets={buckets(
        3,
        (index) => new Date(2026, 11, 27, index === 0 ? 10 : 8 + 4 * index),
        () => ({ limited: 1 }),
      )}
    />,
  );
  const spans = [0, 1, 2].map((index) => {
    hover(index, 3);
    return tip(container)!.querySelector("b")!.textContent;
  });
  expect(spans).toEqual([
    "27 Dec, 10:00–12:00",
    "27 Dec, 12:00–16:00",
    "27 Dec, 16:00–20:00",
  ]);
});

test("the upstreams' times spread over their classes, the median on top", () => {
  const spread = [
    { ms: 10, count: 45 },
    { ms: 20, count: 45 },
    { ms: 200, count: 5 },
    { ms: 5_001, count: 5 },
  ];
  const { container, rerender } = render(
    <UpstreamTimeChart
      stepMinutes={10}
      span="24 hours"
      buckets={buckets(144, tenMinutes, (index) =>
        index === 0
          ? {}
          : index === 1
            ? {
                upstreamClassMs: 5_001,
                upstreamClasses: [{ ms: 5_001, count: 1 }],
              }
            : { upstreamClassMs: 20, upstreamClasses: spread },
      )}
    />,
  );
  expect(
    screen.getByRole("img", {
      name: "Median response time of the upstreams per 10 minutes over the last 24 hours: at best ≤ 20 ms, at worst > 5 s",
    }),
  ).toBeInTheDocument();
  for (const line of ["1 ms", "10 ms", "100 ms", "1 s", "5 s"])
    expect(screen.getByText(line)).toBeInTheDocument();
  // Nothing where no upstream answered.
  const medians = marked(container, "median");
  expect(medians).toHaveLength(143);
  const classes = barsOf(container, "fill-s1");
  expect(classes).toHaveLength(1 + 142 * 4);
  expect(x(classes[0]!)).toBeCloseTo(x(medians[0]!));
  expect(x(medians[0]!)).toBeGreaterThan(56 + 776 / 144);

  const [first, second, third] = classes.slice(1);
  const y = (of: Element) => Number(of.getAttribute("y"));
  const opacity = (of: Element) => Number(of.getAttribute("opacity"));
  // Slower is higher, more answers are denser.
  expect(y(second!)).toBeLessThan(y(first!));
  expect(opacity(second!)).toBe(opacity(first!));
  expect(opacity(third!)).toBeLessThan(opacity(first!));
  // Just inside the class of 10 to 20 ms.
  expect(y(medians[1]!)).toBeGreaterThan(y(second!));
  expect(y(medians[1]!)).toBeLessThan(y(first!));

  hover(0);
  expect(tip(container)).toHaveTextContent(
    /^27 Dec, 00:00–00:10No answer from upstream$/,
  );
  hover(1);
  expect(tip(container)).toHaveTextContent(
    /00:20Median over 5 sSlowest 5% over 5 s1 answer from upstreamover 5 s: 100%$/,
  );
  // At the lower edge of its class, on the grid line of 5 s.
  const edge = y(classes[0]!) + Number(classes[0]!.getAttribute("height"));
  expect(Math.abs(y(medians[0]!) + 1.25 - edge)).toBeLessThanOrEqual(0.5);
  hover(2);
  expect(tip(container)).toHaveTextContent(
    /^27 Dec, 00:20–00:30Median about 11 ms95% within 200 ms100 answers from upstream5–10 ms: 45%10–20 ms: 45%100–200 ms: 5%$/,
  );

  rerender(
    <UpstreamTimeChart
      stepMinutes={10}
      span="24 hours"
      buckets={buckets(144, tenMinutes, () => ({
        upstreamClassMs: 1,
        upstreamClasses: [
          { ms: 1, count: 3 },
          { ms: 1_000, count: 1 },
        ],
      }))}
    />,
  );
  expect(
    screen.getByRole("img", { name: /24 hours: ≤ 1 ms$/ }),
  ).toBeInTheDocument();
  expect(tip(container)).toHaveTextContent(
    /Median about 0.8 ms95% within 1 s4 answers from upstreamup to 1 ms: 75%500 ms–1 s: 25%$/,
  );
});

test("a share of the answers lies within a class", () => {
  const classes = [
    { ms: 10, count: 2 },
    { ms: 50, count: 2 },
  ];
  expect(classAt(classes, 50)).toEqual({ ms: 10, part: 1 });
  expect(classAt(classes, 75)).toEqual({ ms: 50, part: 0.5 });
  expect(classAt([], 50)).toBeUndefined();
});
