import { act, fireEvent, render, screen } from "@testing-library/react";

import type { HourCounts, Mark, StatisticsBucket } from "./api";
import {
  AnswersChart,
  DayChart,
  LimitedChart,
  UpstreamTimeChart,
} from "./charts";

afterEach(() => {
  vi.unstubAllGlobals();
});

const hours = (change: (index: number) => Partial<HourCounts> = () => ({})) =>
  Array.from({ length: 24 }, (_, index): HourCounts => ({
    hour: new Date(2026, 11, 27, index).toISOString(),
    allowed: 0,
    adBlocked: 0,
    threatBlocked: 0,
    cached: 0,
    ...change(index),
  }));

/** Of the bars, not of the marks above them. */
const heights = (container: HTMLElement, fill: string) =>
  [...container.querySelectorAll(`rect.${fill}:not([data-mark])`)].map((rect) =>
    Number(rect.getAttribute("height")),
  );

const mark = (hour: number, change: Partial<Mark> = {}): Mark => ({
  at: new Date(2026, 11, 27, hour, 26).toISOString(),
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
      hours={hours(() => ({ allowed: 1_000, adBlocked: 250 }))}
      marks={[]}
      startedAt={new Date(2026, 11, 1).toISOString()}
      {...change}
    />
  );
}

const marked = (container: HTMLElement, kind: "threat" | "signal") =>
  container.querySelectorAll(`[data-mark=${kind}]`);
const hover = (container: HTMLElement, hour: number) =>
  fireEvent.pointerEnter(container.querySelectorAll("[data-hour]")[hour]!);
const tip = (container: HTMLElement) => container.querySelector(".chart-tip");

const top = (container: HTMLElement, fill: string) =>
  Number(
    container.querySelector(`rect.${fill}:not([data-mark])`)!.getAttribute("y"),
  );

test("stacks blocked on allowed over one axis", () => {
  const { container } = render(day());
  const allowed = heights(container, "fill-other");
  const ads = heights(container, "fill-s1");
  expect(allowed).toHaveLength(24);
  expect(ads).toHaveLength(24);
  expect(heights(container, "fill-danger")).toHaveLength(0);
  expect(allowed[0]! / ads[0]!).toBeCloseTo(4);
  const axes = container.querySelectorAll("line.stroke-axis");
  expect(axes).toHaveLength(1);
  expect(top(container, "fill-other") + allowed[0]!).toBeCloseTo(
    Number(axes[0]!.getAttribute("y1")),
  );
  expect(top(container, "fill-s1") + ads[0]!).toBeCloseTo(
    top(container, "fill-other"),
  );
  expect(
    screen.getByRole("img", {
      name: "Queries per hour over the last 24 hours: 24,000 allowed, 6,000 ads blocked, 0 threats blocked",
    }),
  ).toBeInTheDocument();
  for (const label of ["400", "1,200", "00:00", "03:00", "18:00", "21:00"])
    expect(screen.getByText(label)).toBeInTheDocument();
  expect(screen.getAllByText("None")).toHaveLength(2);
});

test("three to five lines name amounts, however high the bars are", () => {
  const { container, rerender } = render(day());
  const labels = () =>
    [...container.querySelectorAll("text")]
      .filter((text) => text.getAttribute("text-anchor") === "end")
      .map((text) => text.textContent);
  const highest = (allowed: number, adBlocked = 0) =>
    rerender(
      day({
        hours: hours((index) => (index === 22 ? { allowed, adBlocked } : {})),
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
      hours: hours((index) => ({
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
      hours: hours((index) => ({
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
      hours: hours((index) => ({
        allowed: index === 3 ? 1 : 0,
        adBlocked: 9_000,
      })),
    }),
  );
  expect(
    screen.getAllByText(/^\d,000$/, { selector: "text" }).length,
  ).toBeLessThanOrEqual(5);
  const height = Number(
    container.querySelector("svg")!.getAttribute("viewBox")!.split(" ")[3],
  );
  const ads = container.querySelector("rect.fill-s1")!;
  expect(
    Number(ads.getAttribute("y")) + Number(ads.getAttribute("height")),
  ).toBeLessThanOrEqual(height);
});

test("behaviour is a signal in the lanes, never a threat", () => {
  const { container } = render(
    day({
      marks: [
        // Before the first hour.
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

test("the label goes where there is room, or away", () => {
  const label = () => screen.queryByText(/^vacuum/, { selector: "text" });
  const { rerender } = render(day({ marks: [mark(12)] }));
  expect(label()).toHaveAttribute("text-anchor", "start");
  rerender(day({ marks: [mark(23)] }));
  expect(label()).toHaveAttribute("text-anchor", "end");
  // Two hours to the mark before: the name alone fits.
  rerender(day({ marks: [mark(20), mark(23)] }));
  expect(label()).toHaveTextContent(/^vacuum$/);
  expect(label()).toHaveAttribute("text-anchor", "end");
  // Across the whole lane, no room on either side.
  rerender(day({ marks: Array.from({ length: 24 }, (_, hour) => mark(hour)) }));
  expect(label()).toBeNull();
});

test("the label stands left of the marks of adjacent hours", () => {
  const { container, rerender } = render(day({ marks: [mark(22), mark(23)] }));
  const x = (of: Element) => Number(of.getAttribute("x"));
  const label = () => screen.getByText(/^(vacuum|tv)/, { selector: "text" });
  const ring = (index: number) =>
    Number(marked(container, "signal")[index]!.getAttribute("cx"));
  expect(label()).toHaveTextContent("vacuum: new destination");
  expect(label()).toHaveAttribute("text-anchor", "end");
  expect(x(label())).toBeLessThan(ring(0));

  // The hours after it have a threat too, nobody knows whose.
  rerender(
    day({
      hours: hours((index) => ({ threatBlocked: index > 9 ? 1 : 0 })),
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
      marks: [mark(3), mark(20, { deviceId: 3 }), mark(21), mark(22, tv)],
    }),
  );
  expect(label()).toHaveTextContent(/^tv and 2 more$/);
  // One without a name or an address names nobody.
  const nobody = { deviceId: 4, deviceName: "", deviceIp: "" };
  rerender(day({ marks: [mark(12, tv), mark(13, nobody)] }));
  expect(label()).toHaveTextContent(/^tv and 1 more$/);
  expect(x(label())).toBeLessThan(ring(0));
});

test("a long device name is cut short", () => {
  const { container } = render(
    day({ marks: [mark(12, { deviceName: "n".repeat(200) })] }),
  );
  const cut = `${"n".repeat(23)}…`;
  expect(screen.getByText(`${cut}: new destination`)).toBeInTheDocument();
  hover(container, 12);
  expect(tip(container)).toHaveTextContent(`12:26 ${cut}: new destination`);
});

test("several marks in one hour are one, the tooltip lists them", () => {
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
  hover(container, 9);
  const text = tip(container)!;
  expect(text).toHaveTextContent(
    /09:001,000 allowed250 ads blocked0 threats blocked/,
  );
  expect(screen.getAllByText("09:26 vacuum: new destination")).toHaveLength(3);
  // First, however many signals there are.
  expect(
    screen.getByText("09:26 192.0.2.7: asked for a known threat"),
  ).toHaveClass("text-danger-ink");
  expect(text).toHaveTextContent(/and 3 more$/);
  hover(container, 10);
  expect(tip(container)).toHaveTextContent(/10:00.*0 threats blocked$/);
});

test("the tooltip goes with the mouse, and stays for a finger", () => {
  const { container } = render(day());
  const svg = screen.getByRole("img");
  hover(container, 3);
  fireEvent.pointerOut(svg, { pointerType: "touch" });
  expect(tip(container)).toBeInTheDocument();
  fireEvent.pointerDown(svg);
  expect(tip(container)).toBeInTheDocument();
  fireEvent.pointerDown(document.body);
  expect(tip(container)).toBeNull();
  hover(container, 3);
  fireEvent.pointerOut(svg, { pointerType: "mouse" });
  expect(tip(container)).toBeNull();
});

test("says when Homeguard started within the day", () => {
  const at = (hour: number, first = hour) => ({
    startedAt: new Date(2026, 11, 27, hour, 2).toISOString(),
    hours: hours((index) => ({ allowed: index >= first ? 10 : 0 })),
  });
  const { rerender } = render(day(at(14)));
  expect(screen.getByText("Homeguard started at 14:02")).toHaveAttribute(
    "text-anchor",
    "end",
  );
  rerender(day(at(2)));
  expect(screen.getByText("Homeguard started at 02:02")).toHaveAttribute(
    "text-anchor",
    "start",
  );
  rerender(day());
  expect(screen.queryByText(/started at/)).toBeNull();
  // An update: there are queries from before it.
  rerender(day(at(14, 13)));
  expect(screen.queryByText(/started at/)).toBeNull();
  // Nothing of the chart lies before it.
  rerender(day(at(0)));
  expect(screen.queryByText(/started at/)).toBeNull();
});

test("is drawn for the width it has, down to the current hour", () => {
  let resize!: (width: number) => void;
  const disconnect = vi.fn();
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
  // The last hour is one with a label.
  const late = hours(() => ({ allowed: 10 })).map((hour, index) => ({
    ...hour,
    hour: new Date(2026, 11, 26, 19 + index).toISOString(),
  }));
  const { container, unmount } = render(day({ hours: late }));
  resize(326.4);
  resize(0); // hidden: keeps the last one
  const svg = screen.getByRole("img");
  expect(svg).toHaveAttribute("viewBox", "0 0 326 280");
  const bars = [...container.querySelectorAll("rect.fill-other")];
  expect(bars).toHaveLength(24);
  const last = bars[23]!;
  const end =
    Number(last.getAttribute("x")) + Number(last.getAttribute("width"));
  expect(end).toBeLessThanOrEqual(326);
  expect(end).toBeGreaterThan(300);
  const label = screen.getByText("18:00");
  expect(Number(label.getAttribute("x"))).toBeLessThanOrEqual(326 - 17);
  unmount();
  expect(disconnect).toHaveBeenCalled();
});

test("without queries only the lanes and the axis stand", () => {
  const { container } = render(day({ hours: hours() }));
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
    fromCache: 0,
    fromUpstream: 0,
    upstreamClassMs: null,
    limited: 0,
    ...change(index),
  }));
const hourly = (index: number) => new Date(2026, 11, 27, index);
const daily = (index: number) => new Date(2026, 11, 1 + index);

const titles = (container: HTMLElement) =>
  [...container.querySelectorAll("title")].map((title) => title.textContent);

test("answers stack the cache under the upstream", () => {
  const { container } = render(
    <AnswersChart
      step="hour"
      span="24 hours"
      buckets={buckets(24, hourly, () => ({
        fromCache: 1_000,
        fromUpstream: 250,
      }))}
    />,
  );
  expect(
    screen.getByRole("img", {
      name: "Answers per hour over the last 24 hours: 24,000 from the cache, 6,000 from an upstream",
    }),
  ).toHaveAttribute("viewBox", "0 0 840 230");
  expect(titles(container)[9]).toMatch(
    /09:00: 1,000 from the cache, 250 from an upstream$/,
  );
  const cache = container.querySelector("rect.fill-s1")!;
  const upstream = container.querySelector("rect.fill-other")!;
  const y = (rect: Element) => Number(rect.getAttribute("y"));
  expect(y(cache) + heights(container, "fill-s1")[0]!).toBeCloseTo(196);
  expect(y(upstream) + heights(container, "fill-other")[0]!).toBeCloseTo(
    y(cache),
  );
});

test("days are labelled by date, as many as fit, today always", () => {
  const { container } = render(
    <LimitedChart
      step="day"
      span="30 days"
      buckets={buckets(31, daily, (index) => ({
        limited: index === 3 ? 1 : index === 4 ? 90_000 : 0,
      }))}
    />,
  );
  expect(
    screen.getByRole("img", {
      name: "Dropped queries per day over the last 30 days: 90,001 dropped",
    }),
  ).toBeInTheDocument();
  expect(titles(container)[3]).toMatch(/^4 Dec( 2026)?: 1 dropped$/);
  const bars = heights(container, "fill-ochre");
  expect(bars).toHaveLength(2);
  // The lone one beside 90,000 still shows.
  expect(bars[0]).toBeGreaterThanOrEqual(3);
  const labels = screen.getAllByText(/^\d+ Dec$/, { selector: "text" });
  expect(labels[labels.length - 1]).toHaveTextContent("31 Dec");
  expect(labels.length).toBeGreaterThan(5);
  const at = labels.map((label) => Number(label.getAttribute("x")));
  for (let i = 1; i < at.length; i++)
    expect(at[i]! - at[i - 1]!).toBeGreaterThan(40);
});

test("on a phone today's label takes the place of the one it would touch", () => {
  let resize!: (width: number) => void;
  vi.stubGlobal(
    "ResizeObserver",
    class {
      constructor(callback: (entries: unknown[]) => void) {
        resize = (width) => act(() => callback([{ contentRect: { width } }]));
      }
      observe() {}
      disconnect() {}
    },
  );
  render(
    <LimitedChart
      step="day"
      span="30 days"
      buckets={buckets(31, daily, () => ({ limited: 1 }))}
    />,
  );
  for (const width of [280, 326, 358, 400, 480]) {
    resize(width);
    const labels = screen.getAllByText(/^\d+ Dec$/, { selector: "text" });
    expect(labels.length).toBeGreaterThan(2);
    expect(labels[labels.length - 1]).toHaveTextContent("31 Dec");
    const at = labels.map((label) => Number(label.getAttribute("x")));
    for (let i = 1; i < at.length; i++)
      expect(at[i]! - at[i - 1]!).toBeGreaterThanOrEqual(50);
  }
});

test("the upstreams' time is drawn by class, a gap where none was asked", () => {
  const { container, rerender } = render(
    <UpstreamTimeChart
      step="hour"
      span="24 hours"
      buckets={buckets(24, hourly, (index) => ({
        upstreamClassMs: index === 0 ? null : index === 1 ? 5_001 : 20,
      }))}
    />,
  );
  expect(
    screen.getByRole("img", {
      name: "Median response time of the upstreams per hour over the last 24 hours: at best ≤ 20 ms, at worst > 5 s",
    }),
  ).toBeInTheDocument();
  expect(heights(container, "fill-s1")).toHaveLength(23);
  expect(titles(container)[0]).toMatch(/00:00: –$/);
  expect(titles(container)[1]).toMatch(/01:00: > 5 s$/);
  expect(screen.getByText("2 s")).toBeInTheDocument();
  rerender(
    <UpstreamTimeChart
      step="hour"
      span="24 hours"
      buckets={buckets(24, hourly, () => ({ upstreamClassMs: 20 }))}
    />,
  );
  expect(
    screen.getByRole("img", { name: /24 hours: ≤ 20 ms$/ }),
  ).toBeInTheDocument();
});
