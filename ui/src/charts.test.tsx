import { act, render, screen } from "@testing-library/react";

import type { HourCounts, StatisticsBucket } from "./api";
import {
  AnswersChart,
  HoursChart,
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

const heights = (container: HTMLElement, fill: string) =>
  [...container.querySelectorAll(`rect.${fill}`)].map((rect) =>
    Number(rect.getAttribute("height")),
  );

test("draws a bar with its numbers for every hour", () => {
  const { container } = render(
    <HoursChart hours={hours(() => ({ allowed: 1_000, adBlocked: 250 }))} />,
  );
  expect(heights(container, "fill-other")).toHaveLength(24);
  expect(heights(container, "fill-s1")).toHaveLength(24);
  expect(heights(container, "fill-danger")).toHaveLength(0);
  expect(container.querySelectorAll("line.stroke-grid")).toHaveLength(3);
  const titles = [...container.querySelectorAll("title")];
  expect(titles).toHaveLength(24);
  expect(titles[9]).toHaveTextContent(
    "09:00: 1,000 allowed, 250 ads blocked, 0 threats blocked",
  );
  expect(
    screen.getByRole("img", {
      name: "Queries per hour over the last 24 hours: 24,000 allowed, 6,000 ads blocked, 0 threats blocked",
    }),
  ).toBeInTheDocument();
  for (const label of ["500", "1,000", "1,500", "00:00", "06:00", "18:00"])
    expect(screen.getByText(label)).toBeInTheDocument();
});

test("one threat among many queries stays visible", () => {
  const { container } = render(
    <HoursChart
      hours={hours((index) => ({
        allowed: 90_000,
        threatBlocked: index === 5 ? 1 : 0,
      }))}
    />,
  );
  const threats = heights(container, "fill-danger");
  expect(threats).toHaveLength(1);
  expect(threats[0]).toBeGreaterThanOrEqual(3);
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
  const { container, unmount } = render(<HoursChart hours={late} />);
  resize(326.4);
  resize(0); // hidden: keeps the last one
  const svg = screen.getByRole("img");
  expect(svg).toHaveAttribute("viewBox", "0 0 326 230");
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

test("without queries only the axis stands", () => {
  const { container } = render(<HoursChart hours={hours()} />);
  const note = screen.getByText("No queries yet");
  expect(note).toHaveAttribute("text-anchor", "middle");
  expect(note).toHaveAttribute("x", "420");
  expect(container.querySelectorAll("line.stroke-axis")).toHaveLength(1);
  expect(container.querySelectorAll("line.stroke-grid")).toHaveLength(0);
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
