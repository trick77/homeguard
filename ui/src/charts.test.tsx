import { act, render, screen } from "@testing-library/react";

import type { HourCounts } from "./api";
import { HoursChart } from "./charts";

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
