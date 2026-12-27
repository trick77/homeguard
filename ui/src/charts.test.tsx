import { render, screen } from "@testing-library/react";

import type { HourCounts } from "./api";
import { counted, HoursChart } from "./charts";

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

test("counted", () => {
  expect(counted(1, "ad")).toBe("1 ad");
  expect(counted(0, "ad")).toBe("0 ads");
  expect(counted(1_200, "query", "queries")).toBe("1,200 queries");
});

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

test("without queries only the axis stands", () => {
  const { container } = render(<HoursChart hours={hours()} />);
  expect(screen.getByText("No queries yet")).toBeInTheDocument();
  expect(container.querySelectorAll("line.stroke-axis")).toHaveLength(1);
  expect(container.querySelectorAll("line.stroke-grid")).toHaveLength(0);
});
