import { render, screen } from "@testing-library/react";

import { BarList, StatTile, StatusLine, Tiles, TileSpark } from "./figures";

const points = (container: HTMLElement) =>
  container
    .querySelector("polyline")!
    .getAttribute("points")!
    .split(" ")
    .map((point) => point.split(",").map(Number));

test("a tile names its figure, with a unit and a note", () => {
  render(
    <Tiles label="Engine">
      <StatTile
        label="Cache size"
        to="/settings?tab=dns"
        value="1.9"
        unit="MB"
        about
        spark={[1, 2]}
      >
        2,140 of 10,000 entries
      </StatTile>
      <StatTile label="Threats blocked" value="14" threat wide>
        last 13:26
      </StatTile>
    </Tiles>,
  );
  expect(screen.getByRole("region", { name: "Engine" })).toHaveClass("tiles");
  const cache = screen.getByRole("group", { name: "Cache size" });
  expect(cache).toHaveTextContent(
    "Cache sizeabout 1.9 MB2,140 of 10,000 entries",
  );
  expect(screen.getByRole("link", { name: "Cache size" })).toHaveAttribute(
    "href",
    "/settings?tab=dns",
  );
  // One without a page of its own is no link.
  expect(screen.getAllByRole("link")).toHaveLength(1);
  expect(cache).not.toHaveClass("wide");
  expect(cache.querySelector("svg")).toBeInTheDocument();
  const threats = screen.getByRole("group", { name: "Threats blocked" });
  expect(threats).toHaveClass("wide");
  expect(threats.querySelector("svg")).toBeNull();
  expect(screen.getByText("14")).toHaveClass("text-danger-ink");
});

test("a spark needs two points and ends on the last one", () => {
  const { container, rerender } = render(<TileSpark values={[]} />);
  expect(container).toBeEmptyDOMElement();
  rerender(<TileSpark values={[5]} />);
  expect(container).toBeEmptyDOMElement();
  rerender(<TileSpark values={[0, 10]} />);
  expect(points(container)).toEqual([
    [4, 16],
    [80, 4],
  ]);
  expect(container.querySelector("circle")).toHaveAttribute("cy", "4.0");
  // A flat course is a line through the middle.
  rerender(<TileSpark values={[3, 3]} />);
  expect(points(container).map(([, y]) => y)).toEqual([10, 10]);
});

test("a spark bundles a long course into means, from its end", () => {
  // Groups of four, the first one has two.
  const values = Array<number>(138).fill(0);
  const { container, rerender } = render(
    <TileSpark values={[...values.slice(1), 9]} />,
  );
  const ys = () => points(container).map(([, y]) => y);
  expect(points(container)).toHaveLength(35);
  expect(points(container)[34]).toEqual([80, 4]);
  expect(ys().slice(0, 34)).toEqual(Array(34).fill(16));

  // No value is lost, wherever it lies in its group.
  for (const index of [134, 135, 136, 137]) {
    rerender(
      <TileSpark values={values.map((_, i) => (i === index ? 8 : 0))} />,
    );
    expect(ys()[34]).toBe(4);
  }
  // 8 of two values are a mean of 4, 8 of four one of 2.
  rerender(
    <TileSpark values={values.map((_, i) => (i === 0 || i === 60 ? 8 : 0))} />,
  );
  expect(ys()[0]).toBe(4);
  expect(ys()[15]).toBe(10);
});

test("a status line has its state, its detail and what stands beside", () => {
  const { container } = render(
    <StatusLine
      state="warn"
      title="Detection is limited"
      right={<button>All checks</button>}
    >
      No model is set up
    </StatusLine>,
  );
  expect(container.querySelector(".dot")).toHaveClass("warn");
  expect(container.querySelector("p")).toHaveTextContent(
    /^Detection is limited No model is set up$/,
  );
  expect(screen.getByRole("button")).toBeInTheDocument();
});

test("bars are drawn to the longest one, without empty parts", () => {
  render(
    <BarList
      items={[
        {
          key: 1,
          name: "tv",
          count: 200,
          share: "25%",
          parts: [
            { value: 150, color: "other" },
            { value: 50, color: "blocked" },
          ],
        },
        {
          key: 2,
          name: "nas",
          count: 1_000,
          parts: [
            { value: 1_000, color: "threat" },
            { value: 0, color: "blocked" },
          ],
        },
      ]}
    />,
  );
  const [tv, nas] = screen.getAllByRole("listitem");
  expect(tv).toHaveTextContent("tv 200 25%");
  expect(nas).toHaveTextContent(/^nas 1,000$/);
  const widths = (item: HTMLElement) =>
    [...item.querySelectorAll("i")].map((part) => [
      part.className,
      part.style.width,
    ]);
  expect(widths(tv!)).toEqual([
    ["bg-other", "15%"],
    ["bg-s1", "5%"],
  ]);
  expect(widths(nas!)).toEqual([["bg-danger", "100%"]]);
});
