import { fireEvent, render, screen } from "@testing-library/react";

import { SortBy, type SortColumn, SortTh, useSort } from "./sort";

type Key = "name" | "queries" | "seen";

const columns: readonly SortColumn<Key>[] = [
  { key: "name", label: "Name", first: "asc" },
  { key: "queries", label: "Queries", first: "desc" },
  { key: "seen", label: "Last seen", first: "desc" },
];

function Probe() {
  const sort = useSort(columns, "seen");
  return (
    <>
      <output>{`${sort.key} ${sort.dir}`}</output>
      <SortBy sort={sort} />
      <table>
        <thead>
          <tr>
            <SortTh sort={sort} column="name">
              Device
            </SortTh>
            <SortTh sort={sort} column="queries" className="num" />
            <SortTh sort={sort} column="seen" />
          </tr>
        </thead>
      </table>
    </>
  );
}

function show(search = "") {
  window.history.replaceState(null, "", `/devices${search}`);
  render(<Probe />);
}

const order = () => screen.getByRole("status").textContent;
const head = (name: string) => screen.getByRole("columnheader", { name });
const click = (name: string) =>
  fireEvent.click(screen.getByRole("button", { name }));

afterEach(() => window.history.replaceState(null, "", "/"));

test.each([
  ["", "seen desc"],
  ["?sort=queries", "queries desc"],
  ["?sort=name", "name asc"],
  ["?dir=asc", "seen asc"],
  ["?sort=name&dir=desc", "name desc"],
  ["?sort=colour", "seen desc"],
  ["?sort=colour&dir=asc", "seen asc"],
  ["?sort=name&dir=up", "name asc"],
])("the address %j sorts by %s", (search, expected) => {
  show(search);
  expect(order()).toBe(expected);
});

test("a head sorts by its column, a second click turns it", () => {
  show("?id=3&device=7");
  click("Device");
  expect(order()).toBe("name asc");
  expect(window.location.search).toBe("?id=3&device=7&sort=name");
  click("Device");
  expect(order()).toBe("name desc");
  expect(window.location.search).toBe("?id=3&device=7&sort=name&dir=desc");
  click("Queries");
  expect(order()).toBe("queries desc");
  expect(window.location.search).toBe("?id=3&device=7&sort=queries");
});

test("the standard order leaves nothing in the address", () => {
  show("?sort=name&dir=desc&id=3");
  click("Last seen");
  expect(order()).toBe("seen desc");
  expect(window.location.search).toBe("?id=3");
  click("Last seen");
  expect(window.location.search).toBe("?id=3&dir=asc");
  click("Last seen");
  expect(window.location.search).toBe("?id=3");
});

test("only the sorted column's head says so", () => {
  show();
  expect(head("Last seen")).toHaveAttribute("aria-sort", "descending");
  expect(head("Last seen")).toHaveTextContent("Last seen↓");
  expect(head("Device")).not.toHaveAttribute("aria-sort");
  expect(head("Queries")).toHaveClass("num");
  expect(head("Queries")).toHaveTextContent(/^Queries$/);
  click("Device");
  expect(head("Device")).toHaveAttribute("aria-sort", "ascending");
  expect(head("Device")).toHaveTextContent("Device↑");
  expect(head("Last seen")).not.toHaveAttribute("aria-sort");
});

test("the select sorts by a column, the button beside it turns it", () => {
  show("?dir=asc");
  const select = screen.getByRole("combobox", { name: "Sort by" });
  expect(select).toHaveValue("seen");
  expect(
    screen.getAllByRole("option").map((option) => option.textContent),
  ).toEqual(["Name", "Queries", "Last seen"]);
  fireEvent.change(select, { target: { value: "queries" } });
  expect(select).toHaveValue("queries");
  expect(order()).toBe("queries desc");
  expect(screen.getByRole("button", { name: "Descending" })).toHaveTextContent(
    "↓",
  );
  click("Descending");
  expect(order()).toBe("queries asc");
  expect(screen.getByRole("button", { name: "Ascending" })).toHaveTextContent(
    "↑",
  );
  click("Ascending");
  expect(order()).toBe("queries desc");
});
