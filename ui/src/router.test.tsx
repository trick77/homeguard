import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";

import {
  Link,
  navigate,
  paths,
  replaceQuery,
  usePath,
  useQueryParam,
} from "./router";

function Probe() {
  return (
    <>
      <output>{usePath()}</output>
      <Link to="/queries?device=3">Queries</Link>
    </>
  );
}

beforeEach(() => {
  vi.stubGlobal("scrollTo", vi.fn());
  window.history.replaceState(null, "", "/");
});
afterEach(() => vi.unstubAllGlobals());

test("a link changes the path and marks itself", () => {
  render(<Probe />);
  const link = screen.getByRole("link", { name: "Queries" });
  expect(link).not.toHaveAttribute("aria-current");
  fireEvent.click(link);
  expect(screen.getByRole("status")).toHaveTextContent("/queries");
  expect(window.location.search).toBe("?device=3");
  expect(link).toHaveAttribute("aria-current", "page");
});

test("a click for a new tab stays the browser's", () => {
  render(<Probe />);
  let prevented: boolean | undefined;
  // After React's listener on the root; jsdom cannot navigate itself.
  const last = (event: Event) => {
    prevented = event.defaultPrevented;
    event.preventDefault();
  };
  window.addEventListener("click", last);
  fireEvent.click(screen.getByRole("link"), { ctrlKey: true });
  window.removeEventListener("click", last);
  expect(prevented).toBe(false);
  expect(window.location.pathname).toBe("/");
});

test("an unknown path is the overview", () => {
  render(<Probe />);
  act(() => navigate("/nowhere"));
  expect(window.location.pathname).toBe("/nowhere");
  expect(screen.getByRole("status")).toHaveTextContent(/^\/$/);
});

test("signals is a path of its own", () => {
  render(<Probe />);
  act(() => navigate("/signals"));
  expect(screen.getByRole("status")).toHaveTextContent("/signals");
});

test("a value of the address is followed, back included", async () => {
  function Range() {
    return <output>{useQueryParam("range") ?? "none"}</output>;
  }
  render(<Range />);
  const range = screen.getByRole("status");
  expect(range).toHaveTextContent("none");
  act(() => navigate("/statistics?range=7d"));
  expect(window.location.pathname).toBe("/statistics");
  expect(range).toHaveTextContent("7d");
  act(() => navigate("/statistics?range=30d"));
  expect(range).toHaveTextContent("30d");
  act(() => window.history.back());
  await waitFor(() => expect(range).toHaveTextContent("7d"));
});

test("profiles is a path of its own, between devices and lists", () => {
  render(<Probe />);
  act(() => navigate("/profiles"));
  expect(screen.getByRole("status")).toHaveTextContent("/profiles");
  const at = paths.indexOf("/profiles");
  expect(paths.slice(at - 1, at + 2)).toEqual([
    "/devices",
    "/profiles",
    "/lists",
  ]);
});

test("a parameter changes in place, the rest of the address stays", () => {
  function SortParam() {
    return <output>{useQueryParam("sort") ?? "none"}</output>;
  }
  window.history.replaceState(null, "", "/devices?id=3&dir=asc");
  render(<SortParam />);
  const { length } = window.history;
  act(() => replaceQuery({ sort: "queries", dir: undefined }));
  expect(window.location.pathname).toBe("/devices");
  expect(window.location.search).toBe("?id=3&sort=queries");
  expect(screen.getByRole("status")).toHaveTextContent("queries");
  act(() => replaceQuery({ sort: undefined }));
  expect(window.location.search).toBe("?id=3");
  expect(screen.getByRole("status")).toHaveTextContent("none");
  expect(window.history).toHaveLength(length);
  expect(window.scrollTo).not.toHaveBeenCalled();
});

test("a parameter that stays as it is notifies nobody", () => {
  window.history.replaceState(null, "", "/devices?sort=queries");
  const notified = vi.fn();
  window.addEventListener("popstate", notified);
  replaceQuery({ sort: "queries", dir: undefined });
  expect(notified).not.toHaveBeenCalled();
  replaceQuery({ sort: "name" });
  expect(notified).toHaveBeenCalledOnce();
  window.removeEventListener("popstate", notified);
});

test("the same path adds no history entry", () => {
  render(<Probe />);
  act(() => navigate("/lists"));
  const { length } = window.history;
  act(() => navigate("/lists"));
  expect(window.history).toHaveLength(length);
});
