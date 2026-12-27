import { act, fireEvent, render, screen } from "@testing-library/react";

import { Link, navigate, usePath } from "./router";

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

test("the same path adds no history entry", () => {
  render(<Probe />);
  act(() => navigate("/lists"));
  const { length } = window.history;
  act(() => navigate("/lists"));
  expect(window.history).toHaveLength(length);
});
