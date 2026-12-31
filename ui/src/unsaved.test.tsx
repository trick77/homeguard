import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { useState } from "react";

import { Link, navigate, usePath, useQueryParam } from "./router";
import { askToLeave, useUnsaved } from "./unsaved";
import { UnsavedDialog } from "./UnsavedDialog";

function Form() {
  const [text, setText] = useState("");
  useUnsaved(text !== "", "Cache");
  return (
    <input
      aria-label="Field"
      value={text}
      onChange={(event) => setText(event.target.value)}
    />
  );
}

/** A form on /settings, as the pages have them. */
function Pages() {
  const path = usePath();
  const tab = useQueryParam("tab");
  const profile = useQueryParam("profile");
  return (
    <>
      <output>{[path, tab, profile].filter(Boolean).join(" ")}</output>
      <Link to="/lists">Lists</Link>
      {(path === "/settings" || path === "/profiles") && <Form key={profile} />}
      <UnsavedDialog />
    </>
  );
}

const field = () => screen.getByLabelText("Field");
const type = (value: string) =>
  fireEvent.change(field(), { target: { value } });
const press = (name: string) =>
  fireEvent.click(screen.getByRole("button", { name }));
const dialog = () => screen.queryByRole("dialog");
const page = () => screen.getByRole("status");
const here = () => window.location.pathname + window.location.search;

/** /lists, /settings (where it starts), /queries */
async function start() {
  render(<Pages />);
  act(() => navigate("/lists"));
  act(() => navigate("/settings"));
  act(() => navigate("/queries"));
  act(() => window.history.back());
  await waitFor(() => expect(page()).toHaveTextContent("/settings"));
}

beforeEach(() => {
  vi.stubGlobal("scrollTo", vi.fn());
  act(() => navigate("/"));
});
afterEach(() => vi.unstubAllGlobals());

test("a link asks before what is typed is lost", async () => {
  await start();
  type("5");
  fireEvent.click(screen.getByRole("link"));
  expect(dialog()).toHaveAccessibleName("Leave without saving?");
  expect(dialog()).toHaveTextContent("Not saved yet: Cache.");
  expect(here()).toBe("/settings");
  press("Stay");
  expect(dialog()).not.toBeInTheDocument();
  expect(page()).toHaveTextContent("/settings");
  expect(field()).toHaveValue("5");

  fireEvent.click(screen.getByRole("link"));
  // What Escape sends.
  fireEvent(dialog()!, new Event("cancel"));
  expect(dialog()).not.toBeInTheDocument();
  expect(here()).toBe("/settings");

  fireEvent.click(screen.getByRole("link"));
  press("Discard changes");
  expect(dialog()).not.toBeInTheDocument();
  expect(here()).toBe("/lists");
  expect(page()).toHaveTextContent("/lists");
});

test("nothing is asked without a change, or once it is taken back", async () => {
  await start();
  type("5");
  type("");
  fireEvent.click(screen.getByRole("link"));
  expect(dialog()).not.toBeInTheDocument();
  expect(here()).toBe("/lists");
});

test.each([
  ["back", "/lists"],
  ["forward", "/queries"],
] as const)("%s asks too, and the page stays until then", async (way, to) => {
  await start();
  type("5");
  const { length } = window.history;
  for (const answer of ["Stay", "Discard changes"]) {
    act(() => window.history[way]());
    expect(await screen.findByRole("dialog")).toBeInTheDocument();
    // The step was undone, what shows never changed.
    await waitFor(() => expect(here()).toBe("/settings"));
    expect(page()).toHaveTextContent("/settings");
    expect(field()).toHaveValue("5");
    press(answer);
    expect(dialog()).not.toBeInTheDocument();
  }
  await waitFor(() => expect(page()).toHaveTextContent(to));
  expect(here()).toBe(to);
  expect(window.history).toHaveLength(length);
  expect(dialog()).not.toBeInTheDocument();

  // And the way back is free, there is nothing to lose any more.
  act(() => window.history[way === "back" ? "forward" : "back"]());
  await waitFor(() => expect(page()).toHaveTextContent("/settings"));
  expect(dialog()).not.toBeInTheDocument();
});

test("two quick steps back end where they began", async () => {
  await start();
  type("5");
  act(() => {
    window.history.back();
    window.history.back();
  });
  expect(await screen.findByRole("dialog")).toBeInTheDocument();
  await waitFor(() => expect(here()).toBe("/settings"));
  press("Stay");
  // A step more would show by now: jsdom takes each in a task of its own.
  await act(async () => {
    for (let i = 0; i < 10; i++) await new Promise((done) => setTimeout(done));
  });
  expect(here()).toBe("/settings");
  expect(page()).toHaveTextContent("/settings");
  expect(field()).toHaveValue("5");
});

test("a tab keeps what is typed, another profile does not", async () => {
  await start();
  type("5");
  act(() => navigate("/settings?tab=system"));
  expect(page()).toHaveTextContent("/settings system");
  act(() => window.history.back());
  await waitFor(() => expect(page()).toHaveTextContent(/^\/settings$/));
  expect(dialog()).not.toBeInTheDocument();
  expect(field()).toHaveValue("5");
  type("");

  act(() => navigate("/profiles?profile=1"));
  type("5");
  act(() => navigate("/profiles?profile=2"));
  expect(dialog()).toBeInTheDocument();
  press("Discard changes");
  expect(page()).toHaveTextContent("/profiles 2");
});

test("the browser asks before the tab closes, only while something is unsaved", async () => {
  await start();
  const closes = () =>
    window.dispatchEvent(new Event("beforeunload", { cancelable: true }));
  expect(closes()).toBe(true);
  type("5");
  expect(closes()).toBe(false);
  type("");
  expect(closes()).toBe(true);
});

test("a question goes with the page that would show it", async () => {
  await start();
  type("5");
  const go = vi.fn();
  act(() => askToLeave("page", go));
  expect(dialog()).toBeInTheDocument();
  // Logged out, then in again.
  const { unmount } = render(<UnsavedDialog />);
  unmount();
  expect(dialog()).not.toBeInTheDocument();
  expect(go).not.toHaveBeenCalled();
});
