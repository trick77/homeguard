import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

import type { Incident } from "./api";
import { App } from "./App";
import { announcePauseChanged, announceSignalsChanged } from "./ui";

const incident: Incident = {
  id: 7,
  kind: "list",
  deviceId: 1,
  deviceName: "garden-camera",
  deviceIp: "192.168.1.52",
  indicator: "update-node7.invalid",
  listId: 3,
  listName: "Botnet control servers",
  class: "threat",
  state: "open",
  count: 1,
  firstSeen: new Date().toISOString(),
  lastSeen: new Date().toISOString(),
  passed: false,
  muted: false,
};

/** A backend with a session: what it answers follows from what was sent. */
function stubBackend(start: { setup: boolean; loggedIn: boolean }) {
  const backend = {
    ...start,
    up: true,
    logoutFails: false,
    password: "correct horse",
    open: 0,
    /** Not damped; undefined: the overview does not answer. */
    openSignals: undefined as number | undefined,
    pausedUntil: null as string | null,
    pausedProfiles: 0,
    pauseFails: false,
    calls: [] as string[],
    /** The body of the last one. */
    sent: undefined as unknown,
  };
  const none = () => new Response(null, { status: 204 });
  const fail = (status: number) => Response.json({ error: "no" }, { status });
  vi.stubGlobal(
    "fetch",
    vi.fn(async (path: string, init: RequestInit) => {
      if (!backend.up) throw new TypeError("Failed to fetch");
      const call = `${init.method} ${path.replace("/api/v1/", "")}`;
      backend.calls.push(call);
      const { setup, loggedIn } = backend;
      const sent = init.body && JSON.parse(init.body as string);
      if (sent) backend.sent = sent;
      switch (call) {
        case "GET pause":
          return loggedIn
            ? Response.json({ until: backend.pausedUntil })
            : fail(401);
        case "PUT pause":
        case "DELETE pause":
          if (backend.pauseFails) return fail(500);
          backend.pausedUntil = sent
            ? new Date(Date.now() + sent.minutes * 60_000).toISOString()
            : null;
          return Response.json({ until: backend.pausedUntil });
        case "GET auth/state":
          return Response.json({ setup, loggedIn });
        case "POST auth/setup":
          Object.assign(backend, { setup: true, loggedIn: true });
          backend.password = sent.password;
          return none();
        case "POST auth/login":
          if (sent.password !== backend.password) return fail(401);
          backend.loggedIn = true;
          return none();
        case "POST auth/logout":
          if (backend.logoutFails) return fail(500);
          backend.loggedIn = false;
          return none();
        case "GET incidents?state=open":
          return loggedIn
            ? Response.json({
                incidents: backend.open ? [incident] : [],
                total: backend.open,
              })
            : fail(401);
        case "GET signals?state=open":
          return loggedIn
            ? // More than the badge shows: the damped ones are in it.
              Response.json({ signals: [], total: 9, reasons: [] })
            : fail(401);
        case "GET incidents/7":
          return Response.json({
            ...incident,
            lookups: [],
            signals: [],
            deliveries: [],
          });
        case "POST incidents/7/resolve":
          backend.open--;
          return none();
        case "GET overview":
          return backend.openSignals === undefined
            ? new Promise<Response>(() => {})
            : Response.json({
                openSignalCount: backend.openSignals,
                pausedPolicies: Array.from(
                  { length: backend.pausedProfiles },
                  (_, id) => ({ id, name: "", pausedUntil: "" }),
                ),
              });
        default:
          return fail(404);
      }
    }),
  );
  return backend;
}

beforeEach(() => {
  vi.stubGlobal("scrollTo", vi.fn());
  window.history.replaceState(null, "", "/");
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

const type = (label: string | RegExp, value: string) =>
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
const press = (name: string) =>
  fireEvent.click(screen.getByRole("button", { name }));
const menu = () => screen.findByRole("navigation", { name: "Main menu" });

test("first start sets the password and opens the app", async () => {
  const backend = stubBackend({ setup: false, loggedIn: false });
  render(<App />);
  expect(
    await screen.findByRole("heading", { name: "Set a password" }),
  ).toBeInTheDocument();
  type(/^New password/, "long enough");
  type("Repeat password", "long enough");
  press("Set password");
  expect(await menu()).toBeInTheDocument();
  expect(backend.password).toBe("long enough");
});

test("logs in after a wrong password, and out again", async () => {
  const backend = stubBackend({ setup: true, loggedIn: false });
  render(<App />);
  expect(
    await screen.findByRole("heading", { name: "Log in" }),
  ).toBeInTheDocument();
  type("Password", "guess");
  press("Log in");
  expect(await screen.findByRole("alert")).toHaveTextContent("Wrong password.");
  type("Password", backend.password);
  await waitFor(() =>
    expect(screen.getByRole("button", { name: "Log in" })).toBeEnabled(),
  );
  press("Log in");
  expect(await menu()).toBeInTheDocument();

  backend.logoutFails = true;
  press("Log out");
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Logging out failed.",
  );
  backend.logoutFails = false;
  press("Log out");
  expect(
    await screen.findByRole("heading", { name: "Log in" }),
  ).toBeInTheDocument();
});

test("a 401 from a data call returns to the login", async () => {
  vi.useFakeTimers();
  const backend = stubBackend({ setup: true, loggedIn: true });
  render(<App />);
  await act(() => vi.advanceTimersByTimeAsync(0));
  expect(screen.getByRole("navigation")).toBeInTheDocument();
  await act(() => vi.advanceTimersByTimeAsync(0));
  expect([...backend.calls].sort()).toEqual([
    "GET auth/state",
    "GET incidents?state=open",
    "GET overview", // of the view
    "GET overview", // of the signals badge
    "GET pause",
  ]);
  backend.loggedIn = false;
  // Hold the app's own look at the session back, so the 401 brings the news.
  const answer = vi.mocked(fetch).getMockImplementation()!;
  let states = 0;
  vi.mocked(fetch).mockImplementation((path, init) =>
    String(path).endsWith("auth/state") && ++states === 1
      ? new Promise(() => {})
      : answer(path, init),
  );
  await act(() => vi.advanceTimersByTimeAsync(5_000));
  await act(() => vi.advanceTimersByTimeAsync(0));
  expect(states).toBe(2);
  expect(screen.getByRole("heading", { name: "Log in" })).toBeInTheDocument();
});

test("the menu changes the view and the path", async () => {
  stubBackend({ setup: true, loggedIn: true });
  render(<App />);
  const nav = within(await menu());
  expect(
    screen.getByRole("heading", { level: 1, name: "Overview" }),
  ).toBeInTheDocument();
  expect(
    nav.getAllByRole("link").map((link) => link.textContent!.trim()),
  ).toEqual([
    "Overview",
    "Queries",
    "Signals",
    "Devices",
    "Profiles",
    "Lists",
    "Statistics",
    "Incidents",
    "Settings",
  ]);
  for (const name of [
    "Queries",
    "Signals",
    "Devices",
    "Profiles",
    "Lists",
    "Statistics",
    "Incidents",
    "Settings",
  ]) {
    fireEvent.click(nav.getByRole("link", { name }));
    expect(
      await screen.findByRole("heading", { level: 1, name }),
    ).toBeInTheDocument();
    expect(window.location.pathname).toBe(`/${name.toLowerCase()}`);
    expect(nav.getByRole("link", { current: "page" })).toHaveTextContent(name);
  }
  const wordmark = screen.getByRole("link", { name: "Homeguard" });
  fireEvent.click(wordmark);
  expect(
    await screen.findByRole("heading", { level: 1, name: "Overview" }),
  ).toBeInTheDocument();
  expect(window.location.pathname).toBe("/");
  expect(wordmark).not.toHaveAttribute("aria-current");
});

test("the badge counts the open incidents", async () => {
  const backend = stubBackend({ setup: true, loggedIn: true });
  backend.open = 2;
  render(<App />);
  expect(
    await screen.findByRole("link", { name: "Incidents 2 open" }),
  ).toBeInTheDocument();
});

test("the badge follows an incident action at once", async () => {
  vi.useFakeTimers(); // no time passes, so no poll can bring the new count
  const backend = stubBackend({ setup: true, loggedIn: true });
  backend.open = 1;
  window.history.replaceState(null, "", "/incidents");
  render(<App />);
  const settle = async () => {
    for (let i = 0; i < 5; i++) await act(() => vi.advanceTimersByTimeAsync(0));
  };
  await settle();
  expect(
    screen.getByRole("link", { name: "Incidents 1 open" }),
  ).toBeInTheDocument();
  press("Details");
  await settle();
  press("Mark as resolved");
  await settle();
  expect(screen.getByText("No open incidents.")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Incidents" })).toBeInTheDocument();
});

test("the signals badge is ochre, leaves out damped ones, follows a change at once and goes at 0", async () => {
  vi.useFakeTimers(); // no time passes, so no poll can bring the new count
  const backend = stubBackend({ setup: true, loggedIn: true });
  backend.open = 1;
  backend.openSignals = 3;
  window.history.replaceState(null, "", "/signals");
  render(<App />);
  const settle = async () => {
    for (let i = 0; i < 5; i++) await act(() => vi.advanceTimersByTimeAsync(0));
  };
  await settle();
  const link = screen.getByRole("link", { name: "Signals 3 open" });
  expect(within(link).getByText("3")).toHaveClass("badge", "warn");
  expect(
    within(screen.getByRole("link", { name: "Incidents 1 open" })).getByText(
      "1",
    ),
  ).not.toHaveClass("warn");
  backend.openSignals = 0;
  act(() => announceSignalsChanged());
  await settle();
  expect(link).toHaveAccessibleName("Signals");
  expect(link.querySelector(".badge")).toBeNull();
});

test("the badges show ? while the counts cannot be loaded", async () => {
  vi.useFakeTimers();
  const backend = stubBackend({ setup: true, loggedIn: true });
  backend.open = 2;
  backend.openSignals = 0;
  window.history.replaceState(null, "", "/incidents");
  render(<App />);
  await settle();
  const incidents = screen.getByRole("link", { name: "Incidents 2 open" });
  const signals = screen.getByRole("link", { name: "Signals" });
  backend.up = false;
  await act(() => vi.advanceTimersByTimeAsync(5_000));
  await settle();
  expect(incidents).toHaveAccessibleName("Incidents ? unknown");
  expect(signals).toHaveAccessibleName("Signals ? unknown");
  expect(within(signals).getByText("?")).toHaveClass("badge", "warn");
  backend.up = true;
  await act(() => vi.advanceTimersByTimeAsync(5_000));
  await settle();
  expect(incidents).toHaveAccessibleName("Incidents 2 open");
  expect(signals).toHaveAccessibleName("Signals");
});

/** Lets answers arrive; no time passes, so no poll can bring them. */
const settle = async () => {
  for (let i = 0; i < 5; i++) await act(() => vi.advanceTimersByTimeAsync(0));
};
const band = () => screen.queryByText(/^Blocking is paused until /);

test("pauses from the top bar and resumes from the band", async () => {
  vi.useFakeTimers({ now: new Date(2026, 11, 27, 14, 2) });
  const backend = stubBackend({ setup: true, loggedIn: true });
  window.history.replaceState(null, "", "/incidents");
  render(<App />);
  await settle();
  expect(band()).not.toBeInTheDocument();
  press("Blocking on");
  const choice = within(
    screen.getByRole("group", { name: "Pause blocking for" }),
  );
  expect(
    choice.getAllByRole("button").map((button) => button.textContent),
  ).toEqual(["5 minutes", "30 minutes", "1 hour", "24 hours"]);
  press("30 minutes");
  await settle();
  expect(backend.sent).toEqual({ minutes: 30 });
  expect(band()).toHaveTextContent("Blocking is paused until 14:32.");
  expect(
    screen.queryByRole("group", { name: "Pause blocking for" }),
  ).not.toBeInTheDocument();
  expect(
    screen.queryByRole("button", { name: "Blocking on" }),
  ).not.toBeInTheDocument();
  // The button that was pressed is gone.
  expect(screen.getByRole("button", { name: "Blocking paused" })).toHaveFocus();

  fireEvent.click(screen.getByRole("link", { name: "Queries" }));
  await settle();
  expect(band()).toBeInTheDocument();

  press("Resume");
  await settle();
  expect(backend.calls).toContain("DELETE pause");
  expect(band()).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Blocking on" })).toHaveFocus();
});

test("the top bar does not claim that blocking is on without an answer", async () => {
  vi.useFakeTimers();
  const backend = stubBackend({ setup: true, loggedIn: true });
  window.history.replaceState(null, "", "/incidents");
  render(<App />);
  await settle();
  const button = screen.getByRole("button", { name: "Blocking on" });
  expect(button.querySelector(".dot")).not.toHaveClass("warn");
  backend.up = false;
  await act(() => vi.advanceTimersByTimeAsync(5_000));
  await settle();
  expect(button).toHaveAccessibleName("Blocking unknown");
  expect(button.querySelector(".dot")).toHaveClass("warn");
  backend.up = true;
  await act(() => vi.advanceTimersByTimeAsync(5_000));
  await settle();
  expect(button).toHaveAccessibleName("Blocking on");
});

test("the top bar tells of a paused profile", async () => {
  vi.useFakeTimers();
  const backend = stubBackend({ setup: true, loggedIn: true });
  backend.openSignals = 0;
  window.history.replaceState(null, "", "/incidents");
  render(<App />);
  await settle();
  const button = screen.getByRole("button", { name: "Blocking on" });
  backend.pausedProfiles = 1;
  act(() => announcePauseChanged());
  await settle();
  expect(button).toHaveAccessibleName("1 profile paused");
  expect(button.querySelector(".dot")).toHaveClass("warn");
  // The others can still be paused.
  fireEvent.click(button);
  expect(
    screen.getByRole("group", { name: "Pause blocking for" }),
  ).toBeInTheDocument();
});

test("a pause into another day names it", async () => {
  vi.useFakeTimers({ now: new Date(2026, 11, 27, 14, 2) });
  const backend = stubBackend({ setup: true, loggedIn: true });
  backend.pausedUntil = new Date(2026, 11, 28, 14, 2).toISOString();
  render(<App />);
  await settle();
  expect(band()).toHaveTextContent("Blocking is paused until 28 Dec 14:02.");
});

test("the band goes when the pause ends, without an answer too", async () => {
  vi.useFakeTimers();
  const backend = stubBackend({ setup: true, loggedIn: true });
  backend.pausedUntil = new Date(Date.now() + 60_000).toISOString();
  render(<App />);
  await settle();
  backend.up = false;
  await act(() => vi.advanceTimersByTimeAsync(59_999));
  expect(band()).toBeInTheDocument();
  await act(() => vi.advanceTimersByTimeAsync(1));
  expect(band()).not.toBeInTheDocument();

  // The polls went on, and a new pause counts.
  backend.up = true;
  backend.pausedUntil = new Date(Date.now() + 60_000).toISOString();
  await act(() => vi.advanceTimersByTimeAsync(5_000));
  expect(band()).toBeInTheDocument();
});

test("a pause made elsewhere shows with the next poll or the focus", async () => {
  vi.useFakeTimers();
  const backend = stubBackend({ setup: true, loggedIn: true });
  render(<App />);
  await settle();
  press("Blocking on");
  backend.pausedUntil = new Date(Date.now() + 60_000).toISOString();
  await act(() => vi.advanceTimersByTimeAsync(5_000));
  expect(band()).toBeInTheDocument();
  backend.pausedUntil = null;
  fireEvent.focus(window);
  await settle();
  expect(band()).not.toBeInTheDocument();
  // The choice that was open before does not come back.
  expect(
    screen.queryByRole("group", { name: "Pause blocking for" }),
  ).not.toBeInTheDocument();
  backend.pausedUntil = new Date(Date.now() + 60_000).toISOString();
  fireEvent(document, new Event("visibilitychange"));
  await settle();
  expect(band()).toBeInTheDocument();
});

test("the choice of a pause closes with Escape or when it is left", async () => {
  stubBackend({ setup: true, loggedIn: true });
  render(<App />);
  const button = await screen.findByRole("button", { name: "Blocking on" });
  expect(button).toHaveAttribute("aria-expanded", "false");
  fireEvent.click(button);
  const entry = screen.getByRole("button", { name: "1 hour" });
  act(() => entry.focus());
  fireEvent.keyDown(entry, { key: "Escape" });
  expect(entry).not.toBeInTheDocument();
  expect(button).toHaveFocus();
  fireEvent.click(button);
  expect(button).toHaveAttribute("aria-expanded", "true");
  act(() => screen.getByRole("button", { name: "Log out" }).focus());
  expect(button).toHaveAttribute("aria-expanded", "false");
});

test("says so when a pause was refused", async () => {
  const backend = stubBackend({ setup: true, loggedIn: true });
  backend.pauseFails = true;
  render(<App />);
  fireEvent.click(await screen.findByRole("button", { name: "Blocking on" }));
  press("5 minutes");
  expect(await screen.findByText("no")).toHaveAttribute("role", "alert");
  expect(band()).not.toBeInTheDocument();
});

test("keeps trying while the backend is away", async () => {
  vi.useFakeTimers();
  const backend = stubBackend({ setup: true, loggedIn: true });
  backend.up = false;
  render(<App />);
  await act(() => vi.advanceTimersByTimeAsync(0));
  expect(screen.getByRole("alert")).toHaveTextContent(
    "Homeguard is not answering.",
  );
  backend.up = true;
  await act(() => vi.advanceTimersByTimeAsync(5_000));
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  expect(screen.getByRole("navigation")).toBeInTheDocument();
});

test("logging out asks before what is typed is lost", async () => {
  const backend = stubBackend({ setup: true, loggedIn: true });
  render(<App />);
  const nav = within(await screen.findByRole("navigation"));
  fireEvent.click(nav.getByRole("link", { name: "Settings" }));
  press("DNS");
  await screen.findByLabelText("Address");
  type("Address", "tls://192.0.2.1");
  press("Log out");
  expect(screen.getByRole("dialog")).toHaveTextContent("Add upstream");
  expect(backend.calls).not.toContain("POST auth/logout");
  press("Discard changes");
  expect(await screen.findByLabelText("Password")).toBeInTheDocument();
  expect(backend.calls).toContain("POST auth/logout");
});
