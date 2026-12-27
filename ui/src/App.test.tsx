import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

import { App } from "./App";

/** A backend with a session: what it answers follows from what was sent. */
function stubBackend(start: { setup: boolean; signedIn: boolean }) {
  const backend = {
    ...start,
    up: true,
    logoutFails: false,
    password: "correct horse",
    open: 0,
    calls: [] as string[],
  };
  const none = () => new Response(null, { status: 204 });
  const fail = (status: number) => Response.json({ error: "no" }, { status });
  vi.stubGlobal(
    "fetch",
    vi.fn(async (path: string, init: RequestInit) => {
      if (!backend.up) throw new TypeError("Failed to fetch");
      const call = `${init.method} ${path.replace("/api/v1/", "")}`;
      backend.calls.push(call);
      const { setup, signedIn } = backend;
      const sent = init.body && JSON.parse(init.body as string);
      switch (call) {
        case "GET auth/state":
          return Response.json({ setup, signedIn });
        case "POST auth/setup":
          Object.assign(backend, { setup: true, signedIn: true });
          backend.password = sent.password;
          return none();
        case "POST auth/login":
          if (sent.password !== backend.password) return fail(401);
          backend.signedIn = true;
          return none();
        case "POST auth/logout":
          if (backend.logoutFails) return fail(500);
          backend.signedIn = false;
          return none();
        case "GET incidents?state=open":
          return signedIn
            ? Response.json({
                incidents: Array.from({ length: backend.open }, (_, id) => ({
                  id,
                })),
              })
            : fail(401);
        case "GET overview":
          return new Promise<Response>(() => {});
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
  const backend = stubBackend({ setup: false, signedIn: false });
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

test("signs in after a wrong password, and out again", async () => {
  const backend = stubBackend({ setup: true, signedIn: false });
  render(<App />);
  expect(
    await screen.findByRole("heading", { name: "Sign in" }),
  ).toBeInTheDocument();
  type("Password", "guess");
  press("Sign in");
  expect(await screen.findByRole("alert")).toHaveTextContent("Wrong password.");
  type("Password", backend.password);
  await waitFor(() =>
    expect(screen.getByRole("button", { name: "Sign in" })).toBeEnabled(),
  );
  press("Sign in");
  expect(await menu()).toBeInTheDocument();

  backend.logoutFails = true;
  press("Sign out");
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Signing out failed.",
  );
  backend.logoutFails = false;
  press("Sign out");
  expect(
    await screen.findByRole("heading", { name: "Sign in" }),
  ).toBeInTheDocument();
});

test("a 401 from a data call returns to sign-in", async () => {
  vi.useFakeTimers();
  const backend = stubBackend({ setup: true, signedIn: true });
  render(<App />);
  await act(() => vi.advanceTimersByTimeAsync(0));
  expect(screen.getByRole("navigation")).toBeInTheDocument();
  await act(() => vi.advanceTimersByTimeAsync(0));
  expect([...backend.calls].sort()).toEqual([
    "GET auth/state",
    "GET incidents?state=open",
    "GET overview",
  ]);
  backend.signedIn = false;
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
  expect(screen.getByRole("heading", { name: "Sign in" })).toBeInTheDocument();
});

test("the menu changes the view and the path", async () => {
  stubBackend({ setup: true, signedIn: true });
  render(<App />);
  const nav = within(await menu());
  expect(
    screen.getByRole("heading", { level: 1, name: "Overview" }),
  ).toBeInTheDocument();
  for (const name of ["Incidents", "Queries", "Devices", "Lists", "Settings"]) {
    fireEvent.click(nav.getByRole("link", { name }));
    expect(screen.getByRole("heading", { level: 1, name })).toBeInTheDocument();
    expect(window.location.pathname).toBe(`/${name.toLowerCase()}`);
    expect(nav.getByRole("link", { current: "page" })).toHaveTextContent(name);
  }
});

test("the badge counts the open incidents", async () => {
  const backend = stubBackend({ setup: true, signedIn: true });
  backend.open = 2;
  render(<App />);
  expect(
    await screen.findByRole("link", { name: "Incidents 2 open" }),
  ).toBeInTheDocument();
});

test("keeps trying while the backend is away", async () => {
  vi.useFakeTimers();
  const backend = stubBackend({ setup: true, signedIn: true });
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
