import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

import type { Normal, Signal } from "./api";
import { navigate } from "./router";
import { Signals } from "./Signals";
import { announceSignalsChanged, useSignalsChanged } from "./ui";

const signal = (change: Partial<Signal> = {}): Signal => ({
  id: 1,
  deviceId: 4,
  deviceName: "garden-camera",
  deviceIp: "192.168.1.52",
  kind: "beacon",
  subject: "telemetry.invalid",
  reason: "Asks for telemetry.invalid every 5 minutes.",
  state: "open",
  count: 1_440,
  firstSeen: new Date(2026, 11, 27, 9, 14).toISOString(),
  lastSeen: new Date(2026, 11, 27, 21, 52).toISOString(),
  incidentId: null,
  registeredAt: null,
  verdict: null,
  damped: false,
  ...change,
});

const damped = (change: Partial<Signal> = {}) =>
  signal({ verdict: "likely_harmless", damped: true, ...change });

const normal = (change: Partial<Normal> = {}): Normal => ({
  id: 5,
  deviceId: 6,
  deviceName: "",
  deviceIp: "192.168.1.60",
  kind: "new_destination",
  subject: "updates.invalid",
  createdAt: new Date(2026, 11, 20, 8, 30).toISOString(),
  ...change,
});

/** Keeps signals and normals and changes them as the real one would. */
function stubBackend(signals: Signal[], normals: Normal[] = []) {
  const backend = {
    signals,
    normals,
    failing: false,
    /** Those the answer leaves out. */
    cutOff: 0,
    /** In place of those counted from the signals. */
    figures: {} as { unusual?: number; damped?: number },
    reasons: [] as string[],
    calls: [] as string[],
  };
  const close = (id: number, state: Signal["state"]) => {
    backend.signals = backend.signals.map((s) =>
      s.id === id ? { ...s, state } : s,
    );
    return new Response(null, { status: 204 });
  };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (path: string, init: RequestInit) => {
      const url = new URL(path, "http://homeguard.invalid");
      const route = `${init.method} ${url.pathname.replace("/api/v1/", "")}`;
      backend.calls.push(route + url.search);
      if (init.method !== "GET" && backend.failing)
        return Response.json({ error: "database is locked" }, { status: 500 });
      const id = Number(/\d+/.exec(route)?.[0]);
      if (route === "GET signals") {
        const state = url.searchParams.get("state");
        const device = url.searchParams.get("device");
        const kind = url.searchParams.get("kind");
        const found = backend.signals.filter(
          (s) =>
            (state === "all" || (state === "open") === (s.state === "open")) &&
            (!device || s.deviceId === Number(device)) &&
            (!kind || s.kind === kind),
        );
        const open = found.filter((s) => s.state === "open");
        return Response.json({
          signals: found,
          total: found.length + backend.cutOff,
          unusual: open.filter((s) => !s.damped).length,
          damped: open.filter((s) => s.damped).length,
          ...backend.figures,
          reasons: backend.reasons,
        });
      }
      if (route === "GET normals")
        return Response.json({ normals: backend.normals });
      if (route === `POST signals/${id}/dismiss`) return close(id, "dismissed");
      if (route === `POST signals/${id}/normal`) {
        const { deviceId, deviceName, deviceIp, kind, subject } =
          backend.signals.find((s) => s.id === id)!;
        backend.normals = [
          normal({ deviceId, deviceName, deviceIp, kind, subject }),
        ];
        return close(id, "normal");
      }
      if (route === `DELETE normals/${id}`) {
        backend.normals = backend.normals.filter((n) => n.id !== id);
        return new Response(null, { status: 204 });
      }
      return Response.json({ error: "not found" }, { status: 404 });
    }),
  );
  return backend;
}

beforeEach(() => {
  window.history.replaceState(null, "", "/signals");
});
afterEach(() => {
  window.history.replaceState(null, "", "/");
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

test("old data does not read as calm while nothing answers", async () => {
  // Only the clock: the waits need real timers.
  vi.useFakeTimers({ toFake: ["Date"], now: new Date(2026, 11, 27, 14, 32) });
  stubBackend([]);
  render(<Signals />);
  expect(
    (await line("Nothing looks unusual")).querySelector(".dot"),
  ).toHaveClass("ok");
  const answer = vi.mocked(fetch).getMockImplementation()!;

  vi.setSystemTime(new Date(2026, 11, 27, 14, 40));
  vi.mocked(fetch).mockRejectedValue(new TypeError("Failed to fetch"));
  act(() => announceSignalsChanged()); // asks at once
  const outage = await line("Homeguard is not answering");
  expect(outage.querySelector(".dot")).toHaveClass("warn");
  expect(outage).toHaveTextContent(
    "Last answer at 14:32. What is shown may be out of date",
  );
  expect(screen.queryByText("Nothing looks unusual")).not.toBeInTheDocument();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();

  vi.mocked(fetch).mockImplementation(answer);
  act(() => announceSignalsChanged());
  expect(await screen.findByText("Nothing looks unusual")).toBeInTheDocument();
  expect(screen.queryByText(/^Last answer at/)).not.toBeInTheDocument();
});

/** The status line that starts with title. */
const line = async (title: string) =>
  (await screen.findByText(title)).closest<HTMLElement>(".status-line")!;

const press = async (name: string) =>
  fireEvent.click(await screen.findByRole("button", { name }));

const beacon = "Regular contact, telemetry.invalid on garden-camera";

test("lists the open signals", async () => {
  stubBackend([
    signal({ registeredAt: new Date(2026, 11, 14, 12).toISOString() }),
    signal({
      id: 2,
      deviceName: "",
      deviceIp: "192.168.1.77",
      kind: "nx_burst",
      subject: "",
      reason: "Asked for 60 names that do not exist within an hour.",
    }),
  ]);
  render(<Signals />);
  expect(screen.getByText("Loading …")).toBeInTheDocument();
  expect(await screen.findByText("2 things look unusual")).toBeInTheDocument();

  const first = within(screen.getByRole("row", { name: /garden-camera/ }));
  expect(first.getByText("Regular contact")).toHaveClass("warn");
  expect(
    first.getByText("Asks for telemetry.invalid every 5 minutes."),
  ).toBeInTheDocument();
  expect(first.getByText("telemetry.invalid")).toHaveClass("mono");
  expect(first.getByText("registered 14 Dec 2026")).toBeInTheDocument();
  expect(first.getByText("1,440")).toBeInTheDocument();

  const burst = within(screen.getByRole("row", { name: /192\.168\.1\.77/ }));
  expect(burst.getByText("Burst of unknown names")).toHaveClass("warn");
  expect(burst.getByText("–")).toBeInTheDocument();
  expect(burst.queryByText(/^registered/)).not.toBeInTheDocument();
  expect(
    burst.getByRole("button", {
      name: "Dismiss: Burst of unknown names on 192.168.1.77",
    }),
  ).toBeInTheDocument();
});

test("names a frozen device's refused domain and a resolver elsewhere", async () => {
  stubBackend([
    signal({ deviceName: "tv", kind: "frozen" }),
    signal({ id: 2, deviceName: "phone", kind: "bypass" }),
  ]);
  render(<Signals />);
  for (const [device, label] of [
    ["tv", "Outside frozen profile"],
    ["phone", "Asks elsewhere"],
  ] as const) {
    const row = within(
      await screen.findByRole("row", { name: RegExp(`^${device}`) }),
    );
    expect(row.getByText(label)).toHaveClass("warn");
  }
});

test("names the provider of a resolver elsewhere, not its id", async () => {
  const relay = {
    kind: "bypass",
    subject: "private-relay",
    subjectName: "iCloud Private Relay",
  } as const;
  stubBackend(
    [signal({ deviceName: "phone", ...relay })],
    [normal({ deviceName: "tablet", ...relay })],
  );
  render(<Signals />);
  for (const device of ["phone", "tablet"]) {
    const row = within(
      await screen.findByRole("row", { name: RegExp(`^${device}`) }),
    );
    expect(row.getByText("iCloud Private Relay")).not.toHaveClass("mono");
  }
  expect(screen.queryByText("private-relay")).not.toBeInTheDocument();
  expect(
    screen.getByRole("button", {
      name: "Dismiss: Asks elsewhere, iCloud Private Relay on phone",
    }),
  ).toBeInTheDocument();
});

test("names the VPN a device may use", async () => {
  stubBackend([
    signal({
      deviceName: "phone",
      kind: "vpn",
      subject: "nordvpn",
      subjectName: "NordVPN",
    }),
  ]);
  render(<Signals />);
  const row = within(await screen.findByRole("row", { name: /^phone/ }));
  expect(row.getByText("Possible VPN")).toHaveClass("warn");
  expect(row.getByText("NordVPN")).not.toHaveClass("mono");
});

test("names a burst of domains and says what to do", async () => {
  stubBackend([
    signal({
      deviceName: "tv",
      kind: "domain_burst",
      subject: "",
      reason: "Asked for 120 different domains within 10 minutes.",
    }),
  ]);
  render(<Signals />);
  const row = within(await screen.findByRole("row", { name: /^tv/ }));
  expect(row.getByText("Sudden activity")).toHaveClass("warn");
  fireEvent.click(row.getByRole("button", { name: /^What to do/ }));
  expect(row.getByText(/remove the app installed last/)).toBeInTheDocument();
});

test("the filter asks for its signals, closed ones say how they ended", async () => {
  const backend = stubBackend([
    signal(),
    signal({ id: 2, deviceName: "tv", state: "dismissed" }),
    signal({ id: 3, deviceName: "nas", state: "normal" }),
    signal({ id: 4, deviceName: "plug", state: "escalated", incidentId: 7 }),
    signal({ id: 5, deviceName: "lamp", state: "expired" }),
  ]);
  render(<Signals />);
  await screen.findByText("1 thing looks unusual");
  expect(screen.queryByText("tv")).not.toBeInTheDocument();

  await press("Closed");
  await screen.findByText("4 closed signals.");
  for (const [device, state] of [
    ["tv", "Dismissed"],
    ["nas", "Marked normal"],
    ["plug", "Escalated"],
    ["lamp", "Expired"],
  ] as const) {
    const row = within(screen.getByRole("row", { name: RegExp(`^${device}`) }));
    expect(row.getByText(state)).toHaveClass("muted");
    expect(row.queryAllByRole("button").map((b) => b.textContent)).toEqual(
      state === "Escalated"
        ? ["What to do", "This is normal for this device"]
        : [],
    );
  }
  expect(screen.getByRole("link", { name: "Show incident" })).toHaveAttribute(
    "href",
    "/incidents?id=7",
  );

  await press("All");
  await screen.findByText("5 signals.");
  expect(backend.calls.filter((call) => call.includes("signals"))).toEqual([
    "GET signals?state=open",
    "GET signals?state=closed",
    "GET signals?state=all",
  ]);
});

test("one kind only, which says nothing of the others", async () => {
  const backend = stubBackend([
    signal(),
    signal({ id: 2, deviceName: "phone", kind: "bypass" }),
  ]);
  render(<Signals />);
  await screen.findByText("2 things look unusual");

  const kind = screen.getByRole("combobox", { name: "Kind" });
  fireEvent.change(kind, { target: { value: "bypass" } });
  expect(await screen.findByText("1 open signal.")).toBeInTheDocument();
  expect(screen.getByRole("row", { name: /^phone/ })).toBeInTheDocument();
  expect(screen.queryByText("garden-camera")).not.toBeInTheDocument();
  expect(backend.calls).toContain("GET signals?state=open&kind=bypass");

  fireEvent.change(kind, { target: { value: "frozen" } });
  expect(
    await screen.findByText("No open signals of this kind."),
  ).toBeInTheDocument();
  expect(screen.queryByText("Nothing looks unusual")).not.toBeInTheDocument();

  fireEvent.change(kind, { target: { value: "" } });
  expect(await screen.findByText("2 things look unusual")).toBeInTheDocument();
});

test("?device= shows one device until all are asked for", async () => {
  window.history.replaceState(null, "", "/signals?device=4");
  const backend = stubBackend([
    signal(),
    signal({ id: 2, deviceId: 9, deviceName: "tv" }),
  ]);
  render(<Signals />);
  expect(await screen.findByText(/^Only garden-camera/)).toBeInTheDocument();
  expect(screen.queryByText("tv")).not.toBeInTheDocument();
  expect(backend.calls).toContain("GET signals?state=open&device=4");

  // As the menu entry does.
  act(() => navigate("/signals"));
  expect(await screen.findByText("tv")).toBeInTheDocument();
  expect(screen.queryByText(/^Only/)).not.toBeInTheDocument();
});

/** The last request for signals. */
const asked = (backend: { calls: string[] }) =>
  backend.calls.filter((call) => call.startsWith("GET signals")).pop();

const head = (name: string) => screen.findByRole("columnheader", { name });

test("a head sorts what is chosen, a second click turns it", async () => {
  window.history.replaceState(null, "", "/signals?device=4");
  const backend = stubBackend([signal({ state: "dismissed" })]);
  render(<Signals />);
  await screen.findByText("No open signals.");
  expect(asked(backend)).toBe("GET signals?state=open&device=4");

  await press("Closed");
  fireEvent.change(screen.getByRole("combobox", { name: "Kind" }), {
    target: { value: "beacon" },
  });
  const chosen = "GET signals?state=closed&device=4&kind=beacon";
  await waitFor(() => expect(asked(backend)).toBe(chosen));
  expect(await head("Last seen")).toHaveAttribute("aria-sort", "descending");

  for (const [name, key, first, second] of [
    ["Device", "device", "asc", "desc"],
    ["Domain", "domain", "asc", "desc"],
    ["First seen", "first", "desc", "asc"],
    ["Count", "count", "desc", "asc"],
  ] as const) {
    for (const dir of [first, second]) {
      await press(name);
      await waitFor(() =>
        expect(asked(backend)).toBe(`${chosen}&sort=${key}&dir=${dir}`),
      );
      // "Marked as normal" is empty, so there is one head of each name.
      expect(await head(name)).toHaveAttribute(
        "aria-sort",
        dir === "asc" ? "ascending" : "descending",
      );
    }
  }
  expect(await head("Last seen")).not.toHaveAttribute("aria-sort");

  await press("Last seen");
  await waitFor(() => expect(asked(backend)).toBe(chosen));
  await press("Last seen");
  await waitFor(() =>
    expect(asked(backend)).toBe(`${chosen}&sort=last&dir=asc`),
  );
});

test("the rows stand as the API sorted them", async () => {
  const backend = stubBackend([
    signal({ deviceName: "tv", count: 5 }),
    signal({ id: 2, deviceName: "nas", count: 90 }),
    signal({ id: 3, deviceName: "plug", count: 7 }),
  ]);
  render(<Signals />);
  await press("Count");
  await waitFor(() =>
    expect(asked(backend)).toBe("GET signals?state=open&sort=count&dir=desc"),
  );
  await screen.findByRole("row", { name: /^tv/ });
  expect(
    screen
      .getAllByRole("row")
      .slice(1)
      .map((row) => /^[a-z]+/.exec(row.textContent)?.[0]),
  ).toEqual(["tv", "nas", "plug"]);
});

test("Sort by and its button sort as the heads do", async () => {
  const backend = stubBackend([signal()]);
  render(<Signals />);
  const select = screen.getByRole("combobox", { name: "Sort by" });
  expect(select).toHaveValue("last");
  fireEvent.change(select, { target: { value: "domain" } });
  await waitFor(() =>
    expect(asked(backend)).toBe("GET signals?state=open&sort=domain&dir=asc"),
  );
  await press("Ascending");
  await waitFor(() =>
    expect(asked(backend)).toBe("GET signals?state=open&sort=domain&dir=desc"),
  );
  expect(await head("Domain")).toHaveAttribute("aria-sort", "descending");
  expect(window.location.search).toBe("?sort=domain&dir=desc");
});

test("the order in the address is asked for, sorting keeps the device", async () => {
  window.history.replaceState(null, "", "/signals?device=3&sort=count");
  const backend = stubBackend([signal({ deviceId: 3 })]);
  render(<Signals />);
  expect(await head("Count")).toHaveAttribute("aria-sort", "descending");
  expect(asked(backend)).toBe(
    "GET signals?state=open&device=3&sort=count&dir=desc",
  );

  await press("Device");
  await waitFor(() =>
    expect(asked(backend)).toBe(
      "GET signals?state=open&device=3&sort=device&dir=asc",
    ),
  );
  expect(window.location.search).toBe("?device=3&sort=device");
});

test("a linked device without signals is not said of all", async () => {
  window.history.replaceState(null, "", "/signals?device=9");
  stubBackend([signal()]);
  render(<Signals />);
  expect(
    await screen.findByText("Nothing looks unusual on this device"),
  ).toBeInTheDocument();
  expect(screen.getByText(/^Only one device/)).toBeInTheDocument();
});

test("empty lists say so", async () => {
  stubBackend([]);
  render(<Signals />);
  expect(await screen.findByText("Nothing looks unusual")).toBeInTheDocument();
  expect(screen.getByText("No open signals.")).toBeInTheDocument();
  expect(
    await screen.findByText("Nothing is marked as normal."),
  ).toBeInTheDocument();
  await press("Closed");
  expect(await screen.findByText("No closed signals.")).toBeInTheDocument();
  await press("All");
  expect(await screen.findByText("No signals.")).toBeInTheDocument();
});

test("the figures are the answer's, those cut off count too", async () => {
  const backend = stubBackend([damped()]);
  backend.cutOff = 1_300;
  backend.figures = { unusual: 1_201, damped: 100 };
  render(<Signals />);
  expect(
    await screen.findByText("1,201 things look unusual"),
  ).toBeInTheDocument();
  expect(screen.getByText("100 rated likely harmless")).toBeInTheDocument();
  expect(screen.getByText("Showing the latest 1.")).toBeInTheDocument();
});

test("those left out are the latest in the standard order only", async () => {
  stubBackend([signal()]).cutOff = 1_300;
  render(<Signals />);
  await screen.findByText("Showing the latest 1.");
  await press("Count");
  expect(await screen.findByText("Showing the first 1.")).toBeInTheDocument();
  await press("Last seen");
  expect(await screen.findByText("Showing the latest 1.")).toBeInTheDocument();
  await press("Last seen");
  expect(await screen.findByText("Showing the first 1.")).toBeInTheDocument();
});

test("a new order leaves the rows and the focus until it is there", async () => {
  const backend = stubBackend([signal({ count: 37 })]);
  render(<Signals />);
  await screen.findByRole("cell", { name: "37" });

  const answer = vi.mocked(fetch).getMockImplementation()!;
  let release = () => {};
  const gate = new Promise<void>((resolve) => (release = resolve));
  vi.mocked(fetch).mockImplementation(async (path, init) => {
    if (String(path).includes("sort=")) {
      backend.calls.push("held");
      await gate;
      backend.signals = [signal({ count: 38 })];
    }
    return answer(path, init);
  });
  const button = screen.getByRole("button", { name: "Count" });
  button.focus();
  fireEvent.click(button);
  await waitFor(() => expect(backend.calls).toContain("held"));
  expect(screen.getByRole("cell", { name: "37" })).toBeInTheDocument();
  expect(screen.getByText("1 thing looks unusual")).toBeInTheDocument();
  expect(button).toHaveFocus();

  release();
  expect(await screen.findByRole("cell", { name: "38" })).toBeInTheDocument();
  expect(button).toHaveFocus();
});

test("nothing looks unusual when those cut off are damped too", async () => {
  const backend = stubBackend([damped()]);
  backend.cutOff = 1_300;
  backend.figures = { damped: 1_301 };
  render(<Signals />);
  expect(await screen.findByText("Nothing looks unusual")).toBeInTheDocument();
  expect(screen.getByText("1,301 rated likely harmless")).toBeInTheDocument();
});

test("each signal shows its verdict, closed ones too", async () => {
  stubBackend([
    signal({ deviceName: "tv", verdict: "unclear" }),
    signal({ id: 2, deviceName: "nas", verdict: "likely_malicious" }),
    // Rated too late: it counts.
    signal({ id: 3, deviceName: "plug", verdict: "likely_harmless" }),
    signal({ id: 4, deviceName: "lamp" }),
    signal({
      id: 5,
      deviceName: "radio",
      verdict: "unclear",
      state: "expired",
    }),
  ]);
  render(<Signals />);
  await screen.findByText("4 things look unusual");
  const row = (device: string) =>
    screen.getByRole("row", { name: RegExp(`^${device}`) });
  expect(within(row("tv")).getByText("Unclear")).toHaveClass("warn");
  expect(within(row("nas")).getByText("Likely malicious")).toHaveClass("warn");
  expect(within(row("plug")).getByText("Likely harmless")).toHaveClass("muted");
  expect(row("plug")).not.toHaveClass("damped");
  expect(row("lamp").querySelectorAll(".pill")).toHaveLength(1);
  expect(screen.queryByText(/rated likely harmless/)).not.toBeInTheDocument();

  await press("Closed");
  await screen.findByText("1 closed signal.");
  expect(within(row("radio")).getByText("Unclear")).toBeInTheDocument();
});

test("a damped signal steps back, does not count and keeps its actions", async () => {
  stubBackend([
    signal({ deviceName: "tv" }),
    damped({ id: 2 }),
    damped({ id: 3, deviceName: "nas" }),
  ]);
  render(<Signals />);
  await screen.findByText("1 thing looks unusual");
  expect(screen.getByText("2 rated likely harmless")).toBeInTheDocument();
  expect(screen.getByRole("row", { name: /^tv/ })).not.toHaveClass("damped");
  const row = screen.getByRole("row", { name: /^garden-camera/ });
  expect(row).toHaveClass("damped");
  expect(
    within(row)
      .getAllByRole("button")
      .map((b) => b.textContent),
  ).toEqual(["What to do", "This is normal for this device", "Dismiss"]);
});

test("with only damped signals nothing looks unusual", async () => {
  stubBackend([damped()]);
  render(<Signals />);
  await screen.findByText("Nothing looks unusual");
  expect(screen.getByText("1 rated likely harmless")).toBeInTheDocument();
});

test("limited detection is said instead of nothing unusual", async () => {
  const backend = stubBackend([damped()]);
  backend.reasons = ["no threat list is on", "The model did not answer."];
  const { unmount } = render(<Signals />);
  const limited = await line("Detection is limited");
  expect(limited.querySelector(".dot")).toHaveClass("warn");
  expect(limited).toHaveTextContent(
    /No threat list is on\. The model did not answer$/,
  );
  expect(screen.queryByText(/^Nothing looks unusual/)).not.toBeInTheDocument();
  expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(
    /^Signals$/,
  );
  expect(screen.getByText("1 rated likely harmless")).toBeInTheDocument();
  unmount();

  // What is open comes first, but does not hide it.
  backend.signals = [signal()];
  render(<Signals />);
  const unusual = await line("1 thing looks unusual");
  expect(unusual.querySelector(".dot")).toHaveClass("warn");
  expect(unusual.nextSibling).toBe(await line("Detection is limited"));
});

test("limited for want of a model, a link leads to it", async () => {
  stubBackend([]).reasons = ["No model is set up, signals are not rated"];
  render(<Signals />);
  await line("Detection is limited");
  expect(screen.getByRole("link", { name: "Set up a model" })).toHaveAttribute(
    "href",
    "/settings?tab=detection",
  );
});

test("an outage does not hide that detection was limited", async () => {
  stubBackend([]).reasons = ["no threat list is on"];
  render(<Signals />);
  await line("Detection is limited");
  vi.mocked(fetch).mockRejectedValue(new TypeError("Failed to fetch"));
  act(() => announceSignalsChanged());
  await line("Homeguard is not answering");
  expect(await line("Detection is limited")).toHaveTextContent(
    "No threat list is on",
  );
});

test.each([
  ["This is normal for this device", "POST signals/1/normal"],
  ["Dismiss", "POST signals/1/dismiss"],
])("%s takes the signal off the open list", async (name, call) => {
  const backend = stubBackend([signal()]);
  const announced = vi.fn();
  function Counter() {
    useSignalsChanged(announced);
    return null;
  }
  render(
    <>
      <Signals />
      <Counter />
    </>,
  );
  await press(`${name}: ${beacon}`);
  expect(await screen.findByText("No open signals.")).toBeInTheDocument();
  expect(backend.calls.filter((c) => c.startsWith("POST"))).toEqual([call]);
  expect(announced).toHaveBeenCalledTimes(1);
});

test("unfolds what may explain a signal and what to do", async () => {
  stubBackend([signal()]);
  render(<Signals />);
  const button = await screen.findByRole("button", {
    name: `What to do: ${beacon}`,
  });
  expect(button).toHaveAttribute("aria-expanded", "false");
  expect(screen.queryByText("Next step")).not.toBeInTheDocument();
  fireEvent.click(button);
  expect(button).toHaveAttribute("aria-expanded", "true");
  expect(screen.getByText(/check for updates/)).toBeInTheDocument();
  expect(screen.getByText("Next step")).toBeInTheDocument();
});

test("a closed signal needs nothing done", async () => {
  stubBackend([signal({ state: "dismissed" })]);
  render(<Signals />);
  await press("Closed");
  expect(await screen.findByText("Dismissed")).toBeInTheDocument();
  expect(
    screen.queryByRole("button", { name: /^What to do/ }),
  ).not.toBeInTheDocument();
});

test("what a frozen device was refused is allowed for it", async () => {
  const backend = stubBackend([
    signal({ kind: "frozen", subject: "new.example" }),
  ]);
  render(<Signals />);
  await press(
    "Allow for this device: Outside frozen profile, new.example on garden-camera",
  );
  expect(await screen.findByText("No open signals.")).toBeInTheDocument();
  expect(backend.calls).toContain("POST signals/1/normal");
});

test("a false alarm that became an incident can be marked as normal", async () => {
  const backend = stubBackend([signal({ state: "escalated", incidentId: 7 })]);
  render(<Signals />);
  await press("Closed");
  await press(`This is normal for this device: ${beacon}`);
  expect(await screen.findByText("Marked normal")).toBeInTheDocument();
  expect(backend.calls).toContain("POST signals/1/normal");
  expect(
    screen.queryByRole("button", { name: /^This is normal/ }),
  ).not.toBeInTheDocument();
  expect(
    screen.getByRole("link", { name: "Show incident" }),
  ).toBeInTheDocument();
});

test("what was marked as normal is listed at once", async () => {
  stubBackend([signal()]);
  render(<Signals />);
  await press(`This is normal for this device: ${beacon}`);
  expect(
    await screen.findByRole("button", { name: `Remove ${beacon}` }),
  ).toBeInTheDocument();
});

test("lists what is normal and removes it", async () => {
  const backend = stubBackend(
    [],
    [
      normal(),
      normal({ id: 6, deviceName: "nas", kind: "nx_burst", subject: "" }),
      normal({ id: 7, deviceName: "mac", kind: "domain_burst", subject: "" }),
    ],
  );
  render(<Signals />);
  const row = within(await screen.findByRole("row", { name: /^192/ }));
  expect(
    within(screen.getByRole("row", { name: /^mac/ })).getByText(
      "bursts of many domains",
    ),
  ).toBeInTheDocument();
  expect(row.getByText("New destination")).toBeInTheDocument();
  expect(row.getByText("updates.invalid")).toHaveClass("mono");
  expect(row.getByText(/^20 Dec.* 08:30$/)).toBeInTheDocument();
  expect(
    within(screen.getByRole("row", { name: /^nas/ })).getByText(
      "bursts of names that do not exist",
    ),
  ).toBeInTheDocument();

  await press("Remove New destination, updates.invalid on 192.168.1.60");
  await press("Yes");
  await waitFor(() =>
    expect(screen.queryByText("updates.invalid")).not.toBeInTheDocument(),
  );
  expect(screen.getByText("nas")).toBeInTheDocument();
  expect(backend.calls).toContain("DELETE normals/5");
});

test("a failed action says why and can be tried again", async () => {
  const backend = stubBackend([signal()], [normal()]);
  backend.failing = true;
  render(<Signals />);
  await press(`Dismiss: ${beacon}`);
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "database is locked",
  );
  const dismiss = screen.getByRole("button", { name: `Dismiss: ${beacon}` });
  await waitFor(() => expect(dismiss).toBeEnabled());

  await press("Remove New destination, updates.invalid on 192.168.1.60");
  await press("Yes");
  await waitFor(() => expect(screen.getAllByRole("alert")).toHaveLength(2));
  expect(screen.getByText("updates.invalid")).toBeInTheDocument();
});

test("a list that cannot be loaded says why, once", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => Promise.reject(new TypeError("Failed to fetch"))),
  );
  render(<Signals />);
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Homeguard is not answering.",
  );
});
