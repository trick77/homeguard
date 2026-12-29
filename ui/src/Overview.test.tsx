import { act, render, screen, within } from "@testing-library/react";

import type { Incident, Overview as OverviewData, Signal } from "./api";
import { Overview } from "./Overview";
import { announcePauseChanged } from "./ui";

const minutesAgo = (minutes: number) =>
  new Date(Date.now() - minutes * 60_000 - 10_000).toISOString();
const day = 24 * 60;

const incident = (change: Partial<Incident> = {}): Incident => ({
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
  count: 37,
  firstSeen: minutesAgo(40),
  lastSeen: minutesAgo(4),
  passed: false,
  muted: false,
  ...change,
});

/** As the server sends it: no list and no name behind it. */
const behaviour = (change: Partial<Incident> = {}) =>
  incident({
    id: 9,
    kind: "behaviour",
    indicator: "behaviour",
    listId: 0,
    listName: "",
    lastSeen: minutesAgo(2),
    ...change,
  });

const signal: Signal = {
  id: 4,
  deviceId: 1,
  deviceName: "garden-camera",
  deviceIp: "192.168.1.52",
  kind: "nx_burst",
  subject: "",
  reason: "Asked for 47 names that do not exist within 10 minutes.",
  state: "open",
  count: 1,
  firstSeen: minutesAgo(9),
  lastSeen: minutesAgo(9),
  incidentId: null,
  registeredAt: null,
  verdict: null,
  damped: false,
};

const summary: NonNullable<OverviewData["summary"]> = {
  week: "2025-12-29",
  text: "",
  facts: {
    queries: 312_480,
    adBlocked: 61_002,
    threatBlocked: 0,
    incidentsOpened: 2,
    incidentsResolved: 1,
    signals: 9,
    dampedSignals: 4,
    newDevices: 3,
  },
};

const calm: OverviewData = {
  state: "calm",
  pausedUntil: null,
  pausedPolicies: [],
  checks: [
    { id: "blocking", state: "ok", text: "Blocking: on" },
    { id: "names", state: "ok", text: "Names: no lookup of a known threat" },
    { id: "lists", state: "warn", text: "Lists: 1 download failed" },
  ],
  reasons: [],
  openIncidents: [],
  openIncidentCount: 0,
  openBehaviourIncidentCount: 0,
  openDeviceCount: 0,
  openSignalCount: 0,
  signalDeviceCount: 0,
  latestSignal: null,
  dampedSignalCount: 0,
  summary: null,
  learningDevices: 0,
  watchedDevices: 2,
  hours: Array.from({ length: 24 }, (_, index) => ({
    hour: new Date(2026, 11, 27, index).toISOString(),
    allowed: 100,
    adBlocked: 10,
    threatBlocked: 0,
    cached: 60,
  })),
  totals: {
    queries: 48_211,
    adBlocked: 9_874,
    threatBlocked: 0,
    cached: 29_409,
  },
  topDevices: [
    { id: 1, name: "tv", ip: "192.168.1.21", queries: 200, blocked: 68 },
    { id: 2, name: "", ip: "192.168.1.99", queries: 10, blocked: 0 },
  ],
  topBlocked: [
    { name: "ads.example", class: "ads", count: 2_114 },
    { name: "update-node7.invalid", class: "threat", count: 37 },
  ],
  upstreams: [
    { address: "192.0.2.53:853", encrypted: true },
    { address: "198.51.100.53:53", encrypted: false },
  ],
  lists: { total: 5, current: 5, failed: 0 },
  dropped: 0,
  lastThreatAt: minutesAgo(12 * day),
  version: "0.2.0",
  startedAt: minutesAgo(day),
};

function show(change: Partial<OverviewData> = {}) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => Response.json({ ...calm, ...change })),
  );
  return render(<Overview />);
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

const headline = (name: string) =>
  screen.findByRole("heading", { level: 1, name });

test("old data does not read as calm while nothing answers", async () => {
  // Only the clock: the waits need real timers.
  vi.useFakeTimers({ toFake: ["Date"], now: new Date(2026, 11, 27, 14, 32) });
  show();
  await headline("No anomalies detected.");
  const answer = vi.mocked(fetch).getMockImplementation()!;

  vi.setSystemTime(new Date(2026, 11, 27, 14, 40));
  vi.mocked(fetch).mockRejectedValue(new TypeError("Failed to fetch"));
  act(() => announcePauseChanged()); // asks at once
  const head = await headline("Homeguard is not answering.");
  expect(head.querySelector(".dot")).toHaveClass("warn");
  expect(
    screen.getByText(
      "Last answer at 14:32. What is shown below may be out of date.",
    ),
  ).toBeInTheDocument();
  expect(screen.queryByText("No anomalies detected.")).not.toBeInTheDocument();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  expect(screen.getByText("No open incidents.")).toBeInTheDocument();

  vi.mocked(fetch).mockImplementation(answer);
  act(() => announcePauseChanged());
  await headline("No anomalies detected.");
  expect(screen.queryByText(/^Last answer at/)).not.toBeInTheDocument();
});

test("names each profile that is paused, and only then", async () => {
  const soon = new Date(Date.now() + 5 * 60_000);
  const { unmount } = show({
    pausedPolicies: [
      { id: 2, name: "Kids", pausedUntil: soon.toISOString() },
      { id: 3, name: "Guests", pausedUntil: "2020-03-04T12:00:00Z" },
    ],
  });
  await headline("No anomalies detected.");
  const [kids, guests] = [...screen.getByRole("status").children];
  expect(kids).toHaveTextContent(
    /^Profile Kids is paused until (\d+ \w+ )?\d\d:\d\d\.$/,
  );
  expect(guests).toHaveTextContent(
    /^Profile Guests is paused until 4 Mar 2020 \d\d:\d\d\.$/,
  );
  unmount();
  show();
  await headline("No anomalies detected.");
  expect(screen.queryByText(/is paused until/)).not.toBeInTheDocument();
});

test("calm", async () => {
  const { container } = show();
  expect(screen.getByText("Loading …")).toBeInTheDocument();
  expect(await headline("No anomalies detected.")).toBeInTheDocument();
  expect(
    screen.getByText("No threat for 12 days. 5 of 5 lists up to date."),
  ).toBeInTheDocument();
  expect(screen.getByText("No open incidents.")).toBeInTheDocument();
  expect(container.querySelector("h1 .dot")).toHaveClass("ok");
  expect(
    screen.getByText("Lists: 1 download failed").previousSibling,
  ).toHaveClass("warn");
  expect(
    screen.getByText(/^48,211 queries/, { selector: "p" }),
  ).toHaveTextContent(
    "48,211 queries, 9,874 ads blocked, no threats, 61% from cache",
  );
  expect(screen.queryByText(/dropped/)).not.toBeInTheDocument();
  expect(screen.getByText(/^Version 0\.2\.0, started/)).toBeInTheDocument();
});

test("calm without any threat ever, and right after one", async () => {
  const { unmount } = show({ lastThreatAt: null });
  expect(await screen.findByText(/^No threat seen so far\./)).toBeVisible();
  unmount();
  show({ lastThreatAt: new Date().toISOString() });
  expect(
    await screen.findByText(/^The last threat was just now\./),
  ).toBeVisible();
});

test("degraded names its reasons", async () => {
  const { container } = show({
    state: "degraded",
    reasons: ["no threat list is switched on", "Log entries were dropped."],
    lists: { total: 5, current: 4, failed: 1 },
    dropped: 312,
  });
  expect(await headline("Detection is limited.")).toBeInTheDocument();
  expect(container.querySelector("h1 .dot")).toHaveClass("warn");
  expect(
    screen.getByText(
      "No threat list is switched on. Log entries were dropped.",
    ),
  ).toBeInTheDocument();
  expect(
    screen.getByText("4 of 5 lists up to date, 1 download failed."),
  ).toBeInTheDocument();
  expect(
    screen.getByText("312 log entries dropped in the last hour."),
  ).toBeInTheDocument();
});

test("a pause is neither calm nor limited, and shows at once", async () => {
  const { container } = show();
  await headline("No anomalies detected.");
  const limited =
    "Rate limit: tv was slowed down, 120 queries dropped in the last 10 minutes";
  vi.mocked(fetch).mockImplementation(async () =>
    Response.json({
      ...calm,
      state: "paused",
      pausedUntil: minutesAgo(-30),
      checks: [
        { id: "blocking", state: "warn", text: "Blocking: paused" },
        { id: "rate_limit", state: "warn", text: limited },
      ],
    }),
  );
  act(() => announcePauseChanged());
  expect(await headline("Blocking is paused.")).toBeInTheDocument();
  expect(container.querySelector("h1 .dot")).toHaveClass("warn");
  expect(
    screen.getByText(
      "Nothing is blocked. Detection goes on and threats are still reported. Safe Search stays on.",
    ),
  ).toBeInTheDocument();
  for (const text of ["Blocking: paused", limited])
    expect(screen.getByText(text).previousSibling).toHaveClass("warn");
  expect(screen.queryByText("No anomalies detected.")).not.toBeInTheDocument();
  expect(screen.queryByText("Detection is limited.")).not.toBeInTheDocument();
});

test("open signals are a notice with the latest one", async () => {
  const { container, unmount } = show({
    state: "notice",
    openSignalCount: 2,
    signalDeviceCount: 1,
    latestSignal: signal,
    checks: [
      {
        id: "behaviour",
        state: "warn",
        text: "Behaviour: 2 signals on 1 device",
      },
    ],
  });
  expect(
    await headline("Nothing blocked, but 2 things look unusual."),
  ).toBeInTheDocument();
  expect(container.querySelector("h1 .dot")).toHaveClass("warn");
  const all = screen.getByRole("link", { name: "All signals" });
  expect(all).toHaveAttribute("href", "/signals");
  expect(all.parentElement).toHaveTextContent(
    "garden-camera: Asked for 47 names that do not exist within 10 minutes. All signals",
  );
  expect(
    screen.getByText("Behaviour: 2 signals on 1 device").previousSibling,
  ).toHaveClass("warn");
  expect(screen.queryByText("No anomalies detected.")).not.toBeInTheDocument();
  unmount();

  show({
    state: "notice",
    openSignalCount: 1,
    signalDeviceCount: 1,
    latestSignal: { ...signal, deviceName: "" },
    reasons: ["no threat list is switched on"],
  });
  expect(
    await headline("Nothing blocked, but 1 thing looks unusual."),
  ).toBeInTheDocument();
  expect(screen.getByText(/^192\.168\.1\.52: Asked for/)).toBeInTheDocument();
  expect(screen.getByText("No threat list is switched on.")).toHaveClass(
    "text-ochre",
  );
});

test("alarm with unusual behaviour only", async () => {
  const { unmount } = show({
    state: "alarm",
    openIncidents: [behaviour()],
    openIncidentCount: 1,
    openBehaviourIncidentCount: 1,
    openDeviceCount: 1,
  });
  expect(
    await headline("garden-camera shows several unusual signals."),
  ).toBeInTheDocument();
  const cells = screen.getByRole("link", { name: "View" }).closest("tr")!.cells;
  expect(cells[1]).toHaveTextContent(/^Unusual behaviour$/);
  // A card leaves out what is empty.
  expect(cells[2]).toBeEmptyDOMElement();
  unmount();

  show({
    state: "alarm",
    openIncidents: [behaviour(), behaviour({ id: 10, deviceId: 2 })],
    openIncidentCount: 2,
    openBehaviourIncidentCount: 2,
    openDeviceCount: 2,
  });
  expect(
    await headline("2 devices show several unusual signals."),
  ).toBeInTheDocument();
});

test("alarm with unusual behaviour and known threats", async () => {
  const { unmount } = show({
    state: "alarm",
    // The answer lists only the latest, the threat is not among them.
    openIncidents: [behaviour(), behaviour({ id: 10, deviceId: 2 })],
    openIncidentCount: 3,
    openBehaviourIncidentCount: 2,
    openDeviceCount: 3,
  });
  expect(await headline("3 devices need attention.")).toBeInTheDocument();
  unmount();

  // On one device the known threat wins, although the other is newer.
  show({
    state: "alarm",
    openIncidents: [behaviour(), incident()],
    openIncidentCount: 2,
    openBehaviourIncidentCount: 1,
    openDeviceCount: 1,
  });
  expect(
    await headline("garden-camera is asking for a known threat."),
  ).toBeInTheDocument();
});

test("alarm with one incident links to it", async () => {
  const { container } = show({
    state: "alarm",
    openIncidents: [incident()],
    openIncidentCount: 1,
    openDeviceCount: 1,
    totals: { ...calm.totals, threatBlocked: 37 },
  });
  expect(
    await headline("garden-camera is asking for a known threat."),
  ).toBeInTheDocument();
  expect(container.querySelector("h1 .dot")).toHaveClass("bad");
  expect(
    screen.getByText("garden-camera, last 4 minutes ago. 1 open incident."),
  ).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "View" })).toHaveAttribute(
    "href",
    "/incidents?id=7",
  );
  expect(screen.getByText("37 threats blocked")).toBeInTheDocument();
});

test("an open incident is a card on a narrow page", async () => {
  show({
    state: "alarm",
    openIncidents: [incident()],
    openIncidentCount: 1,
    openDeviceCount: 1,
  });
  const view = await screen.findByRole("link", { name: "View" });
  // The stylesheet stacks a table of this class, and forgets one with a width.
  expect(view.closest("table")).toHaveAttribute("class", "t cards");
  const cells = [...view.closest("tr")!.cells];
  expect(cells.map((cell) => cell.dataset.label)).toEqual([
    undefined,
    undefined,
    "List",
    "Count",
    "First seen",
    "Last seen",
    undefined,
  ]);
  const areas = cells.map(
    (cell) => /grid-area:(\w+)/.exec(cell.className)?.[1],
  );
  expect(areas).toEqual([
    "device",
    "name",
    "list",
    "count",
    "first",
    "last",
    "details",
  ]);
});

test("alarm with decoy names", async () => {
  const decoy = (change: Partial<Incident> = {}) =>
    incident({ origin: "decoy", indicator: "nas-backup", ...change });
  const other = decoy({ id: 8, deviceId: 2 });
  const known = incident({ id: 10 });
  for (const [openIncidents, count, devices, title] of [
    [[decoy()], 1, 1, "garden-camera asked for a decoy name."],
    [[decoy(), behaviour()], 2, 1, "garden-camera asked for a decoy name."],
    [[decoy(), other], 2, 1, "garden-camera asked for decoy names."],
    [[decoy(), other], 2, 2, "2 devices asked for decoy names."],
    // A known threat is among them, or may be among those cut off.
    [[decoy(), known], 2, 1, "garden-camera is asking for known threats."],
    [[decoy()], 2, 1, "garden-camera is asking for known threats."],
  ] as const) {
    const { unmount } = show({
      state: "alarm",
      openIncidents: [...openIncidents],
      openIncidentCount: count,
      openBehaviourIncidentCount: openIncidents.filter(
        ({ kind }) => kind === "behaviour",
      ).length,
      openDeviceCount: devices,
    });
    expect(await headline(title)).toBeInTheDocument();
    unmount();
  }
});

test("alarm with names asked for before they were listed", async () => {
  const earlier = (change: Partial<Incident> = {}) =>
    incident({ origin: "lookback", ...change });
  const other = earlier({ id: 8, deviceId: 2 });
  const decoy = incident({ id: 9, origin: "decoy" });
  const one = "asked for a name that is now on a threat list.";
  const several = "asked for names that are now on a threat list.";
  for (const [openIncidents, count, devices, title] of [
    [[earlier()], 1, 1, `garden-camera ${one}`],
    [[earlier(), behaviour()], 2, 1, `garden-camera ${one}`],
    [[earlier(), other], 2, 1, `garden-camera ${several}`],
    [[earlier(), other], 2, 2, `2 devices ${several}`],
    // Another kind is among them, or may be among those cut off.
    [[earlier(), decoy], 2, 1, "garden-camera is asking for known threats."],
    [[earlier()], 2, 1, "garden-camera is asking for known threats."],
  ] as const) {
    const { unmount } = show({
      state: "alarm",
      openIncidents: [...openIncidents],
      openIncidentCount: count,
      openBehaviourIncidentCount: openIncidents.filter(
        ({ kind }) => kind === "behaviour",
      ).length,
      openDeviceCount: devices,
    });
    expect(await headline(title)).toBeInTheDocument();
    unmount();
  }
});

test("alarm with several incidents of one device", async () => {
  show({
    state: "alarm",
    openIncidents: [incident(), incident({ id: 8, indicator: "b.invalid" })],
    openIncidentCount: 2,
    openDeviceCount: 1,
  });
  expect(
    await headline("garden-camera is asking for known threats."),
  ).toBeInTheDocument();
});

test("alarm with several devices names the latest below", async () => {
  show({
    state: "alarm",
    openIncidents: [
      incident(),
      incident({
        id: 8,
        deviceId: 2,
        deviceName: "",
        deviceIp: "192.168.1.34",
        lastSeen: minutesAgo(1),
      }),
    ],
    // More than the answer lists.
    openIncidentCount: 35,
    openDeviceCount: 9,
  });
  expect(
    await headline("9 devices are asking for known threats."),
  ).toBeInTheDocument();
  expect(
    screen.getByText("192.168.1.34, last 1 minute ago. 35 open incidents."),
  ).toBeInTheDocument();
});

test("an alarm still says that detection is limited", async () => {
  show({
    state: "alarm",
    reasons: ["Log entries were dropped in the last hour"],
    openIncidents: [incident()],
    openIncidentCount: 1,
    openDeviceCount: 1,
  });
  expect(
    await screen.findByText("Log entries were dropped in the last hour."),
  ).toHaveClass("text-ochre");
});

test("lists devices, names and upstreams", async () => {
  show();
  const row = async (name: RegExp) =>
    within(await screen.findByRole("row", { name }));
  expect((await row(/^tv/)).getByText("34%")).toBeInTheDocument();
  expect((await row(/^192\.168\.1\.99/)).getByText("0%")).toBeInTheDocument();
  expect((await row(/^ads\.example/)).getByText("Ads & tracking")).toHaveClass(
    "muted",
  );
  expect((await row(/^update-node7/)).getByText("Threat")).toHaveClass("bad");
  expect((await row(/^update-node7/)).getByText("37")).toHaveClass(
    "text-danger-ink",
  );
  expect((await row(/^ads\.example/)).getByText("2,114")).not.toHaveClass(
    "text-danger-ink",
  );
  expect(screen.getByText("192.0.2.53:853").parentElement).toHaveTextContent(
    "encrypted",
  );
  expect(screen.getByText("198.51.100.53:53").parentElement).toHaveTextContent(
    "not encrypted",
  );
});

test("last week in figures, Monday to Sunday", async () => {
  show({ summary });
  const week = within(await screen.findByRole("region", { name: "Last week" }));
  // Across a turn of the year, whatever year it is now.
  expect(week.getByText(/^29 Dec 2025 to 4 Jan( 2026)?$/)).toBeInTheDocument();
  const figures = week
    .getAllByRole("term")
    .map((term) => [term.textContent, term.nextSibling?.textContent]);
  expect(figures).toEqual([
    ["Recorded lookups", "312,480"],
    ["Ads blocked", "61,002"],
    ["Threats blocked", "0"],
    ["New devices", "3"],
    ["Incidents opened", "2"],
    ["Incidents resolved", "1"],
    ["Signals", "9"],
    ["Signals rated likely harmless", "4"],
  ]);
  expect(week.getByText("Threats blocked").nextSibling).not.toHaveClass(
    "text-danger-ink",
  );
  expect(week.queryByText("Written by a model")).not.toBeInTheDocument();
});

test("last week with the model's paragraph and a blocked threat", async () => {
  show({
    summary: {
      ...summary,
      text: "A quiet week with three new devices.",
      facts: { ...summary.facts, threatBlocked: 5 },
    },
  });
  const text = await screen.findByText("A quiet week with three new devices.");
  expect(text.nextSibling).toHaveTextContent("Written by a model");
  const week = within(screen.getByRole("region", { name: "Last week" }));
  expect(week.getByText("Threats blocked").nextSibling).toHaveClass(
    "text-danger-ink",
  );
});

test("no last week before the first summary", async () => {
  show();
  await headline("No anomalies detected.");
  expect(screen.queryByText("Last week")).not.toBeInTheDocument();
});

test("a fresh start has empty panels", async () => {
  show({
    topDevices: [],
    topBlocked: [],
    upstreams: [],
    checks: [],
    lists: { total: 0, current: 0, failed: 0 },
  });
  expect(await screen.findByText("No queries yet.")).toBeInTheDocument();
  expect(screen.getByText("Nothing blocked yet.")).toBeInTheDocument();
  expect(screen.getByText("No upstream is set.")).toBeInTheDocument();
  expect(screen.getByText("No list is switched on.")).toBeInTheDocument();
});

test("shows why nothing could be loaded", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () =>
      Response.json({ error: "database is locked" }, { status: 500 }),
    ),
  );
  render(<Overview />);
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "database is locked",
  );
  expect(screen.queryByText("Loading …")).not.toBeInTheDocument();
});
