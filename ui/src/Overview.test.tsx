import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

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
    blocked: 61_002,
    threatBlocked: 0,
    incidentsOpened: 2,
    incidentsResolved: 1,
    signals: 9,
    dampedSignals: 4,
    newDevices: 3,
  },
};

const engine: OverviewData["engine"] = {
  perMinute: [6, 7, 10],
  cacheEntries: 2_140,
  cacheSize: 10_000,
  cacheBytes: 1_912_000,
  cacheHistory: [1_400_000, 1_912_000],
  upstreamMedianMs: 20,
  upstreamP95Ms: 50,
  upstreamHours: [20, null, 10],
  logQueries: 386_790,
  logSince: new Date(2020, 10, 30, 12).toISOString(),
  logDays: [100, 200],
  databaseBytes: 74_000_000,
};

const calm: OverviewData = {
  state: "calm",
  pausedUntil: null,
  pausedPolicies: [],
  checks: [
    { id: "blocking", state: "ok", text: "Blocking: on" },
    { id: "names", state: "ok", text: "Names: no lookup of a known threat" },
    { id: "lists", state: "ok", text: "Lists: 5 of 5 up to date" },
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
  suggestions: [],
  suggestionCount: 0,
  steps: Array.from({ length: 144 }, (_, index) => ({
    start: new Date(2026, 11, 27, 0, 10 * index).toISOString(),
    allowed: 100,
    blocked: 10,
    threatBlocked: 0,
    cached: 60,
    estimated: false,
  })),
  stepMinutes: 10,
  totals: {
    queries: 48_211,
    blocked: 9_874,
    threatBlocked: 0,
    cached: 29_409,
  },
  topDevices: [
    { id: 1, name: "tv", ip: "192.168.1.21", queries: 200, blocked: 68 },
    { id: 2, name: "", ip: "192.168.1.99", queries: 10, blocked: 0 },
  ],
  topBlocked: [
    { name: "ads.example", class: "nuisance", count: 2_114 },
    { name: "update-node7.invalid", class: "threat", count: 37 },
  ],
  publicAddress: {
    keySet: true,
    failing: false,
    addresses: [{ address: "203.0.113.24", threat: "clean", feedCount: 0 }],
    network: null,
    networkFailing: false,
    checkedAt: minutesAgo(180),
  },
  upstreams: [
    { address: "192.0.2.53:853", encrypted: true },
    { address: "198.51.100.53:53", encrypted: false },
  ],
  lists: { total: 5, current: 5, failed: 0, rules: 412_806 },
  engine,
  marks: [],
  dropped: 0,
  lastThreatAt: minutesAgo(12 * day),
  version: "0.2.0",
  newVersion: "",
  startedAt: minutesAgo(3 * day),
};

const noModel = "No model is set up, signals are not rated";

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

/** The status line that begins with this title. */
const line = async (title: string) =>
  (await screen.findByText(title, { selector: "b" })).closest("p")!;
const noLine = (title: string) =>
  expect(screen.queryByText(title, { selector: "b" })).not.toBeInTheDocument();
const tile = (name: string) => screen.findByRole("group", { name });
const cards = () =>
  within(screen.getByRole("region", { name: "Open incidents" })).queryAllByRole(
    "article",
  );
/** What shows of the checks without opening them. */
const visibleChecks = () =>
  [...document.querySelectorAll(".status > ul > li")].map(
    (item) => item.textContent,
  );

const suggestion = (
  change: Partial<OverviewData["suggestions"][number]> = {},
): OverviewData["suggestions"][number] => ({
  id: 5,
  name: "",
  address: "fd00:1::3",
  sameAs: { id: 2, name: "pc", lastSeen: minutesAgo(5), why: "lookups" },
  sameAddress: "192.168.1.20",
  held: false,
  ...change,
});

test("asks whether two devices are one, and takes the answer", async () => {
  let suggestions = [
    suggestion(),
    suggestion({
      id: 6,
      name: "Living room",
      address: "fd00:1::4",
      held: true,
      sameAs: { id: 2, name: "pc", lastSeen: minutesAgo(5), why: "address" },
    }),
  ];
  const calls: string[] = [];
  let refusal = "";
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      if (!init?.method || init.method === "GET")
        return Response.json({ ...calm, suggestions, suggestionCount: 4 });
      calls.push(`${init.method} ${url}`);
      if (refusal) return Response.json({ error: refusal }, { status: 409 });
      suggestions = suggestions.slice(1);
      return new Response(null, { status: 204 });
    }),
  );
  render(<Overview />);
  const section = await screen.findByRole("region", { name: "Same device?" });
  expect(section).toHaveTextContent(
    "fd00:1::3 is probably pc (last seen 5 minutes ago).Both look up the same rare names at the same moment. Merge them unless you own two of the same model. pc's profile then counts for both. This cannot be undone.",
  );
  expect(section).toHaveTextContent(
    "Living room is probably pc (last seen 5 minutes ago).pc says it also uses an address of this device. A merge would change their settings. Review under Devices",
  );
  expect(
    within(section).getByRole("link", { name: "All 4 suggestions" }),
  ).toHaveAttribute("href", "/devices");
  // What a merge changes for a held one is said there.
  expect(
    within(section).getByRole("link", { name: "Review under Devices" }),
  ).toHaveAttribute("href", "/devices");
  expect(within(section).getAllByRole("button")).toHaveLength(2);

  const merge = () =>
    fireEvent.click(
      screen.getByRole("button", { name: "Yes, merge fd00:1::3 into pc" }),
    );
  refusal = "no such device";
  merge();
  expect(await within(section).findByRole("alert")).toHaveTextContent(refusal);
  refusal = "";
  merge();
  await waitFor(() =>
    expect(section).not.toHaveTextContent("fd00:1::3 is probably pc"),
  );
  expect(calls).toHaveLength(2);
  expect(calls[1]).toMatch(/^POST .*devices\/5\/merge$/);
});

test("a suggestion is declined, and without any there is no section", async () => {
  const calls: string[] = [];
  let suggestions = [suggestion()];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      if (init?.method === "DELETE") {
        calls.push(url);
        suggestions = [];
        return new Response(null, { status: 204 });
      }
      return Response.json({
        ...calm,
        suggestions,
        suggestionCount: suggestions.length,
      });
    }),
  );
  render(<Overview />);
  fireEvent.click(
    await screen.findByRole("button", {
      name: "No, different device: fd00:1::3 is not pc",
    }),
  );
  await waitFor(() =>
    expect(
      screen.queryByRole("region", { name: "Same device?" }),
    ).not.toBeInTheDocument(),
  );
  expect(calls).toHaveLength(1);
  expect(calls[0]).toMatch(/devices\/5\/same-as$/);
});

test("the page has a name, and its state no full stop", async () => {
  show();
  expect(screen.getByText("Loading …")).toBeInTheDocument();
  expect(await line("No anomalies detected")).toHaveTextContent(
    /^No anomalies detected No threat for 12 days$/,
  );
  expect(
    screen.getByRole("heading", { level: 1, name: "Overview" }),
  ).toHaveClass("sr-only");
  expect(screen.queryByText("Loading …")).not.toBeInTheDocument();
});

test("old data does not read as calm while nothing answers", async () => {
  // Only the clock: the waits need real timers.
  vi.useFakeTimers({ toFake: ["Date"], now: new Date(2026, 11, 27, 14, 32) });
  show();
  await line("No anomalies detected");
  // All are fine: nothing to look up.
  expect(screen.queryByText("All checks")).not.toBeInTheDocument();
  const answer = vi.mocked(fetch).getMockImplementation()!;

  vi.setSystemTime(new Date(2026, 11, 27, 14, 40));
  vi.mocked(fetch).mockRejectedValue(new TypeError("Failed to fetch"));
  act(() => announcePauseChanged()); // asks at once
  const outage = await line("Homeguard is not answering");
  expect(outage.querySelector(".dot")).toHaveClass("warn");
  expect(outage).toHaveTextContent(
    "Last answer at 14:32. What is shown may be out of date",
  );
  noLine("No anomalies detected");
  expect(screen.getByText("All checks")).toBeInTheDocument();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  expect(await tile("Queries")).toHaveTextContent("48,211");

  vi.mocked(fetch).mockImplementation(answer);
  act(() => announcePauseChanged());
  await line("No anomalies detected");
  expect(screen.queryByText(/^Last answer at/)).not.toBeInTheDocument();
});

test("names each profile that is paused, and only then", async () => {
  const soon = new Date(Date.now() + 5 * 60_000);
  const { unmount } = show({
    pausedPolicies: [
      { id: 2, name: "Kids", pausedUntil: soon.toISOString() },
      { id: 3, name: "Guests", pausedUntil: "2020-03-04T12:00:00Z" },
    ],
    checks: [
      {
        id: "blocking",
        state: "warn",
        text: "Blocking is paused for 2 profiles.",
      },
    ],
  });
  await line("No anomalies detected");
  const [kids, guests] = [...screen.getByRole("status").children];
  expect(kids).toHaveTextContent(
    /^Profile Kids is paused until (\d+ \w+ )?\d\d:\d\d$/,
  );
  expect(guests).toHaveTextContent(
    /^Profile Guests is paused until 4 Mar 2020 \d\d:\d\d$/,
  );
  // Said already.
  expect(visibleChecks()).toEqual([]);
  unmount();
  show();
  await line("No anomalies detected");
  expect(screen.queryByText(/is paused until/)).not.toBeInTheDocument();
});

test("calm without any threat ever, and right after one", async () => {
  const { unmount } = show({ lastThreatAt: null });
  expect(await line("No anomalies detected")).toHaveTextContent(
    "No threat seen so far",
  );
  expect(await tile("Threats blocked")).toHaveTextContent("0none so far");
  unmount();
  show({ lastThreatAt: new Date().toISOString() });
  expect(await line("No anomalies detected")).toHaveTextContent(
    "The last threat was just now",
  );
});

test("the checks open on a click and close outside or with Escape", async () => {
  const { container } = show({
    checks: [
      ...calm.checks.slice(0, 2),
      { id: "lists", state: "warn", text: "Lists: 1 download failed" },
    ],
  });
  const summary = await screen.findByText("All checks");
  const checks = container.querySelector("details")!;
  expect(
    within(checks).getAllByRole("listitem", { hidden: true }),
  ).toHaveLength(3);
  checks.open = true;
  // The listener comes with an effect, which may run after the text shows.
  await waitFor(() => {
    fireEvent.pointerDown(document.body);
    expect(checks.open).toBe(false);
  });
  checks.open = true;
  fireEvent.pointerDown(summary);
  expect(checks.open).toBe(true);
  fireEvent.keyDown(summary, { key: "Escape" });
  expect(checks.open).toBe(false);
});

test("a check that is not fine shows without opening them", async () => {
  show({
    checks: [
      ...calm.checks.slice(0, 2),
      { id: "lists", state: "warn", text: "Lists: 1 download failed" },
    ],
  });
  await screen.findByText("All checks");
  expect(visibleChecks()).toEqual(["Lists: 1 download failed"]);
  expect(document.querySelector(".status > ul .dot")).toHaveClass("warn");
});

test("degraded names its reasons", async () => {
  show({
    state: "degraded",
    reasons: ["no threat list is switched on", "Log entries were dropped."],
    lists: { ...calm.lists, current: 4, failed: 1 },
    dropped: 312,
  });
  const limited = await line("Detection is limited");
  expect(limited.querySelector(".dot")).toHaveClass("warn");
  expect(limited).toHaveTextContent(
    /No threat list is switched on\. Log entries were dropped$/,
  );
  noLine("No anomalies detected");
  expect(within(limited).queryByRole("link")).not.toBeInTheDocument();
  expect(screen.queryByText("All checks")).not.toBeInTheDocument();
  expect(await tile("Running for")).toHaveTextContent(
    "312 log entries dropped",
  );
  // Nobody knows that nothing is unusual.
  expect(await tile("Open signals")).toHaveTextContent("0detection is limited");
});

test("a missing model links to its settings", async () => {
  show({ state: "degraded", reasons: [noModel] });
  const limited = within(await line("Detection is limited"));
  expect(limited.getByRole("link", { name: "Set up a model" })).toHaveAttribute(
    "href",
    "/settings?tab=detection",
  );
});

test.each(["calm", "paused", "notice", "alarm", "degraded"] as const)(
  "%s says that detection is limited, every reason with it",
  async (state) => {
    show({ state, reasons: [noModel, "Log entries were dropped"] });
    expect(await line("Detection is limited")).toHaveTextContent(
      `${noModel}. Log entries were dropped Set up a model`,
    );
    noLine("No anomalies detected");
    noLine("Detection is running");
  },
);

test("an outage does not hide that detection was limited", async () => {
  show({ state: "degraded", reasons: [noModel] });
  await line("Detection is limited");
  vi.mocked(fetch).mockRejectedValue(new TypeError("Failed to fetch"));
  act(() => announcePauseChanged());
  await line("Homeguard is not answering");
  expect(await line("Detection is limited")).toHaveTextContent(noModel);
});

test("a pause is neither calm nor limited, and shows at once", async () => {
  show();
  await line("No anomalies detected");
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
  const paused = await line("Blocking is paused");
  expect(paused.querySelector(".dot")).toHaveClass("warn");
  expect(paused).toHaveTextContent(
    "Nothing is blocked. Detection goes on and threats are still reported. Safe Search stays on",
  );
  // The line says the first one itself.
  expect(visibleChecks()).toEqual([limited]);
  noLine("No anomalies detected");
  noLine("Detection is limited");
});

test("a pause shows beside a worse state as well", async () => {
  show({
    state: "degraded",
    reasons: [noModel],
    pausedUntil: minutesAgo(-30),
    checks: [{ id: "blocking", state: "warn", text: "Blocking: paused" }],
  });
  await line("Detection is limited");
  expect(visibleChecks()).toEqual(["Blocking: paused"]);
});

test("open signals are a notice with the latest one", async () => {
  const { unmount } = show({
    state: "notice",
    openSignalCount: 2,
    signalDeviceCount: 1,
    latestSignal: signal,
    checks: [
      {
        id: "behaviour",
        state: "warn",
        text: "Behaviour: 2 signals on 1 device, 3 rated likely harmless",
      },
    ],
  });
  const notice = await line("2 unusual signals");
  expect(notice.querySelector(".dot")).toHaveClass("warn");
  expect(notice).toHaveTextContent(
    "garden-camera: Asked for 47 names that do not exist within 10 minutes All signals",
  );
  expect(within(notice).getByRole("link")).toHaveAttribute("href", "/signals");
  // Damped ones do not count, the check tells of them.
  expect(await tile("Open signals")).toHaveTextContent("2garden-camera");
  expect(
    screen.getByText(/3 rated likely harmless$/).closest("details"),
  ).toBeInTheDocument();
  noLine("No anomalies detected");
  noLine("Detection is limited");
  unmount();

  show({
    state: "notice",
    openSignalCount: 3,
    signalDeviceCount: 2,
    latestSignal: { ...signal, deviceName: "" },
  });
  expect(await line("3 unusual signals")).toHaveTextContent(
    "192.168.1.52: Asked for",
  );
  expect(await tile("Open signals")).toHaveTextContent("3on 2 devices");
});

test("without an open incident there is no section for them", async () => {
  show();
  await line("No anomalies detected");
  expect(
    screen.queryByRole("region", { name: "Open incidents" }),
  ).not.toBeInTheDocument();
});

test("a known threat is a red card with its facts", async () => {
  show({
    state: "alarm",
    openIncidents: [incident()],
    openIncidentCount: 1,
    openDeviceCount: 1,
    checks: [
      { id: "names", state: "bad", text: "Names: 1 open incident on 1 device" },
    ],
  });
  expect(await line("Detection is running")).toHaveTextContent(
    "5 of 5 lists up to date",
  );
  const [card] = cards();
  expect(card).toHaveClass("incident");
  expect(card).not.toHaveClass("unusual");
  expect(card).toHaveTextContent("garden-camera192.168.1.52");
  expect(card).toHaveTextContent(
    "Asked for a known threat: update-node7.invalid",
  );
  expect(card).toHaveTextContent(
    /Blocked 37 times, first (\d+ \w+ )?\d\d:\d\d, on Botnet control servers/,
  );
  expect(card).toHaveTextContent("last 4 minutes ago");
  expect(
    within(card!).getByRole("link", { name: "View incident of garden-camera" }),
  ).toHaveAttribute("href", "/incidents?id=7");
  expect(screen.queryByText(/^All \d+ incidents$/)).not.toBeInTheDocument();
  // The card says it.
  expect(visibleChecks()).toEqual([]);
});

test("unusual behaviour is an ochre card, never a red one", async () => {
  show({
    state: "alarm",
    openIncidents: [behaviour({ deviceName: "" })],
    openIncidentCount: 1,
    openBehaviourIncidentCount: 1,
    openDeviceCount: 1,
  });
  await line("Detection is running");
  const [card] = cards();
  expect(card).toHaveClass("unusual");
  expect(card).toHaveTextContent(
    /^192\.168\.1\.52Shows several unusual signalsSeen 37 times, first/,
  );
  expect(card).not.toHaveTextContent(/threat|, on /);
});

test("a card says what was asked for and whether it got through", async () => {
  for (const [change, what, often] of [
    [{ passed: true }, "a known threat", "Asked 37 times, not blocked"],
    [{ count: 1 }, "a known threat", "Blocked 1 time,"],
    [
      { origin: "lookback" },
      "a name that is now on a threat list",
      "Asked 37 times, first",
    ],
  ] as [Partial<Incident>, string, string][]) {
    const { unmount } = show({
      state: "alarm",
      openIncidents: [incident(change)],
      openIncidentCount: 1,
      openDeviceCount: 1,
    });
    await line("Detection is running");
    const [card] = cards();
    expect(card).toHaveTextContent(`Asked for ${what}: update-node7.invalid`);
    expect(card).toHaveTextContent(often);
    unmount();
  }
});

test("a look-back find has the time the device asked", async () => {
  const found = {
    origin: "lookback",
    count: 1,
    firstSeen: minutesAgo(2),
    lastSeen: minutesAgo(2),
    askedAt: minutesAgo(12 * day),
  } as const;
  const alarm = { state: "alarm", openIncidentCount: 1 } as const;
  const { unmount } = show({ ...alarm, openIncidents: [incident(found)] });
  await line("Detection is running");
  expect(cards()[0]).toHaveTextContent(/last 12 days ago/);
  unmount();
  show({ ...alarm, openIncidents: [incident({ ...found, count: 2 })] });
  await line("Detection is running");
  expect(cards()[0]).toHaveTextContent(/last 2 minutes ago/);
});

test("three cards at most, known threats first, the counts beyond", async () => {
  show({
    state: "alarm",
    // The latest behaviour is newer than the threat.
    openIncidents: [
      behaviour({ id: 10 }),
      behaviour({ id: 11 }),
      behaviour({ id: 12 }),
      incident(),
    ],
    // More than the answer lists.
    openIncidentCount: 35,
    openBehaviourIncidentCount: 33,
    openDeviceCount: 9,
  });
  await line("Detection is running");
  expect(cards()).toHaveLength(3);
  expect(cards()[0]).toHaveTextContent("update-node7.invalid");
  const all = screen.getByRole("link", { name: "All 35 incidents" });
  expect(all).toHaveAttribute("href", "/incidents");
  expect(all.parentElement).toHaveTextContent(
    "on 9 devices, 2 known threats among them",
  );
});

test("what no card tells of shows as a check", async () => {
  show({
    state: "alarm",
    openIncidents: [behaviour()],
    openIncidentCount: 2,
    openBehaviourIncidentCount: 1,
    openDeviceCount: 2,
    checks: [
      { id: "names", state: "bad", text: "Names: 1 open incident on 1 device" },
      {
        id: "behaviour",
        state: "bad",
        text: "Behaviour: 1 device shows several signals",
      },
    ],
  });
  await line("Detection is running");
  expect(visibleChecks()).toEqual(["Names: 1 open incident on 1 device"]);
});

test("an incident counted but not listed is linked", async () => {
  show({ state: "alarm", openIncidentCount: 1, openDeviceCount: 1 });
  expect(
    await screen.findByRole("link", { name: "1 open incident" }),
  ).toHaveAttribute("href", "/incidents");
});

test("the tiles of the protection", async () => {
  show({
    // The running step has just begun.
    steps: calm.steps.map((step, index) =>
      index === 143 ? { ...step, allowed: 0, blocked: 0, cached: 0 } : step,
    ),
  });
  const queries = await tile("Queries");
  expect(queries).toHaveTextContent("Queries48,211last 24 hours");
  // 143 in fours, and flat: without the running one.
  const points = queries
    .querySelector("polyline")!
    .getAttribute("points")!
    .split(" ");
  expect(points).toHaveLength(36);
  expect(points[35]).toBe("80.0,10.0");
  const lately = within(screen.getByRole("region", { name: "Last 24 hours" }));
  expect(lately.getByText("Queries per 10 minutes")).toBeInTheDocument();
  expect(lately.getByRole("img")).toHaveAccessibleName(
    /^Queries per 10 minutes over the last 24 hours: 14,300 allowed/,
  );
  expect(await tile("Blocked")).toHaveTextContent("9,87420.5% of all queries");
  const threats = await tile("Threats blocked");
  expect(threats).toHaveTextContent("0last one 12 days ago");
  expect(threats.querySelector(".text-danger-ink")).toBeNull();
  expect(await tile("Open signals")).toHaveTextContent("0nothing unusual");
  expect(await tile("Devices")).toHaveTextContent("2all learned");
  expect(await tile("List rules")).toHaveTextContent(
    "413K5 of 5 lists up to date",
  );
});

test("a blocked threat is red, and devices may still learn", async () => {
  show({
    totals: { ...calm.totals, threatBlocked: 37 },
    learningDevices: 3,
    marks: [
      {
        at: minutesAgo(21),
        kind: "threat",
        deviceId: 1,
        deviceName: "tv",
        deviceIp: "",
        text: "asked for a known threat",
        blocked: true,
      },
      {
        at: minutesAgo(5),
        kind: "threat",
        deviceId: 1,
        deviceName: "tv",
        deviceIp: "",
        text: "let through by a pause",
        blocked: false,
      },
      {
        at: minutesAgo(3),
        kind: "signal",
        deviceId: 1,
        deviceName: "tv",
        deviceIp: "",
        text: "new destination",
        blocked: false,
      },
    ],
  });
  const threats = await tile("Threats blocked");
  expect(threats).toHaveTextContent("37last 21 minutes ago");
  expect(within(threats).getByText("37")).toHaveClass("text-danger-ink");
  expect(await tile("Devices")).toHaveTextContent("53 still learning");
});

test("the tiles of the engine", async () => {
  show();
  expect(await tile("Queries per minute")).toHaveTextContent(
    "7.7last 3 minutes",
  );
  expect(await tile("From cache")).toHaveTextContent("61%29,409 answers");
  expect(await tile("Cache size")).toHaveTextContent(
    "about 1.9 MB2,140 of 10,000 entries",
  );
  // A time class, never an exact figure.
  expect(await tile("Upstream answers in")).toHaveTextContent(
    "≤ 20 msmedian, 95% within 50 ms",
  );
  expect(await tile("Database")).toHaveTextContent(
    "74 MB386,790 queries since 30 Nov 2020",
  );
  expect(await tile("Running for")).toHaveTextContent(
    "3 daysno log entry dropped in the last hour",
  );
});

test("an upstream slower than the last class has no bound", async () => {
  show({
    engine: { ...engine, upstreamMedianMs: 5_001, upstreamP95Ms: 5_001 },
  });
  expect(await tile("Upstream answers in")).toHaveTextContent(
    "> 5 smedian, slowest > 5 s",
  );
});

test("a phone has six tiles", async () => {
  const { container } = show();
  await tile("Queries");
  expect(
    [...container.querySelectorAll(".tile:not(.wide)")].map((element) =>
      element.getAttribute("aria-label"),
    ),
  ).toEqual([
    "Queries",
    "Blocked",
    "Threats blocked",
    "Open signals",
    "Queries per minute",
    "Cache size",
  ]);
});

test("lists devices and names", async () => {
  show();
  const row = async (name: string) =>
    (await screen.findByText(name, { selector: ".bar-list *" })).closest("li")!;
  expect(await row("tv")).toHaveTextContent("tv 200 34%");
  expect(await row("192.168.1.99")).toHaveTextContent("192.168.1.99 10 0%");
  const ads = await row("ads.example");
  expect(ads).toHaveTextContent("ads.example 2,114 21.4%");
  expect(ads.querySelector(".text-danger-ink")).toBeNull();
  expect(ads.querySelector("i")).toHaveClass("bg-s1");
  const threat = await row("update-node7.invalid (threat)");
  expect(threat.querySelector(".text-danger-ink")).toBeInTheDocument();
  expect(threat.querySelector("i")).toHaveClass("bg-danger");

  expect(
    [...document.querySelectorAll(".bar-list a")].map((link) =>
      link.getAttribute("href"),
    ),
  ).toEqual([
    "/queries?device=1",
    "/queries?device=2",
    "/queries?result=blocked&q=%22ads.example%22",
    "/queries?result=threat_blocked&q=%22update-node7.invalid%22",
  ]);
});

test("the last line names the version and says whether the upstream answers", async () => {
  const upstream = (
    state: "ok" | "warn",
    text: string,
  ): Partial<OverviewData> => ({
    checks: [...calm.checks, { id: "upstream", state, text }],
  });
  const foot = async () =>
    (await screen.findByText(/^Version 0\.2\.0, started/)).closest("footer")!;
  const { unmount } = show(upstream("ok", "Upstream: answering"));
  expect(await foot()).toHaveTextContent(
    /^An upstream is answering 192\.0\.2\.53:853, encrypted; 198\.51\.100\.53:53, not encrypted/,
  );
  expect((await foot()).querySelector(".dot")).toHaveClass("ok");

  // Old data must not claim it.
  vi.mocked(fetch).mockRejectedValue(new TypeError("Failed to fetch"));
  act(() => announcePauseChanged());
  await line("Homeguard is not answering");
  expect(await foot()).toHaveTextContent(/^Upstream 192/);
  expect((await foot()).querySelector(".dot")).toBeNull();
  unmount();

  const alone = show({
    ...upstream("ok", "Upstream: answering"),
    upstreams: calm.upstreams.slice(0, 1),
  });
  expect(await foot()).toHaveTextContent(/^Upstream answering 192/);
  alone.unmount();

  // No failure either where nothing was asked.
  const idle = show({
    ...upstream("ok", "Upstream: answering"),
    engine: { ...engine, upstreamHours: [20, null, null] },
  });
  expect(await foot()).toHaveTextContent(/^Upstream not asked lately 192/);
  expect((await foot()).querySelector(".dot")).toBeNull();
  idle.unmount();

  show(
    upstream(
      "warn",
      "Upstream: 12 queries got no answer in the last 10 minutes",
    ),
  );
  expect(await foot()).toHaveTextContent(
    /^Upstream: 12 queries got no answer in the last 10 minutes 192/,
  );
  expect((await foot()).querySelector(".dot")).toHaveClass("warn");
});

test("every tile leads to the page behind its figure", async () => {
  const { container } = show();
  await tile("Queries");
  expect(
    [...container.querySelectorAll(".tile a")].map((link) => [
      link.textContent,
      link.getAttribute("href"),
    ]),
  ).toEqual([
    ["Queries", "/queries"],
    ["Blocked", "/queries?result=blocked"],
    ["Threats blocked", "/incidents"],
    ["Open signals", "/signals"],
    ["Devices", "/devices"],
    ["List rules", "/lists"],
    ["Queries per minute", "/statistics"],
    ["From cache", "/statistics"],
    ["Cache size", "/settings?tab=dns"],
    ["Upstream answers in", "/statistics"],
    ["Database", "/settings?tab=system"],
    ["Running for", "/settings?tab=system"],
  ]);
});

test("names a newer version, and only then", async () => {
  const { unmount } = show({ newVersion: "0.3.0" });
  expect(
    await screen.findByText(/Homeguard 0\.3\.0 is available\./),
  ).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "How to update" })).toHaveAttribute(
    "href",
    "/settings?tab=system",
  );
  unmount();
  show();
  await screen.findByText(/^Version 0\.2\.0, started/);
  expect(screen.queryByText(/is available/)).not.toBeInTheDocument();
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
    ["Blocked", "61,002"],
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
  await line("No anomalies detected");
  expect(screen.queryByText("Last week")).not.toBeInTheDocument();
});

test("a fresh start has nothing to draw and says so", async () => {
  const { container } = show({
    topDevices: [],
    topBlocked: [],
    upstreams: [],
    checks: [],
    watchedDevices: 0,
    lastThreatAt: null,
    startedAt: new Date().toISOString(),
    totals: { queries: 0, blocked: 0, threatBlocked: 0, cached: 0 },
    steps: calm.steps.map(({ start }) => ({
      start,
      allowed: 0,
      blocked: 0,
      threatBlocked: 0,
      cached: 0,
      estimated: false,
    })),
    engine: {
      ...engine,
      perMinute: [],
      cacheEntries: 0,
      cacheBytes: 0,
      cacheHistory: [],
      upstreamMedianMs: null,
      upstreamP95Ms: null,
      upstreamHours: [],
      logQueries: 0,
      logSince: null,
      logDays: [],
    },
    lists: { total: 0, current: 0, failed: 0, rules: 0 },
  });
  expect(await screen.findByText("No queries yet.")).toBeInTheDocument();
  expect(screen.getByText("No queries yet")).toBeInTheDocument();
  expect(screen.getByText("Nothing blocked yet.")).toBeInTheDocument();
  expect(screen.getByText("No upstream is set")).toBeInTheDocument();
  expect(container.querySelector(".tile-spark")).toBeNull();
  expect(container.querySelector("details")).toBeNull();
  for (const [name, text] of [
    ["Devices", "0none seen yet"],
    ["List rules", "0no list is switched on"],
    ["Queries per minute", "–just started"],
    ["Cache size", /size0 MB0 of/],
    ["Upstream answers in", "–not asked yet"],
    ["Database", "no query logged yet"],
    ["Running for", "< 1 min"],
  ] as const)
    expect(await tile(name)).toHaveTextContent(text);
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
  await waitFor(() =>
    expect(screen.queryByText("Loading …")).not.toBeInTheDocument(),
  );
});

test("the home's own address has its line", async () => {
  show();
  expect(
    await line("Your public IPv4 address is on no threat list"),
  ).toHaveTextContent("203.0.113.24");
});
