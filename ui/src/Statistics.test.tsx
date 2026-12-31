import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

import type { Statistics as StatisticsData, StatisticsBucket } from "./api";
import { formatDateTime } from "./format";
import { Statistics } from "./Statistics";

const hour = (day: number, hours: number) =>
  new Date(2026, 11, day, hours).toISOString();

const buckets = (
  count: number,
  change: (index: number) => Partial<StatisticsBucket> = () => ({}),
) =>
  // Local time, the last one is 27 Dec 15:00.
  Array.from({ length: count }, (_, index): StatisticsBucket => ({
    start: hour(27, 15 - (count - 1 - index)),
    fromCache: 0,
    fromUpstream: 0,
    upstreamClassMs: null,
    limited: 0,
    ...change(index),
  }));

const day = buckets(24, (index) => ({
  fromCache: 60,
  fromUpstream: 40,
  upstreamClassMs: 20,
  limited: index === 5 ? 500 : index === 6 ? 46 : 0,
}));

const full: StatisticsData = {
  step: "hour",
  startedAt: hour(21, 9),
  since: {
    answers: day[0]!.start,
    names: day[0]!.start,
    upstreams: day[0]!.start,
  },
  cache: {
    entries: 6_412,
    size: 10_000,
    evicted: 1_204,
    servedStale: 318,
    refreshed: 2_967,
    fromCache: 20_095,
    fromUpstream: 12_847,
  },
  buckets: day,
  responseTime: {
    cache: { medianMs: 1, p95Ms: 2 },
    upstream: { medianMs: 20, p95Ms: 5_001 },
  },
  types: [
    { type: "A", count: 750 },
    { type: "AAAA", count: 200 },
    { type: "other", count: 50 },
  ],
  codes: [
    { code: "NOERROR", count: 990 },
    { code: "NXDOMAIN", count: 10 },
  ],
  topNames: [{ name: "www.example.com", count: 1_842 }],
  hiddenNames: [],
  lists: [
    { id: 3, name: "Tracking servers", class: "ads", count: 200 },
    { id: 0, name: "", class: "ads", count: 12 },
    { id: 0, name: "", class: "threat", count: 2 },
    { id: -5, name: "", class: "threat", count: 1 },
  ],
  upstreams: [
    {
      address: "https://192.0.2.53",
      encrypted: true,
      queries: 7_412,
      failed: 0,
      medianMs: 20,
    },
    {
      address: "198.51.100.53",
      encrypted: false,
      queries: 342,
      failed: 14,
      medianMs: null,
    },
  ],
  rateLimit: { dropped: 546, top: { address: "192.168.1.47", count: 498 } },
};

const empty: StatisticsData = {
  ...full,
  since: { answers: null, names: null, upstreams: null },
  cache: { ...full.cache, fromCache: 0, fromUpstream: 0 },
  buckets: buckets(24),
  responseTime: {
    cache: { medianMs: null, p95Ms: null },
    upstream: { medianMs: null, p95Ms: null },
  },
  types: [],
  codes: [],
  topNames: [],
  lists: [],
  upstreams: [],
  rateLimit: { dropped: 0, top: null },
};

function show(change: Partial<StatisticsData> = {}, address = "/statistics") {
  window.history.replaceState(null, "", address);
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => Response.json({ ...full, ...change })),
  );
  return render(<Statistics />);
}

beforeEach(() => {
  vi.stubGlobal("scrollTo", vi.fn());
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  window.history.replaceState(null, "", "/");
});

const region = async (name: string) =>
  within(await screen.findByRole("region", { name }));
/** Label, value and note of each. */
const tiles = (section: Awaited<ReturnType<typeof region>>) =>
  section
    .getAllByRole("group")
    .map((tile) => [...tile.children].map((line) => line.textContent));
const asked = () =>
  vi
    .mocked(fetch)
    .mock.calls.map(([path]) => String(path).replace("/api/v1/", ""));
const pressed = () => screen.getByRole("button", { pressed: true });
const titles = (chart: HTMLElement) =>
  [...chart.querySelectorAll("title")].map((title) => title.textContent);

test.each([
  ["24h", 5_000],
  ["7d", 60_000],
  ["30d", 60_000],
])("asks for %s again after %i ms", async (range, every) => {
  vi.useFakeTimers();
  show({}, `/statistics?range=${range}`);
  await act(() => vi.advanceTimersByTimeAsync(every - 1));
  expect(asked()).toHaveLength(1);
  await act(() => vi.advanceTimersByTimeAsync(1));
  expect(asked()).toHaveLength(2);
});

test("shows every section in its order", async () => {
  show();
  expect(screen.getByText("Loading …")).toBeInTheDocument();
  expect(
    await screen.findByText("1,000 queries, 215 blocked."),
  ).toBeInTheDocument();
  expect(screen.queryByText("Loading …")).not.toBeInTheDocument();
  expect(
    screen
      .getAllByRole("heading", { level: 2 })
      .map((heading) => heading.textContent),
  ).toEqual([
    "Cache",
    "Response time",
    "Query types",
    "Response codes",
    "Most asked names",
    "Blocks per list",
    "Upstreams",
    "Rate limit",
  ]);
  expect(screen.getAllByText(/, last 24 hours$/)).toHaveLength(2);
  expect(screen.queryByText(/^since /)).not.toBeInTheDocument();
});

test("the cache with its hit rate", async () => {
  const { container } = show();
  const cache = await region("Cache");
  expect(tiles(cache)).toEqual([
    ["Hit rate", "61%", "20,095 of 32,942 answers"],
    ["Entries", "6,412", "64.1% of 10,000"],
    ["Evicted", "1,204", "to make room"],
    ["Served stale", "318", "already expired"],
    ["Refreshed", "2,967", "in the background"],
  ]);
  expect(
    cache.getByText(
      `Evicted, served stale and refreshed count since the start, ${formatDateTime(full.startedAt)}, whatever the range.`,
    ),
  ).toBeInTheDocument();
  expect(
    titles(cache.getByRole("img", { name: /^Answers per hour/ })),
  ).toHaveLength(24);
  expect(container.querySelectorAll("rect.fill-other")).toHaveLength(24);
});

test("response time in classes", async () => {
  show();
  const time = await region("Response time");
  expect(tiles(time)).toEqual([
    ["From cache", "≤ 1 ms", "median"],
    ["Slow from cache", "≤ 2 ms", "95th percentile"],
    ["From upstream", "≤ 20 ms", "median"],
    ["Slow from upstream", "> 5 s", "95th percentile"],
  ]);
  expect(time.getByRole("img")).toHaveAccessibleName(/: ≤ 20 ms$/);
  expect(time.getByText("Median from upstream, per hour")).toBeInTheDocument();
});

test("the courses skip the hours without data", async () => {
  show({
    buckets: buckets(24, (index) =>
      index < 3
        ? {
            fromCache: 10 * index,
            fromUpstream: 20 - 10 * index,
            upstreamClassMs: index < 2 ? 10 * (index + 1) : null,
          }
        : {},
    ),
  });
  const points = async (section: string, name: string) =>
    within((await region(section)).getByRole("group", { name }))
      .getByText(name)
      .parentElement!.querySelector("polyline")!
      .getAttribute("points");
  expect(await points("Cache", "Hit rate")).toBe("4.0,16.0 42.0,10.0 80.0,4.0");
  expect(await points("Response time", "From upstream")).toBe(
    "4.0,16.0 80.0,4.0",
  );
});

const rows = (section: Awaited<ReturnType<typeof region>>) =>
  section.getAllByRole("listitem").map((row) => row.textContent);
const barOf = (name: string) =>
  screen.getByText(name).closest("li")!.querySelector("i");

test("types and codes with share and count", async () => {
  show();
  expect(rows(await region("Query types"))).toEqual([
    "A 750 75%",
    "AAAA 200 20%",
    "other 50 5%",
  ]);
  expect(barOf("AAAA")).toHaveClass("bg-s1");
  expect(barOf("other")).toHaveClass("bg-other");
  expect(rows(await region("Response codes"))).toEqual([
    "NOERROR 990 99%",
    "NXDOMAIN 10 1%",
  ]);
});

test("names, and lists no longer in use or the owner's own", async () => {
  show();
  expect(rows(await region("Most asked names"))).toEqual([
    "www.example.com 1,842 Hide",
  ]);
  expect(screen.getByRole("link", { name: "www.example.com" })).toHaveAttribute(
    "href",
    "/queries?q=%22www.example.com%22",
  );
  expect(rows(await region("Blocks per list"))).toEqual([
    "Tracking servers 200 93%",
    "Own rules 12 5.6%",
    "Own rules (threats) 2 0.9%",
    "Lists no longer in use (threats) 1 0.5%",
  ]);
  expect(barOf("Own rules")).toHaveClass("bg-s1");
  expect(barOf("Lists no longer in use (threats)")).toHaveClass("bg-danger");
});

/** A server that keeps the hidden names; the calls that change them. */
function serveHidden(hidden: string[], problem?: string) {
  window.history.replaceState(null, "", "/statistics");
  const changes: string[] = [];
  const names = [
    { name: "www.example.com", count: 9 },
    { name: "push.noise.example", count: 5 },
  ];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (path: string, init?: RequestInit) => {
      const [, name] = String(path).split("/statistics/hidden/");
      if (name !== undefined) {
        changes.push(`${init?.method} ${decodeURIComponent(name)}`);
        if (problem) return Response.json({ error: problem }, { status: 400 });
        hidden =
          init?.method === "PUT"
            ? [...hidden, decodeURIComponent(name)].sort()
            : hidden.filter((one) => one !== decodeURIComponent(name));
        return new Response(null, { status: 204 });
      }
      return Response.json({
        ...full,
        topNames: names.filter(
          (one) => !hidden.some((name) => `.${one.name}`.endsWith(`.${name}`)),
        ),
        hiddenNames: hidden,
      });
    }),
  );
  render(<Statistics />);
  return changes;
}

test("a name is hidden from its line and shown again", async () => {
  const changes = serveHidden([]);
  const section = await region("Most asked names");
  fireEvent.click(
    section.getByRole("button", { name: "Hide www.example.com" }),
  );
  const toggle = await section.findByRole("button", { name: "1 name hidden" });
  expect(section.queryByText("www.example.com")).not.toBeInTheDocument();
  expect(section.getByText("push.noise.example")).toBeInTheDocument();

  expect(toggle).toHaveAttribute("aria-expanded", "false");
  fireEvent.click(toggle);
  expect(toggle).toHaveAttribute("aria-expanded", "true");
  fireEvent.click(
    section.getByRole("button", { name: "Show www.example.com again" }),
  );
  await section.findByRole("button", { name: "Hide www.example.com" });
  expect(changes).toEqual(["PUT www.example.com", "DELETE www.example.com"]);
});

test("a whole domain is hidden by its name", async () => {
  const changes = serveHidden(["www.example.com"]);
  const section = await region("Most asked names");
  fireEvent.click(section.getByRole("button", { name: "1 name hidden" }));
  const field = section.getByLabelText("Domain");
  const submit = section.getByRole("button", { name: "Hide" });
  fireEvent.click(submit); // nothing entered, nothing sent
  fireEvent.change(field, { target: { value: " noise.example " } });
  fireEvent.click(submit);
  await section.findByRole("button", { name: "2 names hidden" });
  expect(field).toHaveValue("");
  expect(section.getByText("No names but hidden ones.")).toBeInTheDocument();
  expect(changes).toEqual(["PUT noise.example"]);
});

test("a name that cannot be hidden stays in the field", async () => {
  serveHidden([], '"a b" is not a name');
  const section = await region("Most asked names");
  fireEvent.click(section.getByRole("button", { name: "Hide a domain" }));
  const field = section.getByLabelText("Domain");
  fireEvent.change(field, { target: { value: "a b" } });
  fireEvent.click(section.getByRole("button", { name: "Hide" }));
  expect(await section.findByText(/is not a name/)).toBeInTheDocument();
  expect(field).toHaveValue("a b");
});

test("blocks of Safe Search are not the owner's own rules", async () => {
  show({
    lists: [
      { id: -1, name: "", class: "ads", count: 4 },
      { id: -7, name: "", class: "ads", count: 3 },
      { id: 0, name: "", class: "ads", count: 2 },
      { id: -4, name: "", class: "ads", count: 1 },
    ],
  });
  expect(rows(await region("Blocks per list"))).toEqual([
    "Safe Search 4 40%",
    "Names pointing into the home 3 30%",
    "Own rules 2 20%",
    "Blocked services 1 10%",
  ]);
});

test("upstreams and the rate limit", async () => {
  show();
  const rows = (await region("Upstreams")).getAllByRole("listitem");
  expect(rows[0]).toHaveTextContent(
    /^https:\/\/192\.0\.2\.53\s?encrypted\s?7,412 queries\s?0 failed\s?≤ 20 ms median$/,
  );
  expect(rows[1]).toHaveTextContent(
    /^198\.51\.100\.53\s?unencrypted\s?342 queries\s?14 failed\s?– median$/,
  );
  expect(rows[0]!.querySelector(".text-ochre")).toBeNull();
  expect(rows[1]!.querySelector(".text-ochre")).toHaveTextContent("14 failed");

  const limit = await region("Rate limit");
  expect(
    limit.getByText("546 queries dropped, in 2 of 24 hours"),
  ).toBeInTheDocument();
  expect(limit.getByText("192.168.1.47").parentElement).toHaveTextContent(
    "Dropped most: 192.168.1.47, 498 of 546",
  );
  expect(limit.getByRole("img")).toHaveAccessibleName(
    "Dropped queries per hour over the last 24 hours: 546 dropped",
  );
});

test("7 days are bundled into days of local time", async () => {
  // From 20 Dec 16:00 to 27 Dec 15:00: eight days, the outer two cut.
  const week = buckets(168, (index) => {
    const at = new Date(2026, 11, 20, 16 + index);
    const change = { fromCache: 10, limited: 1 };
    if (at.getDate() === 21) {
      // By the hours alone it would be 10, by the answers it is 200.
      if (at.getHours() < 5)
        return { ...change, fromUpstream: 1, upstreamClassMs: 10 };
      if (at.getHours() === 5)
        return { ...change, fromUpstream: 100, upstreamClassMs: 200 };
      // Neither has a say.
      if (at.getHours() === 6)
        return { ...change, fromUpstream: 0, upstreamClassMs: 5_001 };
      if (at.getHours() === 7)
        return { ...change, fromUpstream: 900, upstreamClassMs: null };
    }
    return change;
  });
  const from = week[0]!.start;
  show(
    {
      step: "day",
      buckets: week,
      since: { answers: from, names: from, upstreams: from },
    },
    "/statistics?range=7d",
  );
  const cache = await region("Cache");
  const answers = titles(cache.getByRole("img", { name: /^Answers/ }));
  expect(answers).toHaveLength(8);
  expect(answers[0]).toMatch(/^20 Dec( 2026)?: 80 from the cache, 0 from/);
  expect(answers[1]).toMatch(/^21 Dec( 2026)?: 240 from the cache, 1,005 from/);
  expect(answers[7]).toMatch(/^27 Dec( 2026)?: 160 from the cache, 0 from/);

  const time = await region("Response time");
  const medians = titles(time.getByRole("img")).map(
    (title) => title.split(": ")[1],
  );
  expect(medians).toEqual(["–", "≤ 200 ms", "–", "–", "–", "–", "–", "–"]);
  expect(time.getByText("Median from upstream, per day")).toBeInTheDocument();
  expect(
    screen.getByText("546 queries dropped, in 8 of 8 days"),
  ).toBeInTheDocument();
  expect(screen.getAllByText(/, last 7 days$/)).toHaveLength(2);
});

test("only what starts late says since when", async () => {
  const names = day[8]!.start;
  const { unmount } = show({ since: { ...full.since, names } });
  const asked = await region("Most asked names");
  expect(asked.getByText(`since ${formatDateTime(names)}`)).toBeInTheDocument();
  expect(screen.getAllByText(/^since /)).toHaveLength(1);
  // Not from the range's beginning.
  expect(asked.queryByText(/last 24 hours/)).not.toBeInTheDocument();
  unmount();

  const answers = day[2]!.start;
  const upstreams = day[4]!.start;
  show({ since: { ...full.since, answers, upstreams } });
  const has = async (name: string, since: string) =>
    expect(
      (await region(name)).getByText(`since ${formatDateTime(since)}`),
    ).toBeInTheDocument();
  await has("Cache", answers);
  await has("Response time", answers);
  await has("Query types", answers);
  await has("Response codes", answers);
  await has("Blocks per list", answers);
  await has("Upstreams", upstreams);
  await has("Rate limit", upstreams);
  expect(screen.getAllByText(/^since /)).toHaveLength(7);
});

test("a section without data says so and draws nothing", async () => {
  const { container } = show(empty);
  const says = async (name: string, text: string) =>
    expect((await region(name)).getByText(text)).toBeInTheDocument();
  await says("Cache", "No answers yet.");
  await says("Response time", "Nothing measured yet.");
  await says("Query types", "No queries yet.");
  await says("Response codes", "No queries yet.");
  await says("Most asked names", "No names yet.");
  await says("Blocks per list", "Nothing blocked yet.");
  await says("Upstreams", "No upstream was asked yet.");
  await says("Rate limit", "No queries dropped.");
  expect(container.querySelector("svg")).toBeNull();
  expect(tiles(await region("Cache"))[0]).toEqual([
    "Hit rate",
    "–",
    "0 of 0 answers",
  ]);
  // A legend explains a chart.
  expect(screen.queryByText("From upstream")).not.toBeInTheDocument();
});

test("answers from the cache alone have no chart of the upstreams", async () => {
  show({
    buckets: buckets(24, () => ({ fromCache: 5 })),
    responseTime: { ...empty.responseTime, cache: { medianMs: 1, p95Ms: 1 } },
  });
  const time = await region("Response time");
  expect(time.getByText("No upstream was asked yet.")).toBeInTheDocument();
  expect(time.queryByRole("img")).not.toBeInTheDocument();
});

test("the range comes from the address, an unknown one is 24 hours", async () => {
  const { unmount } = show({}, "/statistics?range=30d");
  await region("Cache");
  expect(asked()).toEqual(["statistics?range=30d"]);
  expect(pressed()).toHaveTextContent("30 days");
  unmount();
  show({}, "/statistics?range=1y");
  await region("Cache");
  expect(asked()).toEqual(["statistics?range=24h"]);
  expect(pressed()).toHaveTextContent("24 hours");
});

test("another range drops the running request, asks at once and stays on going back", async () => {
  show();
  const signals: AbortSignal[] = [];
  vi.mocked(fetch).mockImplementation((_, init) => {
    signals.push(init!.signal!);
    return new Promise(() => {});
  });
  await region("Cache");
  fireEvent.click(screen.getByRole("button", { name: "7 days" }));
  expect(window.location.search).toBe("?range=7d");
  expect(pressed()).toHaveTextContent("7 days");
  // Not the old range's figures under the new one's name.
  expect(screen.getByText("Loading …")).toBeInTheDocument();
  expect(screen.queryByRole("region")).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "30 days" }));
  expect(asked()).toEqual([
    "statistics?range=24h",
    "statistics?range=7d",
    "statistics?range=30d",
  ]);
  expect(signals.map((signal) => signal.aborted)).toEqual([true, false]);
  act(() => window.history.back());
  await waitFor(() => expect(pressed()).toHaveTextContent("7 days"));
});

test("shows why nothing could be loaded, the switch stays", async () => {
  show();
  vi.mocked(fetch).mockImplementation(async () =>
    Response.json({ error: "database is locked" }, { status: 500 }),
  );
  fireEvent.click(screen.getByRole("button", { name: "7 days" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "database is locked",
  );
  expect(screen.queryByText("Loading …")).not.toBeInTheDocument();
  expect(pressed()).toHaveTextContent("7 days");
});
