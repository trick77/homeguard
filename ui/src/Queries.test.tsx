import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

import type {
  AddressInfo,
  AddrInfoState,
  AddrInfoStatus,
  DomainLookup,
  Network,
  NetworkDetails,
  Policy,
  Query,
  QueryPage,
  Rules,
} from "./api";
import { Queries } from "./Queries";
import { navigate } from "./router";

const query = (change: Partial<Query> = {}): Query => ({
  id: 1,
  ts: new Date(2020, 11, 26, 21, 55, 48).toISOString(),
  deviceId: 4,
  deviceName: "laptop",
  clientIp: "192.168.1.34",
  name: "mail.example",
  qtype: "A",
  result: "allowed",
  cached: false,
  rcode: "NOERROR",
  list: "",
  rule: "",
  answerIp: "192.0.2.14",
  durationMs: 18,
  note: "",
  answerInfo: null,
  answerPublic: false,
  answerNetwork: null,
  policy: 1,
  ...change,
});

const daysAgo = (days: number) =>
  new Date(Date.now() - days * 86_400_000 - 60_000).toISOString();

const info = (change: Partial<AddressInfo> = {}): AddressInfo => ({
  address: "8.8.8.8",
  checkedAt: daysAgo(2),
  routed: true,
  asn: 15169,
  organization: "Google LLC",
  asCountry: "US",
  category: "",
  networkRole: "",
  prefix: "8.8.8.0/24",
  prefixCountry: "",
  ipClass: "",
  hostname: "dns.google",
  threat: "clean",
  feedCount: 0,
  reputation: "good",
  flaggedPercent: 0,
  ...change,
});

const google: Network = {
  asn: 15169,
  name: "Google LLC",
  country: "US",
  shared: false,
};

const network = (change: Partial<NetworkDetails> = {}): NetworkDetails => ({
  ...google,
  prefix: "8.8.8.0/24",
  handle: "GOOGLE",
  countryName: "United States",
  category: "hosting",
  role: "midsize_transit",
  registered: "2000-03-30",
  connected: true,
  ipv4: 2_600_000,
  ipv4Blocks: 64,
  ipv6Blocks: 12,
  providers: [
    { asn: 3356, name: "Lumen" },
    { asn: 6453, name: "" },
  ],
  providerNum: 5,
  customers: 18,
  peers: 1,
  ...change,
});

/** page answers a request for queries by its query string. */
function stubBackend(
  page: (search: string) => QueryPage | Response,
  {
    keySet = false,
    lookup = () => Response.json({ error: "no lookup" }, { status: 500 }),
    networkOf = () => Response.json(network()),
  }: {
    keySet?: boolean;
    lookup?: (addresses: string[]) => Response | Promise<Response>;
    networkOf?: (path: string) => Response | Promise<Response>;
  } = {},
) {
  const asked: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (path: string, init: RequestInit) => {
      if (path === "/api/v1/addrinfo")
        return Response.json({
          keySet,
          status: keySet ? "ready" : "off",
          lastError: "",
          quotaResetAt: null,
          networksAt: null,
          networksError: "",
        } satisfies AddrInfoState);
      if (path.startsWith("/api/v1/networks/")) return networkOf(path);
      if (path === "/api/v1/addrinfo/lookup")
        return lookup(
          (JSON.parse(init.body as string) as { addresses: string[] })
            .addresses,
        );
      if (path === "/api/v1/devices")
        return Response.json({
          devices: [
            { id: 4, label: "laptop", addresses: ["192.168.1.34"] },
            { id: 5, label: "", addresses: ["192.168.1.99"] },
          ],
        });
      if (path === "/api/v1/rules")
        return Response.json({ allow: [], block: [] } satisfies Rules);
      if (path === "/api/v1/policies") return Response.json({ policies: [] });
      const search = path.replace("/api/v1/queries", "");
      asked.push(search);
      const answer = page(search);
      return answer instanceof Response ? answer : Response.json(answer);
    }),
  );
  return asked;
}

const one = () => ({ queries: [query()], next: null });

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  window.history.replaceState(null, "", "/");
});

const press = (name: string) =>
  fireEvent.click(screen.getByRole("button", { name }));

test("shows result, reason and answer of a query", async () => {
  stubBackend(() => ({
    queries: [
      query({ cached: true }),
      query({
        id: 2,
        name: "ads.example",
        result: "blocked",
        list: "Trackers",
        rule: "ads.example",
        answerIp: "0.0.0.0",
        durationMs: 0.2,
      }),
      query({
        id: 3,
        ts: new Date().toISOString(),
        deviceName: "",
        name: "node7.invalid",
        result: "threat_blocked",
        list: "Botnet",
      }),
      query({ id: 4, name: "gone.example", rcode: "NXDOMAIN", answerIp: "" }),
      query({ id: 5, name: "empty.example", answerIp: "" }),
    ],
    next: null,
  }));
  render(<Queries />);
  expect(screen.getByText("Loading …")).toBeInTheDocument();
  const row = async (name: RegExp) =>
    within(await screen.findByRole("row", { name }));
  const mail = await row(/mail\.example/);
  expect(mail.getByText("21:55:48")).toBeInTheDocument();
  expect(mail.getByText("26 Dec 2020")).toBeInTheDocument();
  expect(mail.getByText("Cached")).toBeInTheDocument();
  expect(mail.getByText("18 ms")).toBeInTheDocument();
  const ad = await row(/ads\.example/);
  expect(ad.getByRole("img", { name: "Blocked" })).toBeInTheDocument();
  expect(ad.getByText("Trackers")).toBeInTheDocument();
  const threat = await row(/node7\.invalid/);
  expect(threat.getByText("Threat blocked")).toHaveClass("text-danger-ink");
  expect(threat.getAllByText("192.168.1.34")).toHaveLength(1);
  expect(
    (await row(/gone\.example/)).getByText("NXDOMAIN"),
  ).toBeInTheDocument();
  expect((await row(/empty\.example/)).getByText("–")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "settings" })).toHaveAttribute(
    "href",
    "/settings?tab=system",
  );
  expect(
    screen.queryByRole("button", { name: "Load more" }),
  ).not.toBeInTheDocument();
});

test("names the DNS route a query took", async () => {
  stubBackend(() => ({
    queries: [query({ route: "Sensitive" }), query({ id: 2 })],
    next: null,
  }));
  render(<Queries />);
  expect(await screen.findByText("Via Sensitive")).toBeInTheDocument();
  expect(screen.getAllByText(/^Via /)).toHaveLength(1);
});

test("says which queries were let through or rewritten", async () => {
  stubBackend(() => ({
    queries: [
      query({
        name: "ads.example",
        note: "paused",
        list: "Trackers",
        rule: "ads.example",
      }),
      query({ id: 2, name: "nas.home.example", note: "rewritten" }),
    ],
    next: null,
  }));
  render(<Queries />);
  const row = async (name: RegExp) =>
    within(await screen.findByRole("row", { name }));
  const passed = await row(/ads\.example/);
  expect(
    within(
      passed.getByTitle("This would have been blocked; blocking was paused."),
    ).getByText("Allowed, paused"),
  ).toBeInTheDocument();
  expect(passed.getByText("Trackers")).toBeInTheDocument();
  const rewritten = await row(/nas\.home\.example/);
  expect(rewritten.getByText("Rewritten")).toBeInTheDocument();
  expect(
    rewritten.queryByRole("img", { name: "Allowed" }),
  ).not.toBeInTheDocument();
});

test("says what Safe Search answered and what it blocked", async () => {
  stubBackend(() => ({
    queries: [
      query({ name: "search.example", note: "safesearch" }),
      query({
        id: 2,
        name: "unsafe.example",
        result: "blocked",
        note: "safesearch",
      }),
      query({ id: 3, name: "ads.example", result: "blocked" }),
    ],
    next: null,
  }));
  render(<Queries />);
  const row = async (name: RegExp) =>
    within(await screen.findByRole("row", { name }));
  const answered = await row(/ search\.example/);
  expect(answered.getByText("Safe search")).toBeInTheDocument();
  expect(
    answered.queryByRole("img", { name: "Allowed" }),
  ).not.toBeInTheDocument();
  const blocked = await row(/unsafe\.example/);
  expect(
    within(blocked.getByTitle("Blocked by Safe Search")).getByText(
      "Safe search blocked",
    ),
  ).toBeInTheDocument();
  expect(
    blocked.queryByRole("img", { name: "Blocked" }),
  ).not.toBeInTheDocument();
  const ad = await row(/ads\.example/);
  expect(ad.getByRole("img", { name: "Blocked" })).toBeInTheDocument();
  expect(ad.queryByTitle("Blocked by Safe Search")).not.toBeInTheDocument();
});

test("says what refused a name that no list blocked", async () => {
  stubBackend(() => ({
    queries: [
      query({
        id: 2,
        name: "new.example",
        result: "blocked",
        note: "frozen",
      }),
      query({
        id: 3,
        name: "resolver.example",
        result: "blocked",
        note: "bypass",
      }),
      query({
        id: 4,
        name: "www.clips.example",
        result: "blocked",
        note: "service",
        list: "",
        rule: "clips.example",
        service: "Clips",
      }),
      query({
        id: 5,
        name: "evil.example",
        result: "blocked",
        note: "rebind",
        list: "",
        rule: "192.168.1.1",
      }),
    ],
    next: null,
  }));
  render(<Queries />);
  expect(await screen.findByText("Clips")).toBeInTheDocument();
  expect(screen.getByText("192.168.1.1")).toBeInTheDocument();
  for (const [name, label] of [
    [/new\.example/, "Outside frozen profile"],
    [/resolver\.example/, "DNS stays here"],
    [/clips\.example/, "Service blocked"],
    [/evil\.example/, "Points into the home"],
  ] as const) {
    const row = within(await screen.findByRole("row", { name }));
    expect(row.getByText(label)).toBeInTheDocument();
    expect(row.queryByRole("img")).not.toBeInTheDocument();
  }
});

test("names the list that made a profile's switch refuse a name", async () => {
  stubBackend(() => ({
    queries: [
      query({
        name: "dns.resolver.example",
        result: "blocked",
        note: "bypass",
        list: "More resolvers",
        rule: "resolver.example",
      }),
      query({
        id: 2,
        name: "www.engine.example",
        result: "blocked",
        note: "safesearch",
        list: "More engines",
        rule: "engine.example",
      }),
    ],
    next: null,
  }));
  render(<Queries />);
  const row = async (name: RegExp) =>
    within(await screen.findByRole("row", { name }));
  const resolver = await row(/dns\.resolver\.example/);
  expect(resolver.getByText("DNS stays here")).toBeInTheDocument();
  expect(resolver.getByText("More resolvers")).toBeInTheDocument();
  const engine = await row(/www\.engine\.example/);
  expect(engine.getByText("Safe search blocked")).toBeInTheDocument();
  expect(engine.getByText("More engines")).toBeInTheDocument();
});

test("marks the rule in the name, spelled out only for what it led to", async () => {
  const blocked = (id: number, name: string, change: Partial<Query>) =>
    query({ id, name, result: "blocked", ...change });
  stubBackend(() => ({
    queries: [
      blocked(1, "cdn.one.example", { list: "Trackers", rule: "one.example" }),
      blocked(2, "two.example", { list: "Trackers", rule: "two.example" }),
      blocked(3, "three.example", { list: "Trackers", rule: "alias.test" }),
      blocked(4, "cdn.four.example", { rule: "four.example" }),
      blocked(5, "five.example", { rule: "five.example", listRemoved: true }),
      query({ id: 6, name: "cdn.six.example", rule: "six.example" }),
      query({
        id: 7,
        name: "cdn.seven.example",
        rule: "seven.example",
        note: "paused",
      }),
      query({
        id: 8,
        name: "eight.example",
        rule: "eight.example",
        note: "paused",
      }),
      query({
        id: 9,
        name: "nine.example",
        rule: "192.168.1.1",
        note: "paused",
      }),
    ],
    next: null,
  }));
  render(<Queries />);
  await screen.findByText("Own rule");
  const shown = screen
    .getAllByRole("row")
    .slice(1)
    .map((row) => [
      row.querySelector("a > [title]")?.textContent,
      row.querySelector("td:nth-child(3) small")?.textContent,
    ]);
  expect(shown).toEqual([
    ["one.example", "Trackers"],
    [undefined, "Trackers"],
    [undefined, "Trackers: alias alias.test"],
    ["four.example", "Own rule"],
    [undefined, "List since removed"],
    [undefined, undefined],
    ["seven.example", "Allowed, paused · Own rule or profile"],
    [undefined, "Allowed, paused · Own rule or profile"],
    [undefined, "Allowed, paused · 192.168.1.1"],
  ]);
  expect(
    screen.getByRole("link", { name: "cdn.one.example" }),
  ).toBeInTheDocument();
});

test("result, device and Enter in the search add to the request", async () => {
  const asked = stubBackend(one);
  render(<Queries />);
  await screen.findByRole("option", { name: "192.168.1.99" });
  press("Blocked");
  fireEvent.change(screen.getByLabelText("Device"), { target: { value: "5" } });
  const search = screen.getByLabelText("Search name");
  fireEvent.change(search, { target: { value: " mail & more " } });
  fireEvent.keyDown(search, { key: "Enter" });
  const all = "?result=blocked&device=5&q=mail+%26+more";
  await waitFor(() => expect(asked).toHaveLength(4));
  expect(asked).toEqual([
    "",
    "?result=blocked",
    "?result=blocked&device=5",
    all,
  ]);
  press("Refresh");
  await waitFor(() => expect(asked).toHaveLength(5));
  expect(asked[4]).toBe(all);
  press("All");
  fireEvent.change(screen.getByLabelText("Device"), { target: { value: "" } });
  await waitFor(() => expect(asked).toHaveLength(7));
  expect(asked[6]).toBe("?q=mail+%26+more");
});

test("a client in the page's address filters until it is removed", async () => {
  window.history.replaceState(null, "", "/queries?client=fd00%3A%3A1");
  const asked = stubBackend(one);
  render(<Queries />);
  await screen.findByRole("row", { name: /mail\.example/ });
  press("Blocked");
  await waitFor(() => expect(asked).toHaveLength(2));
  press("From fd00::1, remove this filter");
  await waitFor(() => expect(asked).toHaveLength(3));
  expect(asked).toEqual([
    "?client=fd00%3A%3A1",
    "?result=blocked&client=fd00%3A%3A1",
    "?result=blocked",
  ]);
  expect(window.location.search).toBe("?result=blocked");
  expect(
    screen.queryByRole("button", { name: /remove this filter/ }),
  ).not.toBeInTheDocument();
});

test("a device in the page's address is chosen, another replaces a client", async () => {
  window.history.replaceState(null, "", "/queries?device=4");
  const asked = stubBackend(one);
  render(<Queries />);
  await screen.findByRole("option", { name: "laptop" });
  expect(screen.getByLabelText("Device")).toHaveValue("4");
  act(() => navigate("/queries?client=192.168.1.34"));
  await waitFor(() => expect(asked).toHaveLength(2));
  expect(screen.getByLabelText("Device")).toHaveValue("");
  fireEvent.change(screen.getByLabelText("Device"), { target: { value: "5" } });
  await waitFor(() => expect(asked).toHaveLength(3));
  expect(asked).toEqual(["?device=4", "?client=192.168.1.34", "?device=5"]);
});

test("a row's address, device and name filter, beside what is set", async () => {
  window.history.replaceState(null, "", "/queries?result=allowed&q=mail");
  const asked = stubBackend(one);
  render(<Queries />);
  await screen.findByRole("option", { name: "laptop" });
  fireEvent.click(await screen.findByRole("link", { name: "192.168.1.34" }));
  await waitFor(() => expect(asked).toHaveLength(2));
  expect(
    screen.getByRole("button", {
      name: "From 192.168.1.34, remove this filter",
    }),
  ).toBeInTheDocument();
  fireEvent.click(screen.getByRole("link", { name: "laptop" }));
  await waitFor(() => expect(asked).toHaveLength(3));
  expect(screen.getByLabelText("Device")).toHaveValue("4");
  fireEvent.click(screen.getByRole("link", { name: "mail.example" }));
  await waitFor(() => expect(asked).toHaveLength(4));
  expect(screen.getByLabelText("Search name")).toHaveValue('"mail.example"');
  expect(asked).toEqual([
    "?result=allowed&q=mail",
    "?result=allowed&client=192.168.1.34&q=mail",
    "?result=allowed&device=4&q=mail",
    "?result=allowed&device=4&q=%22mail.example%22",
  ]);
});

test("a device that the list leaves out shows as chosen and can be cleared", async () => {
  window.history.replaceState(null, "", "/queries?device=9");
  const asked = stubBackend(one);
  render(<Queries />);
  await screen.findByRole("option", { name: "laptop" });
  const select = screen.getByLabelText("Device");
  expect(select).toHaveDisplayValue("Device 9");
  fireEvent.change(select, { target: { value: "" } });
  await waitFor(() => expect(asked).toEqual(["?device=9", ""]));
  expect(select).toHaveDisplayValue("All devices");
});

test("name and result come from the page's address and go with it", async () => {
  window.history.replaceState(
    null,
    "",
    "/queries?result=blocked&q=ads.example",
  );
  const asked = stubBackend(one);
  render(<Queries />);
  await screen.findByRole("row", { name: /mail\.example/ });
  const search = screen.getByLabelText("Search name");
  expect(search).toHaveValue("ads.example");
  expect(screen.getByRole("button", { name: "Blocked" })).toHaveAttribute(
    "aria-pressed",
    "true",
  );
  // The menu's link.
  act(() => navigate("/queries"));
  await waitFor(() => expect(asked).toHaveLength(2));
  expect(asked).toEqual(["?result=blocked&q=ads.example", ""]);
  expect(search).toHaveValue("");
});

test("what was typed is no step back and keeps a filter chosen meanwhile", async () => {
  vi.useFakeTimers();
  window.history.replaceState(null, "", "/queries");
  const asked = stubBackend(one);
  render(<Queries />);
  const pass = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));
  await pass(0);
  const search = screen.getByLabelText("Search name");
  fireEvent.change(search, { target: { value: "mail " } });
  press("Allowed");
  const steps = window.history.length;
  await pass(300);
  expect(asked).toEqual(["", "?result=allowed", "?result=allowed&q=mail"]);
  expect(window.location.search).toBe("?result=allowed&q=mail");
  expect(window.history).toHaveLength(steps);
  expect(search).toHaveValue("mail ");
});

test("the search waits for a pause in typing", async () => {
  vi.useFakeTimers();
  const asked = stubBackend(one);
  const { unmount } = render(<Queries />);
  const pass = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));
  const type = (value: string) =>
    fireEvent.change(screen.getByLabelText("Search name"), {
      target: { value },
    });
  await pass(0);
  type("m");
  await pass(299);
  type("ma");
  await pass(299);
  expect(asked).toEqual([""]);
  await pass(1);
  expect(asked).toEqual(["", "?q=ma"]);
  type("mail");
  unmount();
  await pass(1_000);
  expect(asked).toHaveLength(2);
});

test("loads more until there is none", async () => {
  const asked = stubBackend((search) =>
    search
      ? { queries: [query({ id: 1, name: "older.example" })], next: null }
      : { queries: [query({ id: 2, name: "newer.example" })], next: "c1" },
  );
  render(<Queries />);
  fireEvent.click(await screen.findByRole("button", { name: "Load more" }));
  expect(await screen.findByText("older.example")).toBeInTheDocument();
  expect(screen.getByText("newer.example")).toBeInTheDocument();
  expect(
    screen.queryByRole("button", { name: "Load more" }),
  ).not.toBeInTheDocument();
  expect(asked).toEqual(["", "?before=c1"]);
});

test("a failed page keeps the rows and says why", async () => {
  let failing = true;
  stubBackend((search) =>
    search && failing
      ? Response.json({ error: "database is locked" }, { status: 500 })
      : {
          queries: [query({ id: search ? 1 : 2 })],
          next: search ? null : "c1",
        },
  );
  render(<Queries />);
  fireEvent.click(await screen.findByRole("button", { name: "Load more" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "database is locked",
  );
  expect(screen.getByText("mail.example")).toBeInTheDocument();
  failing = false;
  press("Load more");
  await waitFor(() =>
    expect(screen.queryByRole("alert")).not.toBeInTheDocument(),
  );
  expect(screen.getAllByText("mail.example")).toHaveLength(2);
});

test("a failed refresh keeps the rows, a failed filter does not", async () => {
  let failing = false;
  stubBackend(() =>
    failing ? Response.json({ error: "no" }, { status: 500 }) : one(),
  );
  render(<Queries />);
  await screen.findByText("mail.example");
  failing = true;
  press("Refresh");
  expect(await screen.findByRole("alert")).toBeInTheDocument();
  expect(screen.getByText("mail.example")).toBeInTheDocument();
  press("Threat blocked");
  await waitFor(() =>
    expect(screen.queryByText("mail.example")).not.toBeInTheDocument(),
  );
  expect(screen.getByRole("alert")).toHaveTextContent("no");
});

/** The log holds one query answered with 8.8.8.8, a public address. */
const answered = (change: Partial<Query> = {}) => ({
  queries: [query({ answerIp: "8.8.8.8", answerPublic: true, ...change })],
  next: null,
});
const found = (details: AddressInfo[], status: AddrInfoStatus = "ready") =>
  Response.json({ details, status });
const address = () => screen.findByRole("button", { name: "About 8.8.8.8" });
/** Waits until the page was told whether there is a key. */
async function keyKnown() {
  const { calls, results } = vi.mocked(fetch).mock;
  const index = () => calls.findIndex(([path]) => path === "/api/v1/addrinfo");
  await waitFor(() => expect(index()).toBeGreaterThanOrEqual(0));
  await act(async () => {
    const response = (await results[index()]!.value) as Response;
    // Read by the page alone: a macrotask later it has.
    await new Promise((resolve) => setTimeout(resolve));
    expect(response.bodyUsed).toBe(true);
  });
}
async function openWithKey() {
  const button = await address();
  await keyKnown();
  fireEvent.click(button);
}
/** What is unfolded, each label with its value. */
const fields = () =>
  screen
    .getAllByRole("term")
    .map((term) => [term.textContent, term.nextElementSibling!.textContent]);

test("a click looks an address up, once, and a refresh keeps the result", async () => {
  let answer = (_: Response) => {};
  const lookup = vi.fn(
    (_: string[]) => new Promise<Response>((resolve) => (answer = resolve)),
  );
  const asked = stubBackend(() => answered(), { keySet: true, lookup });
  render(<Queries />);
  const button = await address();
  await keyKnown();
  expect(button).toHaveAttribute("aria-expanded", "false");
  fireEvent.click(button);
  // Open at once, the lookup goes on even when it is closed and opened again.
  expect(button).toHaveAttribute("aria-expanded", "true");
  expect(screen.getByText("Asking ipverse …")).toBeInTheDocument();
  fireEvent.click(button);
  fireEvent.click(button);
  await act(async () => answer(found([info()])));
  expect(screen.getAllByText("On no threat list")).toHaveLength(2);
  press("Refresh");
  await waitFor(() => expect(asked).toHaveLength(2));
  await waitFor(() =>
    expect(document.querySelector(".panel")).not.toHaveClass("opacity-60"),
  );
  expect(screen.getAllByText("On no threat list")).toHaveLength(2);
  expect(lookup.mock.calls).toEqual([[["8.8.8.8"]]]);
});

test("a click before the key is known looks up once it is", async () => {
  const lookup = vi.fn((_: string[]) => found([info()]));
  stubBackend(() => answered(), { keySet: true, lookup });
  const backend = fetch;
  let release = () => {};
  const held = new Promise<void>((resolve) => (release = resolve));
  vi.stubGlobal("fetch", async (path: string, init: RequestInit) => {
    if (path === "/api/v1/addrinfo") await held;
    return backend(path, init);
  });
  render(<Queries />);
  fireEvent.click(await address());
  expect(screen.getAllByText("Loading …")[0]).toBeInTheDocument();
  expect(screen.queryByText(/^Not checked against/)).not.toBeInTheDocument();
  expect(lookup).not.toHaveBeenCalled();
  release();
  expect(await screen.findAllByText("On no threat list")).toHaveLength(2);
  expect(lookup.mock.calls).toEqual([[["8.8.8.8"]]]);
});

test("says so when it cannot tell whether there is a key", async () => {
  stubBackend(() => answered());
  const backend = fetch;
  vi.stubGlobal("fetch", async (path: string, init: RequestInit) =>
    path === "/api/v1/addrinfo"
      ? Response.json({ error: "disk gone" }, { status: 500 })
      : backend(path, init),
  );
  render(<Queries />);
  fireEvent.click(await address());
  expect(await screen.findByRole("alert")).toHaveTextContent("disk gone");
  expect(screen.queryByText(/^Not checked against/)).not.toBeInTheDocument();
});

test("the network unfolds all about the address and its network", async () => {
  const listed = info({
    threat: "malicious",
    feedCount: 2,
    flaggedPercent: 1.5,
  });
  const lookup = vi.fn((_: string[]) => found([listed]));
  const networkOf = vi.fn((_: string) => Response.json(network()));
  stubBackend(
    () =>
      answered({
        answerNetwork: { ...google, name: "<b>Google</b>" },
        answerInfo: listed,
      }),
    { keySet: true, lookup, networkOf },
  );
  render(<Queries />);
  const button = await address();
  expect(screen.getByText("<b>Google</b>, US")).toBe(button);
  expect(await screen.findByText("On 2 threat lists")).toHaveClass(
    "text-danger-ink",
  );
  expect(screen.queryByText("dns.google")).not.toBeInTheDocument();
  expect(networkOf).not.toHaveBeenCalled();
  fireEvent.click(button);
  expect(await screen.findByText("Connections")).toBeInTheDocument();
  expect(fields()).toEqual([
    ["Hostname", "dns.google"],
    ["Owner", "Google LLC"],
    ["AS", "AS15169 GOOGLE"],
    ["Country", "United States"],
    ["Kind", "Hosting"],
    ["Registered", "Mar 2000"],
    ["Size", "2.6M IPv4 addresses"],
    ["Blocks", "64 IPv4, 12 IPv6"],
    ["This block", "8.8.8.0/24"],
    ["Flagged", "1.5% of the whole network, not this address"],
    ["Role", "Mid-size transit network"],
    ["Connected by", "LumenAS6453and 3 more"],
    ["Carries", "18 other networks"],
    ["Peers with", "1 network"],
  ]);
  fireEvent.click(button);
  expect(screen.queryByText("dns.google")).not.toBeInTheDocument();
  expect(networkOf.mock.calls).toEqual([["/api/v1/networks/8.8.8.8"]]);
  // Known from before, but a click asks.
  expect(lookup.mock.calls).toEqual([[["8.8.8.8"]]]);
});

test("what is not known of a network is left out", async () => {
  stubBackend(
    () => answered({ answerNetwork: { ...google, name: "", country: "" } }),
    {
      networkOf: () =>
        Response.json(
          network({
            name: "",
            handle: "",
            country: "",
            countryName: "",
            category: "",
            role: "",
            registered: "",
            connected: false,
            ipv4: 0,
            ipv4Blocks: 0,
            ipv6Blocks: 0,
            providers: [],
            providerNum: 0,
            customers: 0,
            peers: 0,
            shared: true,
          }),
        ),
    },
  );
  render(<Queries />);
  expect(await screen.findByText("AS15169")).toBeInTheDocument();
  fireEvent.click(await address());
  expect(await screen.findByText("Nothing is known.")).toBeInTheDocument();
  expect(fields()).toEqual([
    ["AS", "AS15169 "],
    ["This block", "8.8.8.0/24"],
  ]);
  expect(
    screen.getByText(/^Other networks announce this block too/),
  ).toBeInTheDocument();
  // Nothing stands between the pairs.
  expect(screen.queryByText("0")).not.toBeInTheDocument();
});

test("a block of several networks says so in the row", async () => {
  stubBackend(() => answered({ answerNetwork: { ...google, shared: true } }));
  render(<Queries />);
  expect(
    await screen.findByText("Google LLC, US and others"),
  ).toBeInTheDocument();
});

test("an address without a network says so", async () => {
  stubBackend(() => answered(), {
    networkOf: () => Response.json({ error: "not found" }, { status: 404 }),
  });
  render(<Queries />);
  const button = await address();
  expect(button).toHaveTextContent("Unknown network");
  fireEvent.click(button);
  expect(
    await screen.findByText("No network is known for this address."),
  ).toBeInTheDocument();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

test("a network that does not load says why", async () => {
  // As before the first download: that is not the same as none.
  stubBackend(() => answered(), {
    networkOf: () => Response.json({ error: "not there yet" }, { status: 409 }),
  });
  render(<Queries />);
  fireEvent.click(await address());
  expect(await screen.findByRole("alert")).toHaveTextContent("not there yet");
});

test("what is known already is shown until the new answer is there", async () => {
  const answers = [
    // The gateway failed: what is stored comes back.
    found([info({ checkedAt: daysAgo(8) })], "failing"),
    found([info({ checkedAt: daysAgo(0), feedCount: 3 })]),
  ];
  const lookup = vi.fn((_: string[]) => answers.shift()!);
  stubBackend(() => answered({ answerInfo: info({ checkedAt: daysAgo(8) }) }), {
    keySet: true,
    lookup,
  });
  render(<Queries />);
  await screen.findByText("On no threat list");
  const button = await address();
  fireEvent.click(button);
  expect(screen.getAllByText("On no threat list")).toHaveLength(2);
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "The gateway is not answering.",
  );
  fireEvent.click(button);
  expect(lookup).toHaveBeenCalledTimes(1);
  fireEvent.click(button);
  expect(await screen.findAllByText("On 3 threat lists")).toHaveLength(2);
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  expect(lookup.mock.calls).toEqual([[["8.8.8.8"]], [["8.8.8.8"]]]);
});

test.each([
  ["quota", "This month's lookups are used up."],
  ["key_refused", "The gateway refused the key."],
  ["failing", "The gateway is not answering."],
  ["ready", "No details now, try again later."],
] as const)("a lookup without a result says why: %s", async (status, text) => {
  stubBackend(() => answered(), {
    keySet: true,
    lookup: () => found([], status),
  });
  render(<Queries />);
  await openWithKey();
  expect(await screen.findByRole("alert")).toHaveTextContent(text);
  expect(screen.getByRole("button", { name: "Look up" })).toBeEnabled();
});

test("a lookup that fails says why", async () => {
  stubBackend(() => answered(), { keySet: true });
  render(<Queries />);
  await openWithKey();
  expect(await screen.findByRole("alert")).toHaveTextContent("no lookup");
});

test.each<[Partial<AddressInfo>, string, string]>([
  [{}, "On no threat list", "text-muted"],
  // Of the network, which says nothing about the address.
  [{ reputation: "evil" }, "On no threat list", "text-muted"],
  [{ threat: "unknown" }, "Not rated", "text-muted"],
  [{ threat: "unknown", feedCount: 1 }, "On 1 threat list", "text-ochre"],
  [{ threat: "suspicious" }, "Rated suspicious", "text-ochre"],
  [{ threat: "suspicious", feedCount: 2 }, "On 2 threat lists", "text-ochre"],
  [
    { threat: "malicious", feedCount: 4 },
    "On 4 threat lists",
    "text-danger-ink",
  ],
])("%o reads %s", async (change, text, tone) => {
  stubBackend(() => answered({ answerInfo: info(change) }), { keySet: true });
  render(<Queries />);
  expect(await screen.findByText(text)).toHaveClass(tone);
  expect(screen.queryByText(/evil/i)).not.toBeInTheDocument();
});

const v6 = "2001:4860:4860::8888";
/** A and AAAA of a name, asked at once, the latest first as the log has them. */
const pair = (a: Partial<Query> = {}, aaaa: Partial<Query> = {}) => ({
  queries: [
    query({
      id: 2,
      qtype: "AAAA",
      answerIp: v6,
      answerPublic: true,
      answerNetwork: google,
      durationMs: 9,
      ...aaaa,
    }),
    query({
      id: 1,
      answerIp: "8.8.8.8",
      answerPublic: true,
      answerNetwork: google,
      ...a,
    }),
  ],
  next: null,
});
const rows = () => screen.getAllByText("mail.example").length;

test("A and AAAA of a name share a row, one click is for both", async () => {
  const lookup = vi.fn((_: string[]) =>
    found([info({ feedCount: 2 }), info({ address: v6 })]),
  );
  const networkOf = vi.fn((path: string) =>
    Response.json(
      network({
        prefix: path.endsWith("8.8.8.8") ? "8.8.8.0/24" : "2001:4860::/32",
      }),
    ),
  );
  stubBackend(() => pair({ cached: true }), {
    keySet: true,
    lookup,
    networkOf,
  });
  render(<Queries />);
  const button = await screen.findByRole("button", {
    name: `About 8.8.8.8 and ${v6}`,
  });
  expect(rows()).toBe(1);
  expect(screen.getByText("A, AAAA")).toBeInTheDocument();
  expect(screen.getAllByText("Google LLC, US")).toEqual([button]);
  // The slower one; from the cache was one of them only.
  expect(screen.getByText("18 ms")).toHaveAttribute(
    "title",
    "A: 18 ms, cached\nAAAA: 9 ms",
  );
  expect(screen.queryByText("Cached")).not.toBeInTheDocument();
  await keyKnown();
  fireEvent.click(button);
  expect(await screen.findByText("These addresses")).toBeInTheDocument();
  expect(await screen.findAllByText("On 2 threat lists")).toHaveLength(2);
  expect(screen.getAllByText("On no threat list")).toHaveLength(2);
  expect(lookup.mock.calls).toEqual([[["8.8.8.8", v6]]]);
  expect(await screen.findByText("8.8.8.0/24, 2001:4860::/32")).toBeVisible();
  expect(screen.getAllByText("Connections")).toHaveLength(1);
});

test("a pair in two networks has the details of each", async () => {
  const lookup = vi.fn((_: string[]) => found([info({ address: v6 })]));
  stubBackend(
    () => pair({ answerNetwork: { ...google, asn: 64500, name: "Other" } }),
    { keySet: true, lookup, networkOf: () => Response.json(network()) },
  );
  render(<Queries />);
  await address();
  expect(rows()).toBe(1);
  expect(screen.getByText("Other, US")).toBeInTheDocument();
  await keyKnown();
  press(`About ${v6}`);
  expect(await screen.findByText("This address")).toBeInTheDocument();
  expect(lookup.mock.calls).toEqual([[[v6]]]);
});

test("of a pair with one address only that is shown", async () => {
  stubBackend(() =>
    pair({}, { answerIp: "", answerPublic: false, answerNetwork: null }),
  );
  render(<Queries />);
  await address();
  expect(rows()).toBe(1);
  expect(screen.queryByText("–")).not.toBeInTheDocument();
});

test.each<[string, Partial<Query>]>([
  ["device", { deviceId: 9 }],
  ["address", { clientIp: "192.168.1.35" }],
  ["result", { result: "blocked" }],
  ["reason", { rule: "example" }],
  ["answer code", { rcode: "SERVFAIL", answerIp: "" }],
  ["route", { route: "Search" }],
])("a pair stays apart when the %s differs", async (_, aaaa) => {
  stubBackend(() => pair({}, aaaa));
  render(<Queries />);
  await address();
  // A rule splits the name into the part it is for and the rest.
  expect(document.querySelectorAll("tbody > tr")).toHaveLength(2);
});

test("a refresh completes a pair, its details stay open", async () => {
  const [aaaa, a] = pair().queries;
  let answeredToo = false;
  stubBackend(() => ({
    queries: answeredToo ? [aaaa!, a!] : [a!],
    next: null,
  }));
  render(<Queries />);
  fireEvent.click(await address());
  answeredToo = true;
  press("Refresh");
  expect(
    await screen.findByRole("button", { name: `About 8.8.8.8 and ${v6}` }),
  ).toHaveAttribute("aria-expanded", "true");
});

test("the next page completes a pair, its details stay open", async () => {
  const [aaaa, a] = pair().queries;
  stubBackend((search) =>
    search ? { queries: [a!], next: null } : { queries: [aaaa!], next: "c1" },
  );
  render(<Queries />);
  fireEvent.click(await screen.findByRole("button", { name: `About ${v6}` }));
  press("Load more");
  expect(
    await screen.findByRole("button", { name: `About 8.8.8.8 and ${v6}` }),
  ).toHaveAttribute("aria-expanded", "true");
  expect(rows()).toBe(1);
});

test("an address that is not public stays text", async () => {
  const lookup = vi.fn(() => found([]));
  stubBackend(
    () => ({
      queries: [
        ...answered().queries,
        query({ id: 2, answerIp: "192.168.1.7" }),
      ],
      next: null,
    }),
    { keySet: true, lookup },
  );
  render(<Queries />);
  await address();
  const row = within(screen.getByText("192.168.1.7").closest("tr")!);
  expect(row.queryByRole("button", { name: /^About/ })).toBeNull();
});

test("a full IPv6 address is cut in the middle, but copied whole", async () => {
  const ip = "2a02:26f0:3400:198:1111:2222:2e6f:b33a";
  const client = "2001:db8:7a1c:fa00:1c5d:7ab2:9f01:44c8";
  stubBackend(() => answered({ answerIp: ip, clientIp: client }));
  render(<Queries />);
  for (const each of [ip, client]) {
    const shown = await screen.findByTitle(each);
    expect(shown).toHaveTextContent(each);
    expect(shown.querySelector(".cut")).not.toBeNull();
  }
});

test("without a key an address shows its network, unchecked", async () => {
  const lookup = vi.fn(() => found([]));
  stubBackend(
    () =>
      answered({
        answerNetwork: google,
        // From when there was a key.
        answerInfo: info({ threat: "malicious", feedCount: 2 }),
      }),
    { lookup },
  );
  render(<Queries />);
  await openWithKey();
  expect(await screen.findByText("Connections")).toBeInTheDocument();
  expect(screen.getByText(/^Not checked against/)).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Add an API key" })).toHaveAttribute(
    "href",
    "/settings?tab=detection",
  );
  expect(screen.queryByText("On 2 threat lists")).not.toBeInTheDocument();
  expect(lookup).not.toHaveBeenCalled();
});

test("an empty log and an empty answer read differently", async () => {
  stubBackend(() => ({ queries: [], next: null }));
  render(<Queries />);
  expect(await screen.findByText("No queries yet.")).toBeInTheDocument();
  press("Allowed");
  expect(await screen.findByText("No queries match.")).toBeInTheDocument();
});

const policy = (id: number, more: Partial<Policy> = {}): Policy => ({
  id,
  name: id === 1 ? "Default" : "Kids",
  default: id === 1,
  allow: [],
  block: [],
  lists: [],
  pausedUntil: null,
  devices: 1,
  safeSearch: false,
  youtube: "",
  services: [],
  freeTimes: [],
  servicesFreeUntil: null,
  ...more,
});

const verdict = (change: Partial<DomainLookup> = {}): DomainLookup => ({
  domain: "",
  blocked: true,
  rule: "ads.example",
  source: "Trackers",
  class: "nuisance",
  rewrite: [],
  rewriteTarget: null,
  safeSearch: null,
  ...change,
});
const threat = () =>
  Response.json(verdict({ source: "Botnets", class: "threat" }));

/** A log with these queries over a backend that stores own domains. */
function stubRules(
  queries: Query[],
  {
    rules = { allow: [], block: [] },
    policies = [policy(1), policy(2)],
    pausedUntil = null,
  }: {
    rules?: Rules;
    policies?: Policy[];
    pausedUntil?: string | null;
  } = {},
) {
  const backend = {
    rules,
    policies,
    /** What a lookup answers, one after the other; then the last one again. */
    lookups: [() => Response.json(verdict())] as (() =>
      Response | Promise<Response>)[],
    /** What refuses to store a rule. */
    refusal: undefined as Response | undefined,
    /** What a write waits for. */
    held: undefined as Promise<void> | undefined,
    looked: [] as string[],
    /** What the devices answer, without it the ones of stubBackend. */
    devices: undefined as (() => Response | Promise<Response>) | undefined,
    written: [] as { call: string; body: unknown }[],
    asked: stubBackend(() => ({ queries, next: null })),
  };
  const others = fetch;
  vi.stubGlobal("fetch", async (path: string, init: RequestInit) => {
    const call = `${init.method} ${path.replace("/api/v1/", "")}`;
    if (call === "GET rules") return Response.json(backend.rules);
    if (call === "GET policies")
      return Response.json({ policies: backend.policies });
    if (call === "GET pause") return Response.json({ until: pausedUntil });
    if (call === "GET devices" && backend.devices) return backend.devices();
    if (call.startsWith("GET lookup")) {
      backend.looked.push(call.replace("GET lookup", ""));
      const [next] = backend.lookups;
      if (backend.lookups.length > 1) backend.lookups.shift();
      return next!();
    }
    const [, id, name] =
      /^PUT (?:policies\/(\d+)\/)?rules\/(.+)$/.exec(call) ?? [];
    if (!name) return others(path, init);
    const body = JSON.parse(init.body as string) as { action: keyof Rules };
    backend.written.push({ call, body });
    await backend.held;
    if (backend.refusal) return backend.refusal;
    const store = <T extends Rules>(set: T): T => {
      const without = (list: string[]) => list.filter((d) => d !== name);
      const next = {
        ...set,
        allow: without(set.allow),
        block: without(set.block),
      };
      next[body.action].push(name);
      return next;
    };
    if (id === undefined) backend.rules = store(backend.rules);
    else
      backend.policies = backend.policies.map((p) =>
        p.id === Number(id) ? store(p) : p,
      );
    return new Response(null, { status: 204 });
  });
  return backend;
}

/** One a nuisance list blocked. */
const listed = (change: Partial<Query> = {}) =>
  query({
    name: "cdn.ads.example",
    domain: "ads.example",
    result: "blocked",
    list: "Trackers",
    policy: 2,
    ...change,
  });

const dialog = () => within(screen.getByRole("dialog"));
/** Until the dialog knows the profile of today, nothing is chosen. */
const chosen = () =>
  waitFor(() =>
    expect(dialog().getByRole("radio", { name: /^Profile / })).toBeChecked(),
  );
const ask = async (name: string) => {
  fireEvent.click(await screen.findByRole("button", { name }));
  await chosen();
};
const add = () => dialog().getByRole("button", { name: "Add" });
const choose = (label: RegExp | string) =>
  fireEvent.click(dialog().getByRole("radio", { name: label }));
/** What the dialog says about other own rules. */
const said = () =>
  dialog()
    .queryAllByRole("status")
    .map((line) => line.textContent);
const written = () =>
  waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());

test.each<[string, Partial<Query>, "Block" | "Allow" | undefined]>([
  ["allowed", {}, "Block"],
  ["redirected by Safe Search", { note: "safesearch" }, "Block"],
  ["rewritten", { note: "rewritten" }, undefined],
  ["let through by a pause", { note: "paused", list: "Trackers" }, undefined],
  [
    "blocked by a list",
    { result: "blocked", list: "Trackers", rule: "x.example" },
    "Allow",
  ],
  [
    "blocked by an own domain",
    { result: "blocked", rule: "x.example" },
    undefined,
  ],
  ["pointing into the home", { result: "blocked", note: "rebind" }, "Allow"],
  ...(["safesearch", "service", "bypass", "frozen", "banned"] as const).map(
    (note): [string, Partial<Query>, undefined] => [
      `refused: ${note}`,
      { result: "blocked", note, list: "A list" },
      undefined,
    ],
  ),
  [
    "blocked as a threat",
    { result: "threat_blocked", list: "Botnets" },
    undefined,
  ],
])("a query %s offers what can be done", async (_, change, action) => {
  stubRules([
    query({ ...change, name: "asked.example" }),
    query({ id: 2, name: "other.example" }),
  ]);
  render(<Queries />);
  // The own domains are there by now: every row shows what it offers.
  await screen.findByRole("button", { name: "Block other.example" });
  const row = within(screen.getByRole("row", { name: /asked\.example/ }));
  expect(
    row.queryAllByRole("button").map((button) => button.textContent),
  ).toEqual(action ? [action] : []);
});

test("blocks the name in the device's profile and leaves the log alone", async () => {
  const name = "mail.example";
  const backend = stubRules([
    query({ policy: 2 }),
    query({ id: 2, policy: 2, name: `imap.${name}`, deviceName: "tablet" }),
    query({ id: 3, policy: 1, deviceId: 5, deviceName: "desk" }),
  ]);
  render(<Queries />);
  await screen.findByRole("button", { name: `Block imap.${name}` });
  fireEvent.click(screen.getAllByRole("button", { name: `Block ${name}` })[0]!);
  await chosen();
  expect(
    dialog().getByRole("heading", { name: "Block domain" }),
  ).toBeInTheDocument();
  const profile = dialog().getByRole("radio", { name: "Profile Kids" });
  expect(profile).toBeChecked();
  expect(profile).toHaveAccessibleDescription("the profile of laptop");
  expect(dialog().getByRole("radio", { name })).toBeChecked();
  // Its registrable domain is the name itself.
  expect(dialog().getAllByRole("radio")).toHaveLength(3);
  expect(
    dialog().getByText(
      "Covers the name and everything below it. Devices may keep the old answer until it expires.",
    ),
  ).toBeInTheDocument();
  expect(said()).toEqual([]);
  fireEvent.click(add());
  const now = await screen.findAllByRole("link", {
    name: "Now blocked (Kids)",
  });
  expect(backend.written).toEqual([
    { call: "PUT policies/2/rules/mail.example", body: { action: "block" } },
  ]);
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  expect(now).toHaveLength(2);
  expect(now[0]).toHaveAttribute("href", "/profiles?profile=2");

  const [, first, second, third] = screen.getAllByRole("row");
  for (const row of [first!, second!]) {
    expect(
      within(row).getByRole("img", { name: "Allowed" }),
    ).toBeInTheDocument();
    expect(within(row).queryByRole("button")).not.toBeInTheDocument();
  }
  // Another profile.
  expect(
    within(third!).queryByRole("link", { name: /^Now / }),
  ).not.toBeInTheDocument();
  expect(
    within(third!).getByRole("button", { name: `Block ${name}` }),
  ).toBeInTheDocument();
  expect(backend.asked).toEqual([""]);
});

test("blocks the whole domain in every profile", async () => {
  const backend = stubRules([
    query({ policy: 2, name: "a.shop.example", domain: "shop.example" }),
    query({ id: 2, policy: 1, name: "b.shop.example", domain: "shop.example" }),
  ]);
  render(<Queries />);
  await ask("Block a.shop.example");
  choose("All profiles");
  choose("shop.example and everything below it");
  fireEvent.click(add());
  const now = await screen.findAllByRole("link", {
    name: /^Now blocked \(all\u00a0profiles\)$/,
  });
  expect(now).toHaveLength(2);
  expect(now[0]).toHaveAttribute("href", "/lists");
  expect(backend.written).toEqual([
    { call: "PUT rules/shop.example", body: { action: "block" } },
  ]);
});

test("without a known device the default profile is chosen", async () => {
  const backend = stubRules([query({ deviceId: 0, deviceName: "" })]);
  render(<Queries />);
  await ask("Block mail.example");
  const profile = dialog().getByRole("radio", { name: "Profile Default" });
  expect(profile).toBeChecked();
  expect(profile).toHaveAccessibleDescription(
    "No device is known for this entry.",
  );
  fireEvent.click(add());
  await written();
  expect(backend.written.map(({ call }) => call)).toEqual([
    "PUT policies/1/rules/mail.example",
  ]);
});

test("a profile removed since stands for the default one", async () => {
  stubRules([query({ policy: 7 })]);
  render(<Queries />);
  await ask("Block mail.example");
  expect(
    dialog().getByRole("radio", { name: "Profile Default" }),
  ).toBeChecked();
});

test("allows the name alone, and asks the threat lists twice", async () => {
  const backend = stubRules([listed({ rule: "ads.example" })]);
  let answer!: (response: Response) => void;
  backend.lookups.unshift(() => new Promise((resolve) => (answer = resolve)));
  render(<Queries />);
  await ask("Allow cdn.ads.example");
  await waitFor(() => expect(backend.looked).toHaveLength(1));
  expect(add()).toBeDisabled();
  expect(
    dialog().getByRole("heading", { name: "Allow domain" }),
  ).toBeInTheDocument();
  expect(dialog().getAllByRole("radio")).toHaveLength(2);
  expect(
    dialog().getByText(
      "Wins over every list for this name, everything below it and whatever it points to.",
    ),
  ).toBeInTheDocument();
  answer(Response.json(verdict()));
  await waitFor(() => expect(add()).toBeEnabled());
  fireEvent.click(add());
  expect(
    await screen.findByRole("link", {
      name: "Now allowed (Kids)",
    }),
  ).toBeInTheDocument();
  expect(backend.looked).toEqual(
    Array(2).fill("?domain=cdn.ads.example&policy=2"),
  );
  expect(backend.written).toEqual([
    { call: "PUT policies/2/rules/cdn.ads.example", body: { action: "allow" } },
  ]);
  expect(
    screen.queryByRole("button", { name: "Allow cdn.ads.example" }),
  ).not.toBeInTheDocument();
});

const threatText =
  "A threat list blocks this name now. It is not allowed from the log.";

test("a name on a threat list is not allowed", async () => {
  const backend = stubRules([listed()]);
  backend.lookups = [threat];
  render(<Queries />);
  await ask("Allow cdn.ads.example");
  expect(await dialog().findByRole("alert")).toHaveTextContent(threatText);
  expect(
    dialog().queryByRole("button", { name: "Add" }),
  ).not.toBeInTheDocument();
  expect(backend.written).toEqual([]);
});

test("nor one that got on a threat list since the dialog opened", async () => {
  const backend = stubRules([listed()]);
  backend.lookups.push(threat);
  render(<Queries />);
  await ask("Allow cdn.ads.example");
  await waitFor(() => expect(add()).toBeEnabled());
  fireEvent.click(add());
  expect(await dialog().findByRole("alert")).toHaveTextContent(threatText);
  expect(backend.looked).toHaveLength(2);
  expect(backend.written).toEqual([]);
});

const lookedUp = (...names: string[]) =>
  names.map((name) => `?domain=${name}&policy=2`);
const harmless = () => Response.json(verdict());

test("the alias a list blocked is looked up as well", async () => {
  const backend = stubRules([listed({ rule: "tracker.example" })]);
  backend.lookups = [harmless, threat];
  render(<Queries />);
  await ask("Allow cdn.ads.example");
  expect(await dialog().findByRole("alert")).toHaveTextContent(threatText);
  expect(backend.looked).toEqual(
    lookedUp("cdn.ads.example", "tracker.example"),
  );
  expect(backend.written).toEqual([]);
});

test("and again at the click", async () => {
  const backend = stubRules([listed({ rule: "tracker.example" })]);
  backend.lookups = [harmless, harmless, harmless, threat];
  render(<Queries />);
  await ask("Allow cdn.ads.example");
  await waitFor(() => expect(add()).toBeEnabled());
  fireEvent.click(add());
  expect(await dialog().findByRole("alert")).toHaveTextContent(threatText);
  expect(backend.looked).toEqual(
    Array(2).fill(lookedUp("cdn.ads.example", "tracker.example")).flat(),
  );
  expect(backend.written).toEqual([]);
});

test("the address of a name that points into the home is not", async () => {
  const backend = stubRules([
    listed({ note: "rebind", list: "", rule: "fd00::1" }),
  ]);
  render(<Queries />);
  await ask("Allow cdn.ads.example");
  await waitFor(() => expect(add()).toBeEnabled());
  expect(backend.looked).toEqual(lookedUp("cdn.ads.example"));
});

test("a rule shows where it counts, not on what goes before it", async () => {
  stubRules(
    [
      query({ name: "plain.example" }),
      query({ id: 2, name: "rewritten.example", note: "rewritten" }),
      query({
        id: 3,
        name: "banned.example",
        note: "banned",
        result: "blocked",
      }),
    ],
    { rules: { allow: [], block: ["example"] } },
  );
  render(<Queries />);
  expect(await screen.findByText(/^Now blocked/)).toBeInTheDocument();
  const row = (name: string) =>
    within(screen.getByRole("row", { name: new RegExp(name) }));
  expect(row("plain.example").getByText(/^Now blocked/)).toBeInTheDocument();
  expect(screen.getAllByText(/^Now /)).toHaveLength(1);
});

test("an own rule that refused the query and still stands is said once", async () => {
  const refused = (id: number, name: string, rule: string) =>
    query({ id, name, result: "blocked", rule });
  stubRules(
    [
      refused(1, "www.kept.example", "kept.example"),
      refused(2, "www.gone.example", "gone.example"),
      refused(3, "www.freed.example", "freed.example"),
    ],
    { rules: { allow: ["freed.example"], block: ["kept.example"] } },
  );
  render(<Queries />);
  const link = await screen.findByRole("link", { name: /^Own rule/ });
  expect(link).toHaveAttribute("href", "/lists");
  expect(link).toHaveAttribute("title", "The rule is for kept.example");
  const lines = screen
    .getAllByRole("row")
    .slice(1)
    .map((row) =>
      [...row.querySelectorAll("td:nth-child(3) small")].map(
        (line) => line.textContent,
      ),
    );
  expect(lines).toEqual([
    ["Own rule (all\u00a0profiles)"],
    ["Own rule"],
    ["Own rule", "Now allowed (all\u00a0profiles)"],
  ]);
});

test("a name no rule can hold offers nothing", async () => {
  const names = ["", "two words.example", "a..example", "bücher.example"];
  stubRules([
    ...names.map((name, id) => query({ id: id + 2, name })),
    query({ name: "fine.example" }),
  ]);
  render(<Queries />);
  await screen.findByRole("button", { name: "Block fine.example" });
  expect(screen.getAllByRole("button", { name: /^Block / })).toHaveLength(1);
});

/** The devices with laptop in this profile. */
const laptopIn = (policy: number) => () =>
  Response.json({
    devices: [{ id: 4, label: "laptop", addresses: [], policy }],
  });

test("a row goes by the profile its device has by now", async () => {
  const backend = stubRules([query({ policy: 1 })], {
    policies: [policy(1), policy(2, { block: ["mail.example"] })],
  });
  backend.devices = laptopIn(2);
  render(<Queries />);
  expect(await screen.findByText("Now blocked (Kids)")).toBeInTheDocument();
  expect(
    screen.queryByRole("button", { name: "Block mail.example" }),
  ).not.toBeInTheDocument();
});

test("the dialog asks for the device's profile before it chooses one", async () => {
  const backend = stubRules([query({ policy: 1 })]);
  backend.devices = laptopIn(1);
  render(<Queries />);
  const button = await screen.findByRole("button", {
    name: "Block mail.example",
  });
  // Moved elsewhere since.
  let answer!: () => void;
  backend.devices = () =>
    new Promise((resolve) => (answer = () => resolve(laptopIn(2)())));
  fireEvent.click(button);
  for (const radio of dialog().getAllByRole("radio", { name: /profile/i }))
    expect(radio).not.toBeChecked();
  expect(add()).toBeDisabled();
  await waitFor(() => expect(answer).toBeDefined());
  backend.devices = laptopIn(2);
  answer();
  await waitFor(() =>
    expect(dialog().getByRole("radio", { name: "Profile Kids" })).toBeChecked(),
  );
  fireEvent.click(add());
  // The row learns of it too.
  expect(await screen.findByText("Now blocked (Kids)")).toBeInTheDocument();
  expect(backend.written.map(({ call }) => call)).toEqual([
    "PUT policies/2/rules/mail.example",
  ]);
});

test("without an answer it chooses the profile it knows", async () => {
  const backend = stubRules([query({ policy: 1 })]);
  backend.devices = laptopIn(2);
  render(<Queries />);
  await screen.findByRole("option", { name: "laptop" });
  backend.devices = () =>
    Response.json({ error: "no devices" }, { status: 500 });
  await ask("Block mail.example");
  expect(dialog().getByRole("radio", { name: "Profile Kids" })).toBeChecked();
  expect(add()).toBeEnabled();
});

const failed = () => Response.json({ error: "no lookup" }, { status: 500 });

test.each([
  ["when the dialog opens", 1],
  ["at the click", 2],
])("without an answer %s nothing is allowed", async (_, lookups) => {
  const backend = stubRules([listed()]);
  if (lookups === 1) backend.lookups = [failed];
  else backend.lookups.push(failed);
  render(<Queries />);
  await ask("Allow cdn.ads.example");
  if (lookups === 2) {
    await waitFor(() => expect(add()).toBeEnabled());
    fireEvent.click(add());
  }
  expect(await dialog().findByRole("alert")).toHaveTextContent("no lookup");
  await waitFor(() => expect(add()).toBeDisabled());
  expect(backend.looked).toHaveLength(lookups);
  expect(backend.written).toEqual([]);

  backend.lookups = [harmless];
  fireEvent.click(dialog().getByRole("button", { name: "Try again" }));
  await waitFor(() => expect(add()).toBeEnabled());
  expect(dialog().queryByRole("alert")).not.toBeInTheDocument();
  expect(
    dialog().queryByRole("button", { name: "Try again" }),
  ).not.toBeInTheDocument();
  expect(backend.looked).toHaveLength(lookups + 1);
  fireEvent.click(add());
  await written();
  expect(backend.written).toHaveLength(1);
});

test("cancelled while it asks the threat lists, nothing is allowed", async () => {
  const backend = stubRules([listed()]);
  let answer!: (response: Response) => void;
  backend.lookups.push(() => new Promise((resolve) => (answer = resolve)));
  render(<Queries />);
  await ask("Allow cdn.ads.example");
  await waitFor(() => expect(add()).toBeEnabled());
  fireEvent.click(add());
  await waitFor(() => expect(backend.looked).toHaveLength(2));
  fireEvent.click(dialog().getByRole("button", { name: "Cancel" }));
  await act(async () => answer(Response.json(verdict())));
  // The next one goes through: a write of the first would stand before it.
  backend.lookups = [() => Response.json(verdict())];
  await ask("Allow cdn.ads.example");
  choose("All profiles");
  await waitFor(() => expect(add()).toBeEnabled());
  fireEvent.click(add());
  await written();
  expect(backend.written.map(({ call }) => call)).toEqual([
    "PUT rules/cdn.ads.example",
  ]);
});

const mail = { policy: 2, name: "a.mail.example", domain: "mail.example" };

test("the same rule for every profile does not keep the profile from one", async () => {
  stubRules([query(mail)], {
    rules: { allow: [], block: ["mail.example"] },
    policies: [policy(1), policy(2, { allow: ["a.mail.example"] })],
  });
  render(<Queries />);
  expect(await screen.findByText("Now allowed (Kids)")).toBeInTheDocument();
  await ask("Block a.mail.example");
  expect(said()).toEqual(["Replaces your allow rule for a.mail.example."]);
  expect(add()).toBeEnabled();
  choose("All profiles");
  expect(said()).toEqual([
    "Your block rule for mail.example covers this already.",
  ]);
  expect(add()).toBeDisabled();
  expect(dialog().getByRole("link", { name: "mail.example" })).toHaveAttribute(
    "href",
    "/lists",
  );
});

test("the same domain with the other action is replaced", async () => {
  const backend = stubRules([query(mail)], {
    policies: [policy(1), policy(2, { allow: ["a.mail.example"] })],
  });
  render(<Queries />);
  await ask("Block a.mail.example");
  expect(said()).toEqual(["Replaces your allow rule for a.mail.example."]);
  // The wider one leaves it, and it wins for the name.
  choose("mail.example and everything below it");
  expect(said()).toEqual([
    "Your allow rule for a.mail.example stays and wins for that name.",
  ]);
  choose("a.mail.example");
  fireEvent.click(add());
  expect(await screen.findByText("Now blocked (Kids)")).toBeInTheDocument();
  expect(backend.policies[1]).toMatchObject({
    allow: [],
    block: ["a.mail.example"],
  });
});

test("a rule of the profile that wins is named, there and for every profile", async () => {
  const backend = stubRules([query(mail)], {
    policies: [policy(1), policy(2, { allow: ["mail.example"] })],
  });
  render(<Queries />);
  await ask("Block a.mail.example");
  expect(said()).toEqual([
    "Your allow rule for mail.example wins, this one would change nothing.",
  ]);
  expect(add()).toBeDisabled();
  expect(dialog().getByRole("link", { name: "mail.example" })).toHaveAttribute(
    "href",
    "/profiles?profile=2",
  );
  choose("All profiles");
  expect(said()).toEqual([
    "Profile Kids keeps its own rule for mail.example, which wins there.",
  ]);
  fireEvent.click(add());
  await written();
  expect(backend.written).toEqual([
    { call: "PUT rules/a.mail.example", body: { action: "block" } },
  ]);
  // Nothing changed for this profile.
  expect(screen.getByText("Now allowed (Kids)")).toBeInTheDocument();
});

test("says until when a pause holds a block back", async () => {
  const at = (hours: number) => {
    const time = new Date();
    time.setHours(hours, 30, 0, 0);
    return time.toISOString();
  };
  stubRules([query({ policy: 2 })], {
    policies: [policy(1), policy(2, { pausedUntil: at(23) })],
    pausedUntil: at(22),
  });
  render(<Queries />);
  await ask("Block mail.example");
  const hint = (time: string) =>
    `Blocking is paused until ${time}, the rule counts from then.`;
  expect(dialog().getByText(hint("23:30"))).toBeInTheDocument();
  choose("All profiles");
  expect(await dialog().findByText(hint("22:30"))).toBeInTheDocument();
});

test("a refused rule says why and the dialog stays", async () => {
  const backend = stubRules([query({ policy: 2 })]);
  backend.refusal = Response.json({ error: "not a domain" }, { status: 400 });
  render(<Queries />);
  await ask("Block mail.example");
  fireEvent.click(add());
  expect(await dialog().findByRole("alert")).toHaveTextContent("not a domain");
  await waitFor(() => expect(add()).toBeEnabled());
  backend.refusal = undefined;
  fireEvent.click(add());
  await written();
  expect(backend.written).toHaveLength(2);
});

/** A log that shows the problem of a rule whose dialog was closed too early. */
async function refusedLate(meanwhile?: () => Promise<void>) {
  const backend = stubRules([query({ policy: 2 })]);
  backend.refusal = Response.json({ error: "not stored" }, { status: 500 });
  let go!: () => void;
  backend.held = new Promise((resolve) => (go = resolve));
  render(<Queries />);
  await ask("Block mail.example");
  fireEvent.click(add());
  await waitFor(() => expect(backend.written).toHaveLength(1));
  fireEvent(
    screen.getByRole("dialog"),
    new Event("cancel", { cancelable: true }),
  );
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  await meanwhile?.();
  go();
  expect(await screen.findByText("not stored")).toBeInTheDocument();
  return backend;
}
const noAlert = () =>
  waitFor(() => expect(screen.queryByRole("alert")).not.toBeInTheDocument());

test("a rule refused after the dialog was closed says so until the next is stored", async () => {
  const backend = await refusedLate();
  backend.refusal = undefined;
  await ask("Block mail.example");
  // Still about something that is not done.
  expect(screen.getByText("not stored")).toBeInTheDocument();
  fireEvent.click(add());
  await written();
  await noAlert();
});

test.each(["Refresh", "Allowed"])(
  "it hides no problem of the log, and goes with %s",
  async (button) => {
    let works!: typeof fetch;
    await refusedLate(async () => {
      works = fetch;
      vi.stubGlobal("fetch", async (path: string, init: RequestInit) =>
        path.startsWith("/api/v1/queries")
          ? Response.json({ error: "no log" }, { status: 500 })
          : works(path, init),
      );
      fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
      await screen.findByText("no log");
    });
    expect(
      screen.getAllByRole("alert").map((alert) => alert.textContent),
    ).toEqual(["not stored", "no log"]);
    vi.stubGlobal("fetch", works);
    fireEvent.click(screen.getByRole("button", { name: button }));
    expect(screen.queryByText("not stored")).not.toBeInTheDocument();
    await noAlert();
  },
);
