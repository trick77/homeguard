import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

import type {
  AddrInfoState,
  BehaviourSettings,
  CacheEntry,
  Channel,
  ChannelTest,
  Dns,
  DnsSettings,
  DnsUpstream,
  Feature,
  ModelState,
  RestoreReport,
  UpdateState,
} from "./api";
import { navigate } from "./router";
import { Settings } from "./Settings";
import { UnsavedDialog } from "./UnsavedDialog";

const channel = (id: number, more: Partial<Channel> = {}): Channel => ({
  id,
  name: `Channel ${id}`,
  service: "ntfy",
  enabled: true,
  lastResult: "",
  lastError: "",
  lastAt: null,
  ...more,
});

const upstream = (
  id: number,
  more: Partial<DnsUpstream> = {},
): DnsUpstream => ({
  id,
  address: `tls://192.0.2.${id}`,
  encrypted: true,
  dnssec: "validates",
  checkedAt: new Date().toISOString(),
  ...more,
});

const report = (more: Partial<RestoreReport> = {}): RestoreReport => ({
  skippedChannels: [],
  skippedLists: [],
  skippedServices: [],
  skippedDevices: [],
  notReloaded: [],
  ...more,
});

function stubBackend(channels: Channel[]) {
  const backend = {
    channels,
    upstreams: [upstream(1)],
    /** Why an upstream is not added. */
    refusal: undefined as { status: number; error: string } | undefined,
    /** Answers a restore. */
    restore: (): Response | Promise<Response> => Response.json(report()),
    /** Answers a check by hand. */
    checkForUpdate: (): Response | Promise<Response> =>
      new Response(null, { status: 204 }),
    test: { ok: true, error: "" } as ChannelTest,
    password: "correct horse",
    autoIdentify: true,
    behaviour: {
      sensitivity: "normal",
      digestHour: 8,
      rdap: true,
      weeklySummary: true,
    } as BehaviourSettings,
    model: {
      model: "small-model",
      textModel: "large-model",
      status: "ok",
      textStatus: "ok",
      lastError: "",
      lastOkAt: null,
      callsToday: 12,
      dailyCalls: 2_000,
    } as ModelState,
    addrInfo: {
      keySet: false,
      status: "off",
      lastError: "",
      quotaResetAt: null,
      networksAt: null,
      networksError: "",
    } as AddrInfoState,
    features: [
      { id: "model", state: "on", detail: "small-model" },
      { id: "addrinfo", state: "failing", detail: "monthly quota used up" },
      { id: "rdap", state: "on", detail: "" },
      { id: "weekly_summary", state: "on", detail: "" },
      { id: "auto_identify", state: "on", detail: "" },
      { id: "rebind", state: "off", detail: "" },
      { id: "channels", state: "on", detail: "2 of 3 on" },
      { id: "update_check", state: "on", detail: "" },
      { id: "api", state: "on", detail: "read only" },
    ] as Feature[],
    update: {
      version: "0.1.0",
      supported: true,
      enabled: true,
      shown: true,
      latest: "0.1.0",
      notesUrl: "https://github.com/trick77/homeguard/releases/tag/0.1.0",
      available: false,
      checkedAt: new Date().toISOString(),
      lastError: "",
      installable: false,
      installing: false,
      installProblem: "",
    } as UpdateState,
    dns: {
      rateLimit: 20,
      rateLimitExempt: ["192.168.1.7"],
      cacheSize: 10_000,
      cacheMinTtl: 0,
      cacheMaxTtl: 86_400,
      cacheOptimistic: true,
      keepQueriesDays: 30,
      keepHistoryDays: 90,
      rebindProtection: false,
    } as DnsSettings,
    queryRows: 1_234_567,
    cache: [] as CacheEntry[],
    /** At most so many entries in an answer. */
    cacheLimit: 50,
    /** Calls that answer with an error. */
    failing: new Set<string>(),
    /** Calls that never answer, until they are aborted. */
    hanging: new Set<string>(),
    aborted: [] as string[],
    calls: [] as { call: string; body: unknown }[],
    sent: (call: string) =>
      backend.calls.filter((c) => c.call === call).map((c) => c.body),
  };
  const none = () => new Response(null, { status: 204 });
  const dns = (): Dns => ({
    ...backend.dns,
    queryRows: backend.queryRows,
    cacheEntries: backend.cache.length,
  });
  vi.stubGlobal(
    "fetch",
    vi.fn(async (path: string, init: RequestInit) => {
      const call = `${init.method} ${path.replace("/api/v1/", "")}`;
      const body = init.body && JSON.parse(init.body as string);
      backend.calls.push({ call, body });
      if (backend.failing.has(call))
        return Response.json({ error: `${call} failed` }, { status: 500 });
      if (backend.hanging.has(call))
        return new Promise<Response>((_, reject) =>
          init.signal!.addEventListener("abort", () => {
            backend.aborted.push(call);
            reject(init.signal!.reason as Error);
          }),
        );
      if (/^\w+ dns\/cache(\/entries)?\?/.test(call)) {
        const asked = new URLSearchParams(call.split("?")[1]);
        const matches = (e: CacheEntry) =>
          asked.has("search")
            ? e.name.includes(asked.get("search")!)
            : e.name === asked.get("name") && e.type === asked.get("type");
        const found = backend.cache.filter(matches);
        if (init.method === "GET")
          return Response.json({
            matches: found.length,
            entries: found.slice(0, backend.cacheLimit),
          });
        backend.cache = backend.cache.filter((e) => !matches(e));
        return Response.json({ removed: found.length });
      }
      const id = Number(/^\w+ channels\/(\d+)/.exec(call)?.[1]);
      if (/^POST channels\/\d+\/test$/.test(call)) {
        const { ok, error } = backend.test;
        backend.channels = backend.channels.map((c) =>
          c.id === id
            ? { ...c, lastResult: ok ? "ok" : "failed", lastError: error }
            : c,
        );
        return Response.json(backend.test);
      }
      if (call.startsWith("PUT channels/")) {
        backend.channels = backend.channels.map((c) =>
          c.id === id ? { ...c, enabled: body.enabled } : c,
        );
        return none();
      }
      if (call.startsWith("DELETE channels/")) {
        backend.channels = backend.channels.filter((c) => c.id !== id);
        return none();
      }
      if (call.startsWith("DELETE upstreams/")) {
        backend.upstreams = backend.upstreams.filter(
          (u) => call !== `DELETE upstreams/${u.id}`,
        );
        return none();
      }
      switch (call) {
        case "GET dns-routes":
          return Response.json({ routes: [] });
        case "GET upstreams":
          return Response.json({ upstreams: backend.upstreams });
        case "POST upstreams": {
          if (backend.refusal) {
            const { status, error } = backend.refusal;
            return Response.json({ error }, { status });
          }
          const added = upstream(9, {
            address: body.address,
            dnssec: "unknown",
            checkedAt: null,
          });
          backend.upstreams = [...backend.upstreams, added];
          return Response.json(added, { status: 201 });
        }
        case "PUT upstreams/order":
          backend.upstreams = (body.ids as number[]).map((id) =>
            backend.upstreams.find((u) => u.id === id)!,
          );
          return none();
        case "GET channels":
          return Response.json({ channels: backend.channels });
        case "POST channels": {
          const added = channel(99, { name: body.name });
          backend.channels = [...backend.channels, added];
          return Response.json(added);
        }
        case "GET behaviour":
          return Response.json(backend.behaviour);
        case "PUT behaviour":
          backend.behaviour = body;
          return Response.json(backend.behaviour);
        case "PUT dns":
          backend.dns = body;
          return Response.json(dns());
        case "GET dns":
          return Response.json(dns());
        case "POST dns/cache/clear":
          backend.cache = [];
          return none();
        case "GET addrinfo":
          return Response.json(backend.addrInfo);
        case "GET overview":
          return Response.json({
            publicAddress: {
              addresses: [
                { address: "203.0.113.24" },
                { address: "2001:db8:4a1:1::53" },
              ],
              network: { prefix: "2001:db8:4a1::/56" },
            },
          });
        case "PUT addrinfo":
          backend.addrInfo = {
            ...backend.addrInfo,
            keySet: true,
            status: "ready",
          };
          return none();
        case "DELETE addrinfo":
          backend.addrInfo = {
            ...backend.addrInfo,
            keySet: false,
            status: "off",
          };
          return none();
        case "GET features":
          return Response.json({ features: backend.features });
        case "GET identify":
          return Response.json({ enabled: backend.autoIdentify });
        case "PUT identify":
          backend.autoIdentify = body.enabled;
          return none();
        case "GET update":
          return Response.json(backend.update);
        case "PUT update":
          backend.update = {
            ...backend.update,
            enabled: body.enabled,
            shown: body.enabled,
            available: false,
          };
          return none();
        case "POST update/check":
          return backend.checkForUpdate();
        case "POST update/install":
          backend.update = {
            ...backend.update,
            installing: true,
            installProblem: "",
          };
          return none();
        case "POST backup":
          return backend.restore();
        case "GET model":
          return Response.json(backend.model);
        case "POST auth/password":
          if (body.old !== backend.password)
            return Response.json({ error: "wrong password" }, { status: 401 });
          backend.password = body.new;
          return none();
        default:
          throw new Error(`unexpected ${call}`);
      }
    }),
  );
  return backend;
}

beforeEach(() => {
  window.history.replaceState(null, "", "/settings");
  // jsdom has none.
  vi.stubGlobal("scrollTo", vi.fn());
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

function renderTab(tab: string) {
  window.history.replaceState(null, "", `/settings?tab=${tab}`);
  return render(<Settings />);
}
const sections = () =>
  screen
    .getAllByRole("heading", { level: 2 })
    .map((heading) => heading.textContent);

const type = (label: string | RegExp, value: string) =>
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
const press = (name: string) =>
  fireEvent.click(screen.getByRole("button", { name }));
const row = async (name: string) =>
  (await screen.findByRole("switch", { name: `Enable ${name}` })).closest(
    "li",
  )!;

test("a channel shows how its last message went", async () => {
  const lastAt = new Date(Date.now() - 2 * 3_600_000).toISOString();
  stubBackend([
    channel(1, { lastResult: "ok", lastAt }),
    channel(2, { lastResult: "failed", lastError: "no route", lastAt }),
    channel(3),
    channel(4, { enabled: false, lastResult: "failed", lastError: "old" }),
  ]);
  renderTab("notifications");
  expect(await row("Channel 1")).toHaveTextContent("Works");
  expect(await row("Channel 1")).toHaveTextContent("Last message 2 hours ago");
  expect(await row("Channel 1")).toHaveTextContent("ntfy");
  expect(await row("Channel 2")).toHaveTextContent("Failed");
  expect(await row("Channel 2")).toHaveTextContent("no route");
  expect(await row("Channel 3")).toHaveTextContent("Not tested");
  expect(await row("Channel 4")).toHaveTextContent("Switched off");
  expect(await row("Channel 4")).not.toHaveTextContent("old");
});

test("says when unusual behaviour is reported", async () => {
  stubBackend([]);
  renderTab("notifications");
  await screen.findByText(/^No channel yet\./);
  for (const text of [
    "Threats and unusual behaviour are reported to every channel that is on. Nuisances such as trackers are never reported.",
    "Several unusual signals on one device, or one on a freshly registered domain: at once.",
    "A single unusual signal: once a day, in a summary.",
  ])
    expect(screen.getByText(text)).toBeInTheDocument();
});

test("adds a channel and never shows its address again", async () => {
  const backend = stubBackend([]);
  const { container } = renderTab("notifications");
  expect(await screen.findByText(/^No channel yet\./)).toBeInTheDocument();
  press("Add channel");
  expect(screen.getByRole("alert")).toHaveTextContent("Enter a name");
  expect(backend.sent("POST channels")).toEqual([]);

  const url = "ntfy://ntfy.example/secret-topic";
  type("Name", "Phone");
  type("URL", ` ${url} `);
  backend.failing.add("POST channels");
  press("Add channel");
  await waitFor(() =>
    expect(screen.getByRole("alert")).toHaveTextContent("POST channels failed"),
  );
  backend.failing.clear();
  press("Add channel");
  expect(await row("Phone")).toBeInTheDocument();
  expect(backend.sent("POST channels")[1]).toEqual({ name: "Phone", url });
  expect(screen.getByLabelText("Name")).toHaveValue("");
  expect(screen.getByLabelText("URL")).toHaveValue("");
  expect(container.innerHTML).not.toContain("secret-topic");
});

test("a test message says whether it went out", async () => {
  const backend = stubBackend([channel(1)]);
  renderTab("notifications");
  const inRow = within(await row("Channel 1"));
  const send = inRow.getByRole("button", { name: "Send test message" });
  fireEvent.click(send);
  expect(send).toBeDisabled();
  expect(await inRow.findByText("Sent.")).toBeInTheDocument();
  expect(await inRow.findByText("Works")).toBeInTheDocument();

  backend.test = { ok: false, error: "no route" };
  fireEvent.click(send);
  expect(await inRow.findByRole("alert")).toHaveTextContent("no route");
  expect(await inRow.findByText("Failed")).toBeInTheDocument();
  // Once, although the channel's own state now says it too.
  expect(inRow.getAllByText("no route")).toHaveLength(1);
  expect(inRow.queryByText("Sent.")).not.toBeInTheDocument();

  backend.failing.add("POST channels/1/test");
  fireEvent.click(send);
  await waitFor(() =>
    expect(inRow.getByRole("alert")).toHaveTextContent("test failed"),
  );
  expect(send).toBeEnabled();
});

test("switches a channel off, and back when that fails", async () => {
  const backend = stubBackend([channel(1)]);
  renderTab("notifications");
  const inRow = within(await row("Channel 1"));
  const toggle = inRow.getByRole("switch");
  fireEvent.click(toggle);
  expect(toggle).not.toBeChecked();
  expect(inRow.getByText("Switched off")).toBeInTheDocument();
  await waitFor(() => expect(toggle).toBeEnabled());
  expect(backend.sent("PUT channels/1")).toEqual([{ enabled: false }]);

  backend.failing.add("PUT channels/1");
  fireEvent.click(toggle);
  expect(toggle).toBeChecked();
  expect(await inRow.findByRole("alert")).toHaveTextContent(
    "PUT channels/1 failed",
  );
  expect(toggle).not.toBeChecked();
});

test("removes a channel after asking", async () => {
  const backend = stubBackend([channel(1)]);
  renderTab("notifications");
  await row("Channel 1");
  press("Remove Channel 1");
  expect(screen.getByText("Remove this channel?")).toBeInTheDocument();
  expect(backend.sent("DELETE channels/1")).toEqual([]);
  press("Yes");
  expect(await screen.findByText(/^No channel yet\./)).toBeInTheDocument();
  expect(backend.sent("DELETE channels/1")).toHaveLength(1);
});

const sensitivity = (name: string) => screen.getByRole("button", { name });
const digestHour = () => screen.findByLabelText("Daily summary");
const rdap = () =>
  screen.getByRole("switch", {
    name: "Look up the registration date of suspicious domains",
  });

test("changes how behaviour is watched, one setting at a time", async () => {
  const backend = stubBackend([]);
  backend.behaviour = {
    sensitivity: "low",
    digestHour: 21,
    rdap: false,
    weeklySummary: true,
  };
  renderTab("detection");
  const hour = await digestHour();
  expect(hour).toHaveDisplayValue("21:00");
  expect(within(hour).getAllByRole("option")).toHaveLength(24);
  expect(sensitivity("Low")).toHaveAttribute("aria-pressed", "true");
  expect(rdap()).not.toBeChecked();

  fireEvent.click(sensitivity("High"));
  expect(sensitivity("High")).toHaveAttribute("aria-pressed", "true");
  expect(hour).toBeDisabled();
  await waitFor(() => expect(hour).toBeEnabled());
  fireEvent.change(hour, { target: { value: "0" } });
  await waitFor(() => expect(hour).toBeEnabled());
  fireEvent.click(rdap());
  await waitFor(() => expect(rdap()).toBeEnabled());

  expect(backend.sent("PUT behaviour")).toEqual([
    { sensitivity: "high", digestHour: 21, rdap: false, weeklySummary: true },
    { sensitivity: "high", digestHour: 0, rdap: false, weeklySummary: true },
    { sensitivity: "high", digestHour: 0, rdap: true, weeklySummary: true },
  ]);
  expect(sensitivity("High")).toHaveAttribute("aria-pressed", "true");
  expect(hour).toHaveDisplayValue("00:00");
  expect(rdap()).toBeChecked();
});

test("a behaviour setting that was not saved goes back to the saved one", async () => {
  const backend = stubBackend([]);
  renderTab("detection");
  const hour = await digestHour();
  fireEvent.change(hour, { target: { value: "9" } });
  await waitFor(() => expect(hour).toBeEnabled());

  backend.failing.add("PUT behaviour");
  fireEvent.change(hour, { target: { value: "10" } });
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "PUT behaviour failed",
  );
  expect(hour).toHaveDisplayValue("09:00");
});

test("switches the weekly summary, and back when that is not saved", async () => {
  const backend = stubBackend([]);
  renderTab("detection");
  const weekly = await screen.findByRole("switch", { name: "Weekly summary" });
  expect(weekly).toBeChecked();
  expect(weekly.closest("li")).toHaveTextContent(
    "Sent on Mondays at the hour of the daily summary.",
  );
  fireEvent.click(weekly);
  expect(weekly).not.toBeChecked();
  await waitFor(() => expect(weekly).toBeEnabled());
  expect(weekly).not.toBeChecked();
  expect(backend.sent("PUT behaviour")).toEqual([
    { sensitivity: "normal", digestHour: 8, rdap: true, weeklySummary: false },
  ]);

  backend.failing.add("PUT behaviour");
  fireEvent.click(weekly);
  expect(weekly).toBeChecked();
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "PUT behaviour failed",
  );
  expect(weekly).not.toBeChecked();
});

test("switches identifying off, and back when that is not saved", async () => {
  const backend = stubBackend([]);
  renderTab("detection");
  const toggle = await screen.findByRole("switch", {
    name: "Identify unknown devices",
  });
  expect(toggle).toBeChecked();
  // What it does in the network, and where the answers go.
  expect(toggle.closest("li")).toHaveTextContent(/port scan.*language model/);
  fireEvent.click(toggle);
  await waitFor(() => expect(toggle).toBeEnabled());
  expect(toggle).not.toBeChecked();
  expect(backend.sent("PUT identify")).toEqual([{ enabled: false }]);

  backend.failing.add("PUT identify");
  fireEvent.click(toggle);
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "PUT identify failed",
  );
  expect(toggle).not.toBeChecked();
});

const modelSection = async () => {
  await screen.findByText(/calls today$/);
  return within(screen.getByRole("region", { name: "Model" }));
};
const noModel =
  "No model is set up, so signals are not rated. Set BACKEND_LLM_MODEL and the key of its provider (LLMWIRE_<PROVIDER>_API_KEY) in /usr/local/etc/homeguard/homeguard.env, then run service homeguard restart.";
const noTextModel =
  "No text model is set up: incidents get no explanation and the weekly summary only its figures.";

test("shows both models at work", async () => {
  const backend = stubBackend([]);
  backend.model.lastOkAt = new Date(
    Date.now() - 2 * 3_600_000 - 10_000,
  ).toISOString();
  renderTab("detection");
  const model = await modelSection();
  expect(model.getByText("small-model")).toBeInTheDocument();
  expect(model.getByText("large-model")).toBeInTheDocument();
  expect(model.getAllByText("Working")).toHaveLength(2);
  expect(model.getByText("12 of 2,000 calls today")).toBeInTheDocument();
  expect(model.getByText("Last good answer 2 hours ago")).toBeInTheDocument();
  expect(model.queryByText(/^Last error/)).not.toBeInTheDocument();
  expect(model.queryByText(/^No .*model is set up/)).not.toBeInTheDocument();
  expect(model.queryByRole("switch")).not.toBeInTheDocument();
});

test.each([
  ["failing", "Not answering"],
  ["budget", "Daily budget used up"],
] as const)("a model that is %s", async (status, words) => {
  const backend = stubBackend([]);
  backend.model = { ...backend.model, status, lastError: "status 503" };
  renderTab("detection");
  const model = await modelSection();
  expect(model.getByText("small-model").closest("li")).toHaveTextContent(words);
  expect(model.getByText(words)).toHaveClass("warn");
  expect(model.getByText("large-model").closest("li")).toHaveTextContent(
    "Working",
  );
  expect(model.getByText("Last error: status 503")).toBeInTheDocument();
  expect(model.queryByText(/^Last good answer/)).not.toBeInTheDocument();
});

test("without a model says what to set", async () => {
  const backend = stubBackend([]);
  backend.model = {
    ...backend.model,
    model: "",
    textModel: "",
    status: "missing",
    textStatus: "missing",
  };
  renderTab("detection");
  const model = await modelSection();
  expect(model.getAllByText("Not set up")).toHaveLength(2);
  expect(model.getByText(noModel)).toBeInTheDocument();
  expect(model.queryByText(noTextModel)).not.toBeInTheDocument();
});

test("without only the text model says what is lost", async () => {
  const backend = stubBackend([]);
  backend.model = { ...backend.model, textStatus: "missing" };
  renderTab("detection");
  const model = await modelSection();
  expect(model.getByText("large-model").closest("li")).toHaveTextContent(
    "Not set up",
  );
  expect(model.getByText(noTextModel)).toBeInTheDocument();
  expect(model.queryByText(noModel)).not.toBeInTheDocument();
});

const addressSection = async () => {
  await screen.findByLabelText(/API key$/);
  return within(screen.getByRole("region", { name: "Address details" }));
};

test("saves the key for address details, never shows it, removes it", async () => {
  const backend = stubBackend([]);
  const { container } = renderTab("detection");
  const section = await addressSection();
  const click = (name: string) =>
    fireEvent.click(section.getByRole("button", { name }));
  expect(section.getByText(/go to gateway\.ipverse\.net/)).toHaveTextContent(
    "Only your own public addresses and your IPv6 network go to gateway.ipverse.net, once a day or when they change.",
  );
  expect(section.getByText("Lens by ipverse")).toBeInTheDocument();
  expect(
    section.getByRole("link", { name: "console.ipverse.net" }),
  ).toHaveAttribute("href", "https://console.ipverse.net");
  expect(section.getByText("Not set up")).toHaveClass("muted");
  expect(
    section.queryByRole("button", { name: "Remove key" }),
  ).not.toBeInTheDocument();
  expect(section.getByLabelText("API key")).toHaveAttribute("type", "password");
  expect(section.getByLabelText("API key")).toHaveAttribute(
    "autocomplete",
    "new-password",
  );

  const saveKey = section.getByRole("button", { name: "Save" });
  expect(saveKey).toBeDisabled();
  type("API key", " ");
  expect(saveKey).toBeDisabled();

  type("API key", " lens-secret ");
  backend.failing.add("PUT addrinfo");
  click("Save");
  await waitFor(() =>
    expect(section.getByRole("alert")).toHaveTextContent("PUT addrinfo failed"),
  );
  expect(section.getByLabelText("API key")).toHaveValue(" lens-secret ");
  backend.failing.clear();
  click("Save");
  expect(await section.findByText("Key saved.")).toBeInTheDocument();
  expect(await section.findByText("Ready")).toHaveClass("ok");
  expect(backend.sent("PUT addrinfo")[1]).toEqual({ key: "lens-secret" });
  expect(section.getByLabelText("New API key")).toHaveValue("");
  expect(container.innerHTML).not.toContain("lens-secret");

  click("Remove key");
  expect(section.getByText("Remove the key?")).toBeInTheDocument();
  expect(backend.sent("DELETE addrinfo")).toEqual([]);
  click("Yes");
  expect(await section.findByText("Key removed.")).toBeInTheDocument();
  expect(await section.findByText("Not set up")).toBeInTheDocument();
  expect(backend.sent("DELETE addrinfo")).toHaveLength(1);
  expect(
    section.queryByRole("button", { name: "Remove key" }),
  ).not.toBeInTheDocument();
});

test.each<[Partial<AddrInfoState>, string, string, string]>([
  [
    { keySet: false, status: "off" },
    "Not set up",
    "muted",
    "No key is set, so your public addresses are not checked against threat lists.",
  ],
  [
    { status: "ready" },
    "Ready",
    "ok",
    "Checks your public addresses against threat lists.",
  ],
  [
    { status: "key_refused" },
    "Key refused",
    "warn",
    "The gateway refused the key. Nothing is looked up until it is changed.",
  ],
  [
    { status: "key_refused", lastError: "the stored key cannot be decrypted" },
    "Key refused",
    "warn",
    "the stored key cannot be decrypted",
  ],
  [
    {
      status: "quota",
      quotaResetAt: new Date(2031, 0, 1, 0, 0).toISOString(),
    },
    "Lookups used up",
    "warn",
    "This month's lookups are used up. New ones from 1 Jan 2031 00:00.",
  ],
  [
    { status: "failing", lastError: "status 503" },
    "Not answering",
    "warn",
    "The last lookup failed: status 503",
  ],
])("address details: %o", async (state, label, variant, text) => {
  const backend = stubBackend([]);
  backend.addrInfo = { ...backend.addrInfo, keySet: true, ...state };
  renderTab("detection");
  const section = await addressSection();
  expect(section.getByText(label)).toHaveClass("pill", variant);
  expect(section.getByText(text)).toBeInTheDocument();
});

const networksAt = new Date(2020, 11, 26, 21, 55).toISOString();

test.each<[Partial<AddrInfoState>, string, string, string]>([
  [{}, "Loading", "muted", "They are being downloaded."],
  [{ networksAt }, "Ready", "ok", "From 26 Dec 2020 21:55."],
  [
    { networksError: "no route" },
    "Not updated",
    "warn",
    "The last download failed: no route.",
  ],
  [
    { networksAt, networksError: "no route" },
    "Not updated",
    "warn",
    "From 26 Dec 2020 21:55. The last download failed: no route.",
  ],
])("networks: %o", async (state, label, variant, text) => {
  const backend = stubBackend([]);
  backend.addrInfo = { ...backend.addrInfo, ...state };
  renderTab("detection");
  const section = await addressSection();
  expect(section.getByText(label)).toHaveClass("pill", variant);
  expect(section.getByText(text)).toBeInTheDocument();
});

test("names the public addresses that are checked", async () => {
  const backend = stubBackend([]);
  backend.addrInfo = { ...backend.addrInfo, keySet: true, status: "ready" };
  renderTab("detection");
  const section = await addressSection();
  // The network stands for Homeguard's own IPv6 address.
  expect(
    await section.findByText("203.0.113.24, 2001:db8:4a1::/56"),
  ).toBeInTheDocument();
});

test("says why the behaviour settings did not load", async () => {
  const backend = stubBackend([]);
  backend.failing.add("GET behaviour");
  renderTab("detection");
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "GET behaviour failed",
  );
  expect(screen.queryByLabelText("Daily summary")).not.toBeInTheDocument();
});

/** The form with this field, once it is there. */
const formOf = async (label: string) => {
  const form = within((await screen.findByLabelText(label)).closest("form")!);
  return {
    ...form,
    save: () => fireEvent.click(form.getByRole("button", { name: "Save" })),
  };
};

const optimistic = "Serve expired answers while refreshing them";
const rebinding = "Refuse public names that point into the home";

test("saves the rate limit with everything else as it is on the server", async () => {
  const backend = stubBackend([]);
  renderTab("dns");
  const limit = await formOf("Rate limit per client");
  expect(limit.getByLabelText("Rate limit per client")).toHaveValue("20");
  expect(limit.getByLabelText("Never limited")).toHaveValue("192.168.1.7");
  type("Rate limit per client", " 50 ");
  type("Never limited", "192.168.1.7\n\n fd00::/8 \n");
  // Of another form: neither sent nor lost.
  type("Cache size", "77");
  // Changed elsewhere since this page asked.
  backend.dns = { ...backend.dns, keepQueriesDays: 14 };
  const before = backend.dns;
  limit.save();
  expect(await limit.findByText("Saved.")).toBeInTheDocument();
  expect(backend.sent("PUT dns")).toEqual([
    {
      ...before,
      rateLimit: 50,
      rateLimitExempt: ["192.168.1.7", "fd00::/8"],
    },
  ]);
  expect(limit.getByLabelText("Rate limit per client")).toHaveValue("50");
  expect(limit.getByLabelText("Never limited")).toHaveValue(
    "192.168.1.7\nfd00::/8",
  );
  expect(screen.getByLabelText("Cache size")).toHaveValue("77");
  type("Rate limit per client", "5");
  expect(limit.queryByText("Saved.")).not.toBeInTheDocument();
  // The other tab shows what this one saved, without asking again.
  press("System");
  expect(screen.getByLabelText("Keep queries for")).toHaveValue("14");
});

test("what is typed back during a save is kept as unsaved", async () => {
  const backend = stubBackend([]);
  renderTab("dns");
  const cache = await formOf("Cache size");
  type("Cache size", "5");
  cache.save();
  type("Cache size", "10000");
  await waitFor(() => expect(backend.dns.cacheSize).toBe(5));
  await waitFor(() =>
    expect(cache.getByRole("button", { name: "Save" })).toBeEnabled(),
  );
  expect(cache.getByLabelText("Cache size")).toHaveValue("10000");
  expect(cache.getByText("Unsaved changes")).toBeInTheDocument();
});

test("says what is not saved, and drops it on Discard", async () => {
  const backend = stubBackend([]);
  renderTab("dns");
  const cache = await formOf("Cache size");
  const save = cache.getByRole("button", { name: "Save" });
  const size = cache.getByLabelText("Cache size");
  const discard = () => cache.queryByRole("button", { name: "Discard" });
  expect(save).toBeDisabled();
  expect(discard()).not.toBeInTheDocument();

  type("Cache size", "5");
  expect(cache.getByRole("status")).toHaveTextContent("Unsaved changes");
  expect(save).toBeEnabled();
  // Only this form.
  expect(screen.getAllByText("Unsaved changes")).toHaveLength(1);
  type("Cache size", "10000");
  expect(cache.getByRole("status")).toBeEmptyDOMElement();
  expect(save).toBeDisabled();

  type("Cache size", "x");
  type("Minimum TTL", "60");
  cache.save();
  expect(cache.getByRole("alert")).toBeInTheDocument();
  fireEvent.click(discard()!);
  expect(size).toHaveValue("10000");
  expect(size).toHaveFocus();
  expect(cache.getByLabelText("Minimum TTL")).toHaveValue("0");
  expect(cache.queryByRole("alert")).not.toBeInTheDocument();
  expect(discard()).not.toBeInTheDocument();
  expect(save).toBeDisabled();
  expect(backend.sent("PUT dns")).toEqual([]);
});

test("every form of a tab counts as unsaved until it is stored", async () => {
  stubBackend([]);
  renderTab("dns");
  render(<UnsavedDialog />);
  const cache = await formOf("Cache size");
  type("Cache size", "5");
  type("Address", "tls://192.0.2.1");
  press("System");
  // Alone it is the browser's doing.
  type("Current password", "x");
  type("Repeat new password", "x");
  // Another tab loses nothing.
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  act(() => navigate("/lists"));
  expect(screen.getByRole("dialog")).toHaveTextContent(
    "Not saved yet: Cache, Add upstream, Password.",
  );
  press("Stay");

  type("Repeat new password", "");
  press("DNS");
  type("Address", "");
  // A search stores nothing.
  type("Search a name", "example");
  cache.save();
  await cache.findByText("Saved.");
  act(() => navigate("/lists"));
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  expect(window.location.pathname).toBe("/lists");
});

test("saves the cache settings", async () => {
  const backend = stubBackend([]);
  renderTab("dns");
  const cache = await formOf("Cache size");
  expect(cache.getByLabelText("Cache size")).toHaveValue("10000");
  type("Cache size", "0");
  type("Minimum TTL", "60");
  type("Maximum TTL", "3600");
  const before = backend.dns;
  cache.save();
  expect(await cache.findByText("Saved.")).toBeInTheDocument();
  expect(backend.sent("PUT dns")).toEqual([
    { ...before, cacheSize: 0, cacheMinTtl: 60, cacheMaxTtl: 3_600 },
  ]);
});

test("a DNS switch is saved at once, without what is typed beside it", async () => {
  const backend = stubBackend([]);
  renderTab("dns");
  await formOf("Cache size");
  type("Cache size", "nonsense");
  const before = backend.dns;
  const rebind = screen.getByRole("switch", { name: rebinding });
  expect(rebind).not.toBeChecked();
  fireEvent.click(rebind);
  expect(rebind).toBeChecked();
  // Each sends all settings: one at a time.
  expect(screen.getByRole("switch", { name: optimistic })).toBeDisabled();
  await waitFor(() => expect(rebind).toBeEnabled());
  fireEvent.click(screen.getByRole("switch", { name: optimistic }));
  await waitFor(() => expect(backend.sent("PUT dns")).toHaveLength(2));
  expect(backend.sent("PUT dns")).toEqual([
    { ...before, rebindProtection: true },
    { ...before, rebindProtection: true, cacheOptimistic: false },
  ]);
  await waitFor(() => expect(rebind).toBeEnabled());
  expect(rebind).toBeChecked();
  expect(screen.getByRole("switch", { name: optimistic })).not.toBeChecked();
  expect(screen.getByLabelText("Cache size")).toHaveValue("nonsense");
});

test("a DNS switch that was not saved goes back", async () => {
  const backend = stubBackend([]);
  renderTab("dns");
  const rebind = await screen.findByRole("switch", { name: rebinding });
  backend.failing.add("PUT dns");
  fireEvent.click(rebind);
  expect(rebind).toBeChecked();
  expect(await screen.findByRole("alert")).toHaveTextContent("PUT dns failed");
  expect(rebind.closest("li")).toContainElement(screen.getByRole("alert"));
  expect(rebind).not.toBeChecked();
  expect(rebind).toBeEnabled();
});

test.each([
  ["Rate limit per client", "10001", "The rate limit must be a whole"],
  ["Rate limit per client", "", "from 0 to 10,000."],
  ["Rate limit per client", "1.5", "The rate limit must be"],
  ["Cache size", "1000001", "The cache size must be"],
  ["Minimum TTL", "3601", "The minimum TTL must be"],
  ["Maximum TTL", "59", "The maximum TTL must be"],
  ["Never limited", "10.0.0.1\n".repeat(65), "At most 64"],
])("refuses %s %j", async (label, value, problem) => {
  const backend = stubBackend([]);
  renderTab("dns");
  const dns = await formOf(label);
  type(label, value);
  dns.save();
  expect(dns.getByRole("alert")).toHaveTextContent(problem);
  expect(backend.sent("PUT dns")).toEqual([]);
});

test("refuses a minimum TTL above the maximum, and shows the server's no", async () => {
  const backend = stubBackend([]);
  renderTab("dns");
  const dns = await formOf("Minimum TTL");
  type("Minimum TTL", "120");
  type("Maximum TTL", "60");
  dns.save();
  expect(dns.getByRole("alert")).toHaveTextContent("must not be above");
  expect(backend.sent("PUT dns")).toEqual([]);

  type("Maximum TTL", "120");
  backend.failing.add("PUT dns");
  dns.save();
  await waitFor(() =>
    expect(dns.getByRole("alert")).toHaveTextContent("PUT dns failed"),
  );
  // What was typed stays, to be corrected.
  expect(dns.getByLabelText("Minimum TTL")).toHaveValue("120");
  expect(dns.queryByText("Saved.")).not.toBeInTheDocument();
});

test("changes how long queries and counters are kept", async () => {
  const backend = stubBackend([]);
  renderTab("system");
  const retention = await formOf("Keep queries for");
  expect(
    screen.getByText(
      "The query log holds about 1,234,567 rows. Incidents are kept.",
    ),
  ).toBeInTheDocument();
  expect(
    retention
      .getByText(
        "The names asked stay in the statistics, without the device, for up to 30 days.",
      )
      .closest("li"),
  ).toContainElement(retention.getByLabelText("Keep queries for"));
  const history = "Keep hourly counters and closed signals for";
  for (const [label, value, problem] of [
    ["Keep queries for", "0", "from 1 to 365."],
    [history, "13", "from 14 to 730."],
  ] as const) {
    const before = (retention.getByLabelText(label) as HTMLInputElement).value;
    type(label, value);
    retention.save();
    expect(retention.getByRole("alert")).toHaveTextContent(problem);
    type(label, before);
  }
  expect(backend.sent("PUT dns")).toEqual([]);

  const { dns: before } = backend;
  type("Keep queries for", "7");
  type(history, "365");
  retention.save();
  expect(await retention.findByText("Saved.")).toBeInTheDocument();
  expect(backend.sent("PUT dns")).toEqual([
    { ...before, keepQueriesDays: 7, keepHistoryDays: 365 },
  ]);
});

test("an edit in one tab outlives a save in another", async () => {
  const backend = stubBackend([]);
  renderTab("dns");
  await formOf("Cache size");
  type("Cache size", "77");
  press("System");
  expect(screen.getByLabelText("Cache size")).not.toBeVisible();
  const retention = await formOf("Keep queries for");
  type("Keep queries for", "7");
  retention.save();
  expect(await retention.findByText("Saved.")).toBeInTheDocument();
  // Not saved, so not sent with the other form.
  expect(backend.sent("PUT dns")).toEqual([
    expect.objectContaining({ cacheSize: 10_000, keepQueriesDays: 7 }),
  ]);
  press("DNS");
  expect(screen.getByLabelText("Cache size")).toBeVisible();
  expect(screen.getByLabelText("Cache size")).toHaveValue("77");
  // Never opened, so never asked.
  for (const call of ["GET channels", "GET behaviour", "GET model"])
    expect(backend.sent(call)).toEqual([]);
});

test("without a known tab in the address the system settings are open", () => {
  stubBackend([]);
  renderTab("nonsense");
  const tabs = within(screen.getByRole("group", { name: "Settings" }));
  expect(tabs.getAllByRole("button").map((tab) => tab.textContent)).toEqual([
    "System",
    "DNS",
    "Detection",
    "Notifications",
  ]);
  expect(tabs.getByRole("button", { name: "System" })).toHaveAttribute(
    "aria-pressed",
    "true",
  );
  expect(sections()).toEqual([
    "Features",
    "Updates",
    "Password",
    "Retention",
    "Backup",
  ]);
});

test("a tab not opened yet asks for nothing", async () => {
  const backend = stubBackend([]);
  renderTab("dns");
  await screen.findByLabelText("Cache size");
  expect(backend.sent("GET channels")).toEqual([]);
});

test("the open tab is in the address, back and forward switch it", async () => {
  stubBackend([]);
  renderTab("dns");
  expect(sections()).toEqual(["DNS", "Redirect"]);
  press("System");
  expect(window.location.pathname + window.location.search).toBe(
    "/settings?tab=system",
  );
  const system = ["Features", "Updates", "Password", "Retention", "Backup"];
  expect(sections()).toEqual(system);
  press("Detection");
  const detection = [
    "Behaviour",
    "Unknown devices",
    "Model",
    "Address details",
  ];
  expect(sections()).toEqual(detection);
  act(() => window.history.back());
  await waitFor(() => expect(sections()).toEqual(system));
  act(() => window.history.forward());
  await waitFor(() => expect(sections()).toEqual(detection));
});

const entry = (
  name: string,
  type: string,
  more: Partial<CacheEntry> = {},
): CacheEntry => ({
  name,
  type,
  answer: "192.0.2.1",
  more: 0,
  state: "fresh",
  seconds: 250,
  ...more,
});

const hint = /cached\. Search a name to see or remove its entries\.$/;
const removeButton = (what: string) =>
  screen.getByRole("button", { name: `Remove ${what}` });
const search = async (text: string) => {
  fireEvent.change(await screen.findByLabelText("Search a name"), {
    target: { value: text },
  });
  press("Search");
};

test("lists cached answers only once a name is searched", async () => {
  const backend = stubBackend([]);
  backend.cache = [
    entry("github.com", "A", { more: 3 }),
    entry("github.com", "AAAA", { answer: "", state: "no_data", seconds: 52 }),
    entry("github.invalid", "A", {
      answer: "",
      state: "no_name",
      seconds: 7_300,
    }),
    entry("old.github.com", "A", { state: "stale", seconds: 200 }),
    entry("older.github.com", "AAAA", {
      answer: "",
      state: "stale",
      seconds: 200_000,
    }),
    entry("example.org", "A"),
  ];
  renderTab("dns");
  expect(await screen.findByText(hint)).toHaveTextContent(
    "6 answers are cached.",
  );
  // Neither typing nor an empty search asks.
  type("Search a name", "git");
  await search("  ");
  expect(backend.calls.filter((c) => c.call.includes("cache"))).toEqual([]);
  expect(screen.queryByText("github.com")).not.toBeInTheDocument();

  await search(" github ");
  const text = async (what: string) =>
    (await screen.findByRole("button", { name: `Remove ${what}` })).closest(
      "li",
    )!.textContent;
  expect(await text("github.com A")).toBe(
    "github.comA192.0.2.1 +3, 4 min leftRemove",
  );
  expect(await text("github.com AAAA")).toBe(
    "github.comAAAANegativeno record of this type, 52 s leftRemove",
  );
  expect(await text("github.invalid A")).toBe(
    "github.invalidANegativeno such name, 2 h leftRemove",
  );
  expect(await text("old.github.com A")).toBe(
    "old.github.comAStale192.0.2.1, expired 3 min agoRemove",
  );
  expect(await text("older.github.com AAAA")).toBe(
    "older.github.comAAAANegativeStaleno record of this type, expired 2 d agoRemove",
  );
  expect(removeButton("all 5 matches")).toHaveTextContent(
    /^Remove all 5 matches$/,
  );
  expect(screen.queryByText("All 5 matches")).not.toBeInTheDocument();
  expect(screen.queryByText(/Narrow the search/)).not.toBeInTheDocument();
  expect(screen.queryByText("example.org")).not.toBeInTheDocument();
  expect(screen.queryByText(hint)).not.toBeInTheDocument();
  expect(backend.sent("GET dns/cache?search=github")).toHaveLength(1);

  await search("");
  expect(screen.getByText(hint)).toBeInTheDocument();
  expect(screen.queryByText("github.com")).not.toBeInTheDocument();
});

test("removes one answer without asking", async () => {
  const backend = stubBackend([]);
  backend.cache = [entry("github.com", "A"), entry("github.com", "AAAA")];
  renderTab("dns");
  await search("git");
  await screen.findByText("Remove all 2 matches");
  const call = "DELETE dns/cache/entries?name=github.com&type=A";
  backend.failing.add(call);
  fireEvent.click(removeButton("github.com A"));
  expect(await screen.findByRole("alert")).toHaveTextContent("failed");
  expect(removeButton("github.com A").closest("li")).toContainElement(
    screen.getByRole("alert"),
  );

  backend.failing.clear();
  fireEvent.click(removeButton("github.com A"));
  const status = await screen.findByText("Removed github.com A.");
  expect(status).toHaveAttribute("role", "status");
  expect(backend.sent(call)).toHaveLength(2);
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  expect(
    screen.queryByRole("button", { name: "Remove github.com A" }),
  ).not.toBeInTheDocument();
  expect(screen.getByText("Remove all 1 match")).toBeInTheDocument();

  await search("");
  expect(await screen.findByText(/^1 answer is cached\./)).toBeInTheDocument();
  expect(status).toBeEmptyDOMElement();
});

test("removes all matches after asking, those not shown included", async () => {
  const backend = stubBackend([]);
  backend.cache = [
    ...Array.from({ length: 132 }, (_, i) => entry(`h${i}.example`, "A")),
    entry("other.test", "A"),
  ];
  renderTab("dns");
  await search("example");
  expect(
    await screen.findByText("Showing 50 of 132. Narrow the search."),
  ).toBeInTheDocument();
  fireEvent.click(removeButton("h0.example A"));
  expect(
    await screen.findByText("Showing 49 of 131. Narrow the search."),
  ).toBeInTheDocument();

  const call = "DELETE dns/cache/entries?search=example";
  await waitFor(() => expect(removeButton("all 131 matches")).toBeEnabled());
  // What is typed since is not what is shown.
  type("Search a name", "other");
  fireEvent.click(removeButton("all 131 matches"));
  expect(screen.getByText("Remove all 131 matches?")).toBeInTheDocument();
  press("No");
  expect(backend.sent(call)).toEqual([]);

  backend.failing.add(call);
  fireEvent.click(removeButton("all 131 matches"));
  press("Yes");
  expect(await screen.findByRole("alert")).toHaveTextContent("failed");
  backend.failing.clear();
  press("Yes");
  expect(await screen.findByText("Removed 131 answers.")).toBeInTheDocument();
  expect(screen.getByText("No cached answer matches.")).toBeInTheDocument();
  expect(backend.cache).toHaveLength(1);
});

test("asks again when the last shown of more matches is removed", async () => {
  const backend = stubBackend([]);
  backend.cache = [entry("a.example", "A"), entry("b.example", "A")];
  backend.cacheLimit = 1;
  renderTab("dns");
  await search("example");
  await screen.findByText("Showing 1 of 2. Narrow the search.");
  fireEvent.click(removeButton("a.example A"));
  expect(await screen.findByText("b.example")).toBeInTheDocument();
  expect(screen.getByText("Removed a.example A.")).toBeInTheDocument();
  expect(screen.getByText("Remove all 1 match")).toBeInTheDocument();
});

test("says when no cached answer matches, or the search failed", async () => {
  const backend = stubBackend([]);
  renderTab("dns");
  await search("gitbuh");
  expect(
    await screen.findByText("No cached answer matches."),
  ).toBeInTheDocument();
  backend.failing.add("GET dns/cache?search=git");
  await search("git");
  expect(await screen.findByRole("alert")).toHaveTextContent("failed");
  expect(
    screen.queryByText("No cached answer matches."),
  ).not.toBeInTheDocument();
  await search("");
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

test("a newer search takes the place of the one under way", async () => {
  const backend = stubBackend([]);
  backend.cache = [entry("slow.example", "A"), entry("fast.example", "A")];
  backend.hanging.add("GET dns/cache?search=slow");
  renderTab("dns");
  await search("slow");
  expect(screen.getByRole("button", { name: "Clear cache" })).toBeDisabled();
  await search("fast");
  expect(await screen.findByText("fast.example")).toBeInTheDocument();
  expect(backend.aborted).toEqual(["GET dns/cache?search=slow"]);
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  expect(removeButton("fast.example A")).toBeEnabled();
});

test("clearing the cache empties the list and the count", async () => {
  const backend = stubBackend([]);
  backend.cache = [entry("github.com", "A")];
  renderTab("dns");
  await search("git");
  await screen.findByText("github.com");
  press("Clear cache");
  expect(await screen.findByText("Cache cleared.")).toBeInTheDocument();
  expect(screen.queryByText("github.com")).not.toBeInTheDocument();
  await search("");
  expect(await screen.findByText(/^0 answers are cached\./)).toBeVisible();
});

test("clears the cache and says so", async () => {
  const backend = stubBackend([]);
  renderTab("dns");
  const dns = within(await screen.findByRole("region", { name: "DNS" }));
  await dns.findByRole("button", { name: "Clear cache" });
  backend.failing.add("POST dns/cache/clear");
  press("Clear cache");
  expect(await dns.findByRole("alert")).toHaveTextContent("clear failed");
  expect(dns.queryByText("Cache cleared.")).not.toBeInTheDocument();
  backend.failing.clear();
  press("Clear cache");
  expect(await dns.findByText("Cache cleared.")).toBeInTheDocument();
  expect(dns.queryByRole("alert")).not.toBeInTheDocument();
});

/** The rows of the upstreams, from the first asked to the last. */
const upstreamsNow = () => {
  const title = screen.getByRole("heading", { name: "Upstreams" });
  return within(title.closest<HTMLElement>(".panel")!).getAllByRole("listitem");
};
const upstreamRows = async () => {
  await screen.findByRole("heading", { name: "Upstreams" });
  return upstreamsNow();
};
const upstreamButton = (name: string) => screen.getByRole("button", { name });

test("shows the upstreams in order, with encryption and DNSSEC", async () => {
  const backend = stubBackend([]);
  const checkedAt = new Date(Date.now() - 2 * 3_600_000 - 10_000).toISOString();
  backend.upstreams = [
    upstream(3, { address: "https://192.0.2.3", checkedAt }),
    upstream(1, {
      address: "192.0.2.1:53",
      encrypted: false,
      dnssec: "does_not",
      checkedAt,
    }),
    upstream(2, { dnssec: "unknown", checkedAt: null }),
    upstream(4, { dnssec: "unknown", checkedAt }),
  ];
  renderTab("dns");
  const rows = await upstreamRows();
  expect(rows).toHaveLength(4);
  expect(rows[0]).toHaveTextContent(
    /^1https:\/\/192\.0\.2\.3EncryptedValidates DNSSEC · checked 2 hours ago/,
  );
  expect(rows[1]).toHaveTextContent(
    /^2192\.0\.2\.1:53Not encryptedDoes not validate DNSSEC · checked 2 hours ago/,
  );
  // A warning, but no threat.
  expect(within(rows[1]!).getByText("Not encrypted")).toHaveClass("warn");
  expect(rows[2]).toHaveTextContent("DNSSEC unknown · not checked yet");
  expect(rows[3]).toHaveTextContent("DNSSEC unknown · checked 2 hours ago");
});

test("says why the upstreams did not load", async () => {
  const backend = stubBackend([]);
  backend.failing.add("GET upstreams");
  renderTab("dns");
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "GET upstreams failed",
  );
});

test("adds an upstream, or shows why not", async () => {
  const backend = stubBackend([]);
  renderTab("dns");
  await upstreamRows();
  press("Add upstream");
  expect(screen.getByRole("alert")).toHaveTextContent("Enter an address.");
  expect(backend.sent("POST upstreams")).toEqual([]);

  type("Address", " tls://192.0.2.9 ");
  for (const refusal of [
    { status: 400, error: "The upstream did not answer." },
    { status: 409, error: "this entry exists already" },
  ]) {
    backend.refusal = refusal;
    press("Add upstream");
    expect(upstreamButton("Checking …")).toBeDisabled();
    expect(await screen.findByRole("alert")).toHaveTextContent(refusal.error);
    expect(screen.getByLabelText("Address")).toHaveValue(" tls://192.0.2.9 ");
    expect(upstreamsNow()).toHaveLength(1);
  }

  backend.refusal = undefined;
  press("Add upstream");
  await waitFor(() => expect(upstreamsNow()).toHaveLength(2));
  expect(upstreamsNow()[1]).toHaveTextContent("tls://192.0.2.9");
  expect(backend.sent("POST upstreams")[2]).toEqual({
    address: "tls://192.0.2.9",
  });
  expect(screen.getByLabelText("Address")).toHaveValue("");
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

test("asks once more for the DNSSEC state of a new upstream", async () => {
  vi.useFakeTimers();
  const backend = stubBackend([]);
  const { unmount } = renderTab("dns");
  const pass = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));
  const asked = () => backend.sent("GET upstreams").length;
  await pass(0);
  type("Address", "tls://192.0.2.9");
  press("Add upstream");
  await pass(0);
  expect(screen.getByText(/not checked yet/)).toBeInTheDocument();
  expect(asked()).toBe(2);

  backend.upstreams = [upstream(1), upstream(9)];
  await pass(3_000);
  expect(screen.queryByText(/not checked yet/)).not.toBeInTheDocument();
  expect(asked()).toBe(3);
  await pass(6_000);
  expect(asked()).toBe(3);

  backend.upstreams = [upstream(1)];
  type("Address", "tls://192.0.2.9");
  press("Add upstream");
  await pass(0);
  expect(asked()).toBe(4);
  unmount();
  await pass(60_000);
  expect(asked()).toBe(4);
});

test("moves an upstream up and down", async () => {
  const backend = stubBackend([]);
  // Two that show the same address are told apart by their position.
  backend.upstreams = [
    upstream(1),
    upstream(2, { address: "https://192.0.2.2" }),
    upstream(3, { address: "https://192.0.2.2" }),
  ];
  renderTab("dns");
  await upstreamRows();
  expect(upstreamButton("Move up upstream 1, tls://192.0.2.1")).toBeDisabled();
  expect(
    upstreamButton("Move down upstream 3, https://192.0.2.2"),
  ).toBeDisabled();

  press("Move up upstream 3, https://192.0.2.2");
  await waitFor(() =>
    expect(
      upstreamButton("Move down upstream 1, tls://192.0.2.1"),
    ).toBeEnabled(),
  );
  press("Move down upstream 1, tls://192.0.2.1");
  await waitFor(() =>
    expect(upstreamButton("Move up upstream 2, tls://192.0.2.1")).toBeEnabled(),
  );
  expect(backend.sent("PUT upstreams/order")).toEqual([
    { ids: [1, 3, 2] },
    { ids: [3, 1, 2] },
  ]);

  backend.failing.add("PUT upstreams/order");
  press("Move up upstream 2, tls://192.0.2.1");
  // At once, before the server has answered, and back when it says no.
  expect(upstreamsNow()[0]).toHaveTextContent("tls://192.0.2.1");
  expect(await screen.findByRole("alert")).toHaveTextContent("order failed");
  expect(upstreamsNow()[1]).toHaveTextContent("tls://192.0.2.1");
});

test("removes an upstream after asking, but never the only one", async () => {
  const backend = stubBackend([]);
  backend.upstreams = [upstream(1), upstream(2)];
  renderTab("dns");
  await upstreamRows();
  press("Remove upstream 1, tls://192.0.2.1");
  expect(screen.getByText("Remove this upstream?")).toBeInTheDocument();
  expect(backend.sent("DELETE upstreams/1")).toEqual([]);
  press("Yes");
  await waitFor(() => expect(upstreamsNow()).toHaveLength(1));
  expect(backend.sent("DELETE upstreams/1")).toHaveLength(1);
  const [last] = upstreamsNow();
  expect(last).toHaveTextContent("tls://192.0.2.2");
  expect(
    within(last!).queryByRole("button", { name: /^Remove/ }),
  ).not.toBeInTheDocument();
});

test("changes the password", async () => {
  const backend = stubBackend([]);
  renderTab("system");
  const alert = () => screen.getByRole("alert");
  press("Change password");
  expect(alert()).toHaveTextContent("Enter the current password.");
  type("Current password", "guess");
  type(/^New password/, "short");
  press("Change password");
  expect(alert()).toHaveTextContent("at least 10 characters");
  type(/^New password/, "long enough");
  type("Repeat new password", "long enouhg");
  press("Change password");
  expect(alert()).toHaveTextContent("do not match");
  expect(backend.sent("POST auth/password")).toEqual([]);

  type("Repeat new password", "long enough");
  press("Change password");
  await waitFor(() => expect(alert()).toHaveTextContent("wrong password"));
  type("Current password", "correct horse");
  press("Change password");
  expect(await screen.findByText("Password changed.")).toBeInTheDocument();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  expect(backend.sent("POST auth/password")[1]).toEqual({
    old: "correct horse",
    new: "long enough",
  });
  for (const label of ["Current password", /^New/, "Repeat new password"])
    expect(screen.getByLabelText(label)).toHaveValue("");
});

const featureRows = async () => {
  const section = within(screen.getByRole("region", { name: "Features" }));
  return section.findAllByRole("listitem");
};

test("the system tab says which features are on, off or not working", async () => {
  stubBackend([]);
  renderTab("system");
  const rows = await featureRows();
  expect(
    rows.map((li) =>
      [...li.querySelectorAll("p")].map((line) => line.textContent),
    ),
  ).toEqual([
    ["Model", "On, small-model"],
    ["Address details", "Not working, monthly quota used up"],
    ["Registry lookup", "On"],
    ["Weekly summary", "On"],
    ["Identifying unknown devices", "On"],
    ["Rebinding protection", "Off"],
    ["Notifications", "On, 2 of 3 on"],
    ["Update check", "On"],
    ["API access", "On, read only"],
  ]);
  expect(within(rows[1]).getByText(/^Not working/)).toHaveClass("text-ochre");
  expect(within(rows[5]).getByText("Off")).not.toHaveClass("text-ochre");
});

test("a feature links to where it is switched", async () => {
  stubBackend([]);
  renderTab("system");
  const links = (await featureRows()).map((li) => {
    const link = within(li).queryByRole("link");
    return link && [link.getAttribute("aria-label"), link.getAttribute("href")];
  });
  expect(links).toEqual([
    ["Change Model", "/settings?tab=detection"],
    ["Change Address details", "/settings?tab=detection"],
    ["Change Registry lookup", "/settings?tab=detection"],
    ["Change Weekly summary", "/settings?tab=detection"],
    ["Change Identifying unknown devices", "/settings?tab=detection"],
    ["Change Rebinding protection", "/settings?tab=dns"],
    ["Change Notifications", "/settings?tab=notifications"],
    null,
    null,
  ]);
  const model = screen.getByRole("link", { name: "Change Model" });
  expect(model).not.toHaveAttribute("aria-current");
  fireEvent.click(model);
  expect(
    await screen.findByRole("heading", { name: "Behaviour" }),
  ).toBeVisible();
});

test("a feature set up through the environment says so while it is off", async () => {
  const backend = stubBackend([]);
  backend.features = [
    { id: "model", state: "off", detail: "" },
    { id: "api", state: "off", detail: "" },
  ];
  renderTab("system");
  const [model, api] = await featureRows();
  expect(model).toHaveTextContent("Set up through the environment");
  expect(api).toHaveTextContent("Set BACKEND_API_TOKEN to switch it on");
  expect(within(api).getByText("BACKEND_API_TOKEN")).toHaveClass("mono");
});

test("a feature the UI does not know is shown by its id", async () => {
  const backend = stubBackend([]);
  backend.features = [{ id: "brand_new", state: "on", detail: "3 names" }];
  renderTab("system");
  const [row] = await featureRows();
  expect(within(row).getByText("brand_new")).toBeInTheDocument();
  expect(row).toHaveTextContent("On, 3 names");
  expect(within(row).queryByRole("link")).not.toBeInTheDocument();
});

test("says why the features are not there", async () => {
  const backend = stubBackend([]);
  backend.failing.add("GET features");
  renderTab("system");
  const section = within(screen.getByRole("region", { name: "Features" }));
  expect(section.getByText("Loading …")).toBeInTheDocument();
  expect(await section.findByText(/GET features failed/)).toBeInTheDocument();
});

test.each<[string, () => Promise<void>]>([
  [
    "the update check was switched",
    async () => {
      fireEvent.click(
        await screen.findByRole("switch", { name: "Check for updates" }),
      );
    },
  ],
  [
    "a restore",
    async () => {
      choose("{}");
      await screen.findByText(question);
      press("Restore");
    },
  ],
  [
    "another tab was shown",
    async () => {
      press("DNS");
      await screen.findByLabelText("Cache size");
      press("System");
    },
  ],
])("the features are asked for at once after %s", async (_, happen) => {
  // The next round of a poll never comes, so it cannot bring the new answer.
  const { setTimeout } = window;
  vi.stubGlobal("setTimeout", (run: () => void, ms?: number) =>
    ms === 10_000 ? 0 : setTimeout(run, ms),
  );
  const backend = stubBackend([]);
  const asked = () => backend.sent("GET features").length;
  renderTab("system");
  const before = await featureRows();
  expect(before[7]).toHaveTextContent("Update checkOn");
  expect(asked()).toBe(1);

  backend.features = [{ id: "update_check", state: "off", detail: "as told" }];
  await happen();
  await waitFor(() => expect(asked()).toBeGreaterThanOrEqual(2));
  expect(await screen.findByText("Off, as told")).toBeVisible();
  expect(asked()).toBe(2);
});

const updates = () => within(screen.getByRole("region", { name: "Updates" }));

test("a newer release comes with its notes and how to install it", async () => {
  const backend = stubBackend([]);
  backend.update = {
    ...backend.update,
    latest: "0.2.0",
    notesUrl: "https://github.com/trick77/homeguard/releases/tag/0.2.0",
    available: true,
  };
  renderTab("system");
  expect(
    await screen.findByText("Homeguard 0.2.0 is available"),
  ).toBeInTheDocument();
  expect(updates().getByText(/^Version 0\.1\.0 is running/)).toBeVisible();
  expect(
    updates().getByRole("link", { name: "Release notes" }),
  ).toHaveAttribute("href", backend.update.notesUrl);
  expect(updates().getByRole("link", { name: "guide" })).toHaveAttribute(
    "href",
    expect.stringContaining("docs/opnsense.md#update"),
  );
  expect(updates().queryByText("Up to date")).not.toBeInTheDocument();

  fireEvent.click(updates().getByRole("switch", { name: "Check for updates" }));
  expect(await updates().findByText("Homeguard 0.1.0")).toBeInTheDocument();
  expect(backend.sent("PUT update")).toEqual([{ enabled: false }]);
  expect(updates().queryByText("How to update")).not.toBeInTheDocument();
  expect(updates().queryByText("Up to date")).not.toBeInTheDocument();
});

test("installs a newer release where it can, after a confirmation", async () => {
  const backend = stubBackend([]);
  backend.update = {
    ...backend.update,
    latest: "0.2.0",
    available: true,
    installable: true,
    installProblem: "0.2.0 did not start, the version before is back",
  };
  renderTab("system");
  expect(
    await screen.findByText(/^The last update failed: 0\.2\.0 did not start/),
  ).toBeInTheDocument();
  expect(updates().queryByText("How to update")).not.toBeInTheDocument();
  const press = (name: string) =>
    fireEvent.click(updates().getByRole("button", { name }));
  press("Update now");
  press("Cancel");
  press("Update now");
  expect(backend.sent("POST update/install")).toEqual([]);
  press("Update and restart");
  expect(await updates().findByText("Updating to 0.2.0 …")).toBeInTheDocument();
  expect(backend.sent("POST update/install")).toEqual([{ version: "0.2.0" }]);
  expect(updates().queryByRole("button", { name: /^Update/ })).toBeNull();
  expect(updates().queryByText(/^The last update failed/)).toBeNull();

  backend.update = {
    ...backend.update,
    version: "0.2.0",
    available: false,
    installing: false,
  };
  press("Check now"); // asks for the state again, as the next poll would
  expect(
    await updates().findByText("Updated from 0.1.0 to 0.2.0"),
  ).toBeInTheDocument();
  expect(
    updates().getByRole("button", { name: "Reload the page" }),
  ).toBeInTheDocument();
});

test("says that an update failed when no newer release is known", async () => {
  const backend = stubBackend([]);
  backend.update = {
    ...backend.update,
    enabled: false,
    shown: false,
    latest: "",
    checkedAt: null,
    installable: true,
    installProblem: "0.2.0 did not start, the version before is back",
  };
  renderTab("system");
  expect(
    await screen.findByText(/^The last update failed: 0\.2\.0 did not start/),
  ).toBeInTheDocument();
  expect(updates().queryByRole("button", { name: "Update now" })).toBeNull();
});

test("asks for a newer release at once, with the daily check off too", async () => {
  const backend = stubBackend([]);
  backend.update = { ...backend.update, enabled: false, shown: false };
  let answer!: (response: Response) => void;
  backend.checkForUpdate = () =>
    new Promise((resolve) => {
      answer = resolve;
    });
  renderTab("system");
  const button = await screen.findByRole("button", { name: "Check now" });
  expect(updates().queryByText("Up to date")).not.toBeInTheDocument();
  fireEvent.click(button);
  expect(button).toHaveTextContent("Checking …");
  expect(button).toBeDisabled();

  await waitFor(() =>
    expect(backend.sent("POST update/check")).toHaveLength(1),
  );
  backend.update = { ...backend.update, shown: true };
  answer(new Response(null, { status: 204 }));
  expect(await updates().findByText("Up to date")).toBeInTheDocument();
  expect(button).toHaveTextContent("Check now");
  expect(button).toBeEnabled();
  expect(
    updates().getByRole("switch", { name: "Check for updates" }),
  ).not.toBeChecked();
});

test("says up to date only after a check that went well", async () => {
  const backend = stubBackend([]);
  const { unmount } = renderTab("system");
  expect(await screen.findByText("Up to date")).toBeInTheDocument();
  unmount();

  backend.update.lastError = "GitHub answered with status 403";
  const failed = renderTab("system");
  expect(
    await screen.findByText(
      "The last check failed: GitHub answered with status 403.",
    ),
  ).toBeInTheDocument();
  expect(screen.queryByText("Up to date")).not.toBeInTheDocument();
  failed.unmount();

  backend.update = { ...backend.update, version: "dev", supported: false };
  renderTab("system");
  expect(
    await screen.findByText(/^Version dev is not a release/),
  ).toBeInTheDocument();
  expect(
    screen.queryByRole("switch", { name: "Check for updates" }),
  ).not.toBeInTheDocument();
});

const backupSection = () =>
  within(screen.getByRole("region", { name: "Backup" }));
const choose = (contents: string, name = "backup-2026-01-02.json") =>
  fireEvent.change(screen.getByLabelText("Restore from a backup"), {
    target: { files: [new File([contents], name)] },
  });
const question = /^Replace the current configuration with/;

test("links to the backup and says what the file holds", () => {
  stubBackend([]);
  renderTab("system");
  const link = backupSection().getByRole("link", { name: "Download backup" });
  expect(link).toHaveAttribute("href", "/api/v1/backup");
  expect(link).toHaveAttribute("download");
  expect(
    backupSection().getByText(/^Keep the file private/),
  ).toBeInTheDocument();
});

test("a restore asks first, and nothing is sent when it is cancelled", async () => {
  const backend = stubBackend([]);
  renderTab("system");
  choose("{}", "mine.json");
  expect(await screen.findByText(question)).toHaveTextContent("mine.json");
  expect(screen.getByRole("button", { name: "Cancel" })).toHaveFocus();
  press("Cancel");
  expect(screen.queryByText(question)).not.toBeInTheDocument();
  expect(screen.getByLabelText("Restore from a backup")).toHaveFocus();
  expect(backend.sent("POST backup")).toEqual([]);
});

test("restores what the file holds, and every tab shows it", async () => {
  const backend = stubBackend([channel(1)]);
  let answer!: (response: Response) => void;
  const answered = new Promise<Response>((resolve) => (answer = resolve));
  backend.restore = () => answered;
  renderTab("notifications");
  await row("Channel 1");
  press("Detection");
  await digestHour();
  press("DNS");
  await upstreamRows();
  await screen.findByLabelText("Cache size");
  // Not saved: the restore replaces it.
  type("Cache size", "5");
  press("System");
  type("Keep queries for", "7");

  // Parsed and written again it would be another text.
  const contents = '{ "version": 1,\n  "big": 12345678901234567890 }\n';
  choose(contents);
  await screen.findByText(question);
  press("Restore");
  expect(screen.getByRole("button", { name: "Restoring …" })).toBeDisabled();
  expect(screen.getByRole("button", { name: "Cancel" })).toBeDisabled();

  backend.channels = [channel(2)];
  backend.upstreams = [upstream(7)];
  backend.dns = { ...backend.dns, cacheSize: 777, keepQueriesDays: 77 };
  backend.behaviour = { ...backend.behaviour, digestHour: 21 };
  answer(Response.json(report()));
  const done = await screen.findByText("Configuration restored.");
  expect(done.parentElement!.children).toHaveLength(1);
  const posts = vi
    .mocked(fetch)
    .mock.calls.filter(
      ([path, init]) => path === "/api/v1/backup" && init?.method === "POST",
    );
  expect(posts.map(([, init]) => init?.body)).toEqual([contents]);

  expect(await screen.findByText("Channel 2")).toBeInTheDocument();
  expect(screen.queryByText("Channel 1")).not.toBeInTheDocument();
  expect(await screen.findByText("tls://192.0.2.7")).toBeInTheDocument();
  await waitFor(() =>
    expect(screen.getByLabelText("Cache size")).toHaveValue("777"),
  );
  expect(screen.getByLabelText("Keep queries for")).toHaveValue("77");
  await waitFor(() =>
    expect(screen.getByLabelText("Daily summary")).toHaveDisplayValue("21:00"),
  );
  expect(screen.getByText("Configuration restored.")).toBeVisible();
});

test.each<[Partial<RestoreReport>, RegExp, string]>([
  [
    { skippedChannels: ["phone", "mail"] },
    /^These channels could not be read/,
    "another secret key: phone, mail. Add them again.",
  ],
  [
    { skippedLists: ["old-list"] },
    /^Left out, because this version does not know/,
    "old-list",
  ],
  [
    { skippedServices: ["clips (Kids)"] },
    /^No longer blocked, because this version does not know/,
    "clips (Kids)",
  ],
  [
    { skippedDevices: ["Telly"] },
    /^These may not have their name and profile/,
    "Telly",
  ],
  [
    { notReloaded: ["lists", "devices", "dns"] },
    /^Restart Homeguard/,
    "for lists, domains and profiles; the profiles of devices; DNS settings, upstreams and rewrites.",
  ],
])("says what a restore left open: %j", async (more, sentence, names) => {
  const backend = stubBackend([]);
  backend.restore = () => Response.json(report(more));
  renderTab("system");
  choose("{}");
  await screen.findByText(question);
  press("Restore");
  const line = await screen.findByText(sentence);
  expect(line).toHaveTextContent(names);
  // It and "Configuration restored.", nothing for the empty ones.
  expect(line.parentElement!.children).toHaveLength(2);
});

test("shows why a backup was refused, until another file is chosen", async () => {
  const backend = stubBackend([]);
  const error = "invalid backup: version 2 is unknown";
  backend.restore = () => Response.json({ error }, { status: 400 });
  renderTab("system");
  choose("{}");
  await screen.findByText(question);
  press("Restore");
  expect(await screen.findByRole("alert")).toHaveTextContent(error);
  expect(screen.queryByText("Configuration restored.")).not.toBeInTheDocument();
  choose("{}");
  await screen.findByText(question);
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

test("refuses a file that is no JSON without sending it", async () => {
  const backend = stubBackend([]);
  renderTab("system");
  choose("not a backup", "notes.txt");
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "notes.txt is not a backup: it holds no JSON.",
  );
  expect(screen.queryByText(question)).not.toBeInTheDocument();
  expect(backend.sent("POST backup")).toEqual([]);
});

test("keeps the last channels while the backend is away", async () => {
  vi.useFakeTimers();
  const backend = stubBackend([channel(1)]);
  renderTab("notifications");
  expect(screen.getAllByText("Loading …")).not.toHaveLength(0);
  await act(() => vi.advanceTimersByTimeAsync(0));
  backend.failing.add("GET channels");
  await act(() => vi.advanceTimersByTimeAsync(10_000));
  expect(screen.getByRole("alert")).toHaveTextContent("GET channels failed");
  expect(screen.getByText("Channel 1")).toBeInTheDocument();
});
