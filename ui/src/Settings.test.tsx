import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

import type {
  BehaviourSettings,
  Channel,
  ChannelTest,
  DnsSettings,
  ModelState,
} from "./api";
import { Settings } from "./Settings";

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

function stubBackend(channels: Channel[]) {
  const backend = {
    channels,
    test: { ok: true, error: "" } as ChannelTest,
    password: "correct horse",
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
    dns: {
      rateLimit: 20,
      rateLimitExempt: ["192.168.1.7"],
      cacheSize: 10_000,
      cacheMinTtl: 0,
      cacheMaxTtl: 86_400,
      cacheOptimistic: true,
      keepQueriesDays: 30,
      keepHistoryDays: 90,
    } as DnsSettings,
    queryRows: 1_234_567,
    /** Calls that answer with an error. */
    failing: new Set<string>(),
    calls: [] as { call: string; body: unknown }[],
    sent: (call: string) =>
      backend.calls.filter((c) => c.call === call).map((c) => c.body),
  };
  const none = () => new Response(null, { status: 204 });
  vi.stubGlobal(
    "fetch",
    vi.fn(async (path: string, init: RequestInit) => {
      const call = `${init.method} ${path.replace("/api/v1/", "")}`;
      const body = init.body && JSON.parse(init.body as string);
      backend.calls.push({ call, body });
      if (backend.failing.has(call))
        return Response.json({ error: `${call} failed` }, { status: 500 });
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
      switch (call) {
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
          return Response.json({ ...body, queryRows: backend.queryRows });
        case "GET dns":
          return Response.json({
            ...backend.dns,
            queryRows: backend.queryRows,
          });
        case "POST dns/cache/clear":
          return none();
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

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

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
  render(<Settings />);
  expect(await row("Channel 1")).toHaveTextContent("works");
  expect(await row("Channel 1")).toHaveTextContent("Last message 2 hours ago");
  expect(await row("Channel 1")).toHaveTextContent("ntfy");
  expect(await row("Channel 2")).toHaveTextContent("failed");
  expect(await row("Channel 2")).toHaveTextContent("no route");
  expect(await row("Channel 3")).toHaveTextContent("not tested");
  expect(await row("Channel 4")).toHaveTextContent("switched off");
  expect(await row("Channel 4")).not.toHaveTextContent("old");
});

test("says when unusual behaviour is reported", async () => {
  stubBackend([]);
  render(<Settings />);
  await screen.findByLabelText("Daily summary");
  for (const text of [
    "Threats and unusual behaviour are reported to every channel that is on. Ads are never reported.",
    "Several unusual signals on one device, or one on a freshly registered domain: at once.",
    "A single unusual signal: once a day, in a summary.",
  ])
    expect(screen.getByText(text)).toBeInTheDocument();
});

test("adds a channel and never shows its address again", async () => {
  const backend = stubBackend([]);
  const { container } = render(<Settings />);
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
  render(<Settings />);
  const inRow = within(await row("Channel 1"));
  const send = inRow.getByRole("button", { name: "Send test message" });
  fireEvent.click(send);
  expect(send).toBeDisabled();
  expect(await inRow.findByText("Sent.")).toBeInTheDocument();
  expect(await inRow.findByText("works")).toBeInTheDocument();

  backend.test = { ok: false, error: "no route" };
  fireEvent.click(send);
  expect(await inRow.findByRole("alert")).toHaveTextContent("no route");
  expect(await inRow.findByText("failed")).toBeInTheDocument();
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
  render(<Settings />);
  const inRow = within(await row("Channel 1"));
  const toggle = inRow.getByRole("switch");
  fireEvent.click(toggle);
  expect(toggle).not.toBeChecked();
  expect(inRow.getByText("switched off")).toBeInTheDocument();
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
  render(<Settings />);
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
  render(<Settings />);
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
  render(<Settings />);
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
  render(<Settings />);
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

const modelSection = async () => {
  await screen.findByText(/calls today$/);
  return within(screen.getByRole("region", { name: "Model" }));
};
const noModel =
  "No model is set up, so signals are not rated. Set BACKEND_LLM_MODEL and the key of its provider (LLMWIRE_<PROVIDER>_API_KEY), see .env.example.";
const noTextModel =
  "No text model is set up: incidents get no explanation and the weekly summary only its figures.";

test("shows both models at work", async () => {
  const backend = stubBackend([]);
  backend.model.lastOkAt = new Date(
    Date.now() - 2 * 3_600_000 - 10_000,
  ).toISOString();
  render(<Settings />);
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
  render(<Settings />);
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
  render(<Settings />);
  const model = await modelSection();
  expect(model.getAllByText("Not set up")).toHaveLength(2);
  expect(model.getByText(noModel)).toBeInTheDocument();
  expect(model.queryByText(noTextModel)).not.toBeInTheDocument();
});

test("without only the text model says what is lost", async () => {
  const backend = stubBackend([]);
  backend.model = { ...backend.model, textStatus: "missing" };
  render(<Settings />);
  const model = await modelSection();
  expect(model.getByText("large-model").closest("li")).toHaveTextContent(
    "Not set up",
  );
  expect(model.getByText(noTextModel)).toBeInTheDocument();
  expect(model.queryByText(noModel)).not.toBeInTheDocument();
});

test("says why the behaviour settings did not load", async () => {
  const backend = stubBackend([]);
  backend.failing.add("GET behaviour");
  render(<Settings />);
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "GET behaviour failed",
  );
  expect(screen.queryByLabelText("Daily summary")).not.toBeInTheDocument();
});

/** The section, once its form is there. */
const formOf = async (name: "DNS" | "Retention", label: string) => {
  await screen.findByLabelText(label);
  const section = within(screen.getByRole("region", { name }));
  return {
    ...section,
    save: () => fireEvent.click(section.getByRole("button", { name: "Save" })),
  };
};

test("saves the DNS settings with the retention as it is on the server", async () => {
  const backend = stubBackend([]);
  render(<Settings />);
  const dns = await formOf("DNS", "Rate limit per client");
  expect(dns.getByLabelText("Rate limit per client")).toHaveValue("20");
  expect(dns.getByLabelText("Never limited")).toHaveValue("192.168.1.7");
  expect(dns.getByLabelText("Cache size")).toHaveValue("10000");
  type("Rate limit per client", " 50 ");
  type("Never limited", "192.168.1.7\n\n fd00::/8 \n");
  type("Cache size", "0");
  type("Minimum TTL", "60");
  type("Maximum TTL", "3600");
  fireEvent.click(
    dns.getByLabelText("Serve expired answers while refreshing them"),
  );
  // Changed elsewhere since this page asked.
  backend.dns = { ...backend.dns, keepQueriesDays: 14 };
  dns.save();
  expect(await dns.findByText("Saved.")).toBeInTheDocument();
  expect(backend.sent("PUT dns")).toEqual([
    {
      rateLimit: 50,
      rateLimitExempt: ["192.168.1.7", "fd00::/8"],
      cacheSize: 0,
      cacheMinTtl: 60,
      cacheMaxTtl: 3_600,
      cacheOptimistic: false,
      keepQueriesDays: 14,
      keepHistoryDays: 90,
    },
  ]);
  expect(dns.getByLabelText("Rate limit per client")).toHaveValue("50");
  expect(dns.getByLabelText("Never limited")).toHaveValue(
    "192.168.1.7\nfd00::/8",
  );
  expect(screen.getByLabelText("Keep queries for")).toHaveValue("14");
  type("Cache size", "5");
  expect(dns.queryByText("Saved.")).not.toBeInTheDocument();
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
  render(<Settings />);
  const dns = await formOf("DNS", "Rate limit per client");
  type(label, value);
  dns.save();
  expect(dns.getByRole("alert")).toHaveTextContent(problem);
  expect(backend.sent("PUT dns")).toEqual([]);
});

test("refuses a minimum TTL above the maximum, and shows the server's no", async () => {
  const backend = stubBackend([]);
  render(<Settings />);
  const dns = await formOf("DNS", "Rate limit per client");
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
  render(<Settings />);
  const retention = await formOf("Retention", "Keep queries for");
  expect(
    retention.getByText(
      "The query log holds about 1,234,567 rows. Incidents are kept.",
    ),
  ).toBeInTheDocument();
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
  // Not saved, so not sent with the other form.
  type("Cache size", "77");
  retention.save();
  expect(await retention.findByText("Saved.")).toBeInTheDocument();
  expect(backend.sent("PUT dns")).toEqual([
    { ...before, keepQueriesDays: 7, keepHistoryDays: 365 },
  ]);
  expect(screen.getByLabelText("Cache size")).toHaveValue("77");
});

test("clears the cache and says so", async () => {
  const backend = stubBackend([]);
  render(<Settings />);
  const dns = await formOf("DNS", "Rate limit per client");
  backend.failing.add("POST dns/cache/clear");
  press("Clear cache");
  expect(await dns.findByRole("alert")).toHaveTextContent("clear failed");
  expect(dns.queryByText("Cache cleared.")).not.toBeInTheDocument();
  backend.failing.clear();
  press("Clear cache");
  expect(await dns.findByText("Cache cleared.")).toBeInTheDocument();
  expect(dns.queryByRole("alert")).not.toBeInTheDocument();
});

test("changes the password", async () => {
  const backend = stubBackend([]);
  render(<Settings />);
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

test("keeps the last channels while the backend is away", async () => {
  vi.useFakeTimers();
  const backend = stubBackend([channel(1)]);
  render(<Settings />);
  expect(screen.getAllByText("Loading …")).not.toHaveLength(0);
  await act(() => vi.advanceTimersByTimeAsync(0));
  backend.failing.add("GET channels");
  await act(() => vi.advanceTimersByTimeAsync(10_000));
  expect(screen.getByRole("alert")).toHaveTextContent("GET channels failed");
  expect(screen.getByText("Channel 1")).toBeInTheDocument();
});
