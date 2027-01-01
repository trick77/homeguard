import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

import type {
  AddressInfo,
  AddrInfoState,
  Incident,
  IncidentDetail,
  IncidentLookup,
} from "./api";
import { Incidents } from "./Incidents";
import { useSignalsChanged } from "./ui";

const incident = (change: Partial<Incident> = {}): Incident => ({
  id: 7,
  kind: "list",
  deviceId: 4,
  deviceName: "garden-camera",
  deviceIp: "192.168.1.52",
  indicator: "update-node7.invalid",
  listId: 3,
  listName: "Botnet control servers",
  class: "threat",
  state: "open",
  count: 37,
  firstSeen: new Date(2026, 11, 27, 21, 14).toISOString(),
  lastSeen: new Date(2026, 11, 27, 21, 52).toISOString(),
  passed: false,
  muted: false,
  ...change,
});

const addressInfo = (address: string): AddressInfo => ({
  address,
  checkedAt: new Date().toISOString(),
  routed: true,
  asn: 64500,
  organization: `Owner of ${address}`,
  asCountry: "CH",
  category: "",
  networkRole: "",
  prefix: "",
  prefixCountry: "",
  ipClass: "",
  hostname: "",
  threat: "clean",
  // Tells them apart.
  feedCount: Number(address.split(".")[3]),
  reputation: "",
  flaggedPercent: 0,
});

const lookup = (answerIp: string, answerPublic = true): IncidentLookup => ({
  ts: new Date(2026, 11, 27, 21, 52, 7).toISOString(),
  name: "update-node7.invalid",
  qtype: "A",
  result: "allowed",
  cached: false,
  answerIp,
  note: "",
  answerInfo: null,
  answerPublic,
  answerNetwork: null,
});

/** Keeps incidents and changes them as the real one would. */
function stubBackend(incidents: Incident[]) {
  const backend = {
    incidents,
    deliveries: [] as IncidentDetail["deliveries"],
    lookups: [] as IncidentDetail["lookups"],
    signals: [] as IncidentDetail["signals"],
    explanation: null as IncidentDetail["explanation"],
    held: false,
    bundled: false,
    failing: false,
    keySet: false,
    /** The addresses of each call to look some up. */
    lookedUp: [] as string[][],
    /** Those the answer leaves out. */
    cutOff: 0,
    calls: [] as string[],
  };
  const page = (incidents: Incident[]) =>
    Response.json({ incidents, total: incidents.length + backend.cutOff });
  const change = (part: Partial<Incident>) => {
    backend.incidents = backend.incidents.map((i) => ({ ...i, ...part }));
    return new Response(null, { status: 204 });
  };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (path: string, init: RequestInit) => {
      const call = `${init.method} ${path.replace("/api/v1/", "")}`;
      backend.calls.push(init.body ? `${call} ${init.body as string}` : call);
      const { incidents, deliveries, lookups, signals } = backend;
      if (init.method === "POST" && backend.failing)
        return Response.json({ error: "database is locked" }, { status: 500 });
      // Any order is answered as incidents stand.
      const unsorted = call.replace(/&sort=\w+&dir=\w+$/, "");
      switch (unsorted) {
        case "GET incidents?state=open":
        case "GET incidents?state=resolved": {
          const state = unsorted.split("=")[1];
          return page(incidents.filter((i) => i.state === state));
        }
        case "GET incidents?state=all":
          return page(incidents);
        case "GET incidents/7":
          return Response.json({
            ...incidents[0],
            deliveries,
            lookups,
            signals,
            explanation: backend.explanation,
            held: backend.held,
            bundled: backend.bundled,
          });
        case "GET addrinfo":
          return Response.json({
            keySet: backend.keySet,
            status: backend.keySet ? "ready" : "off",
            lastError: "",
            quotaResetAt: null,
            networksAt: null,
            networksError: "",
          } satisfies AddrInfoState);
        case "POST addrinfo/lookup": {
          const { addresses } = JSON.parse(init.body as string) as {
            addresses: string[];
          };
          backend.lookedUp.push(addresses);
          return Response.json({
            details: addresses.map(addressInfo),
            status: "ready",
          });
        }
        case "POST signals/1/normal":
          backend.signals = signals.map((s) =>
            s.id === 1 ? { ...s, state: "normal" } : s,
          );
          return new Response(null, { status: 204 });
        case "POST incidents/7/resolve":
        case "POST incidents/7/allow":
          return change({ state: "resolved" });
        case "POST devices/4/mute":
          return change({
            muted:
              (JSON.parse(init.body as string) as { hours: number }).hours > 0,
          });
        default:
          return Response.json({ error: "not found" }, { status: 404 });
      }
    }),
  );
  return backend;
}

beforeEach(() => {
  window.history.replaceState(null, "", "/incidents");
});
afterEach(() => {
  window.history.replaceState(null, "", "/");
  vi.unstubAllGlobals();
});

const press = async (name: string) => {
  const button = await screen.findByRole("button", { name });
  await waitFor(() => expect(button).toBeEnabled());
  fireEvent.click(button);
};

test("the filter asks for its incidents", async () => {
  const backend = stubBackend([
    incident(),
    incident({
      id: 8,
      deviceName: "",
      indicator: "old.invalid",
      state: "resolved",
      muted: true,
    }),
  ]);
  render(<Incidents />);
  expect(screen.getByText("Loading …")).toBeInTheDocument();
  expect(await screen.findByText("1 open incident.")).toBeInTheDocument();
  expect(screen.getByText("Blocked")).toHaveClass("bad");
  expect(screen.queryByText("old.invalid")).not.toBeInTheDocument();

  await press("Resolved");
  const old = await screen.findByRole("row", { name: /old\.invalid/ });
  expect(within(old).getByText("Resolved")).toHaveClass("muted");
  expect(within(old).getByText("Muted")).toBeInTheDocument();
  expect(screen.queryByText("update-node7.invalid")).not.toBeInTheDocument();

  await press("All");
  expect(await screen.findByText("2 incidents.")).toBeInTheDocument();
  expect(backend.calls).toEqual([
    "GET incidents?state=open",
    "GET incidents?state=resolved",
    "GET incidents?state=all",
  ]);
});

const lists = (calls: string[]) =>
  calls.filter((call) => call.startsWith("GET incidents?"));

test("a head asks for its order, a second click turns it", async () => {
  const backend = stubBackend([incident({ state: "resolved" })]);
  render(<Incidents />);
  await press("Resolved");
  expect(
    await screen.findByRole("columnheader", { name: "Last seen" }),
  ).toHaveAttribute("aria-sort", "descending");

  await press("Count");
  const count = await screen.findByRole("columnheader", { name: "Count" });
  expect(count).toHaveAttribute("aria-sort", "descending");
  expect(count).toHaveClass("num");
  expect(
    screen.getByRole("columnheader", { name: "Last seen" }),
  ).not.toHaveAttribute("aria-sort");

  await press("Count");
  expect(
    await screen.findByRole("columnheader", { name: "Count" }),
  ).toHaveAttribute("aria-sort", "ascending");
  expect(lists(backend.calls)).toEqual([
    "GET incidents?state=open",
    "GET incidents?state=resolved",
    "GET incidents?state=resolved&sort=count&dir=desc",
    "GET incidents?state=resolved&sort=count&dir=asc",
  ]);
  expect(screen.getByRole("button", { name: "Resolved" })).toHaveAttribute(
    "aria-pressed",
    "true",
  );
});

test.each([
  ["Device", "sort=device&dir=asc"],
  ["Name asked", "sort=name&dir=asc"],
  ["List", "sort=list&dir=asc"],
  ["Count", "sort=count&dir=desc"],
  ["First seen", "sort=first&dir=desc"],
  ["Last seen", "sort=last&dir=asc"],
])("the first click on %s asks for %s", async (name, order) => {
  const backend = stubBackend([incident()]);
  render(<Incidents />);
  await press(name);
  await waitFor(() =>
    expect(lists(backend.calls)).toEqual([
      "GET incidents?state=open",
      `GET incidents?state=open&${order}`,
    ]),
  );
});

test("the rows stand as the server answered them", async () => {
  stubBackend(
    [12, 90, 3].map((count, index) =>
      incident({ id: index + 1, indicator: `n${count}.invalid`, count }),
    ),
  );
  render(<Incidents />);
  await press("Count");
  await screen.findByRole("columnheader", { name: "Count" });
  expect(
    screen.getAllByText(/^n\d+\.invalid$/).map((name) => name.textContent),
  ).toEqual(["n12.invalid", "n90.invalid", "n3.invalid"]);
});

test("the select and its button order the list too", async () => {
  const backend = stubBackend([incident()]);
  render(<Incidents />);
  fireEvent.change(screen.getByRole("combobox", { name: "Sort by" }), {
    target: { value: "device" },
  });
  await waitFor(() =>
    expect(backend.calls).toContain(
      "GET incidents?state=open&sort=device&dir=asc",
    ),
  );
  await press("Ascending");
  await waitFor(() =>
    expect(backend.calls).toContain(
      "GET incidents?state=open&sort=device&dir=desc",
    ),
  );
  expect(
    await screen.findByRole("columnheader", { name: "Device" }),
  ).toHaveAttribute("aria-sort", "descending");
});

test("a linked incident stays open and in the address when the order changes", async () => {
  window.history.replaceState(null, "", "/incidents?id=5&sort=count");
  const backend = stubBackend([incident({ id: 5 })]);
  render(<Incidents />);
  await screen.findByRole("columnheader", { name: "Count" });
  expect(lists(backend.calls)).toEqual([
    "GET incidents?state=all&sort=count&dir=desc",
  ]);

  await press("Device");
  await waitFor(() =>
    expect(lists(backend.calls)).toEqual([
      "GET incidents?state=all&sort=count&dir=desc",
      "GET incidents?state=all&sort=device&dir=asc",
    ]),
  );
  expect(window.location.search).toBe("?id=5&sort=device");
  expect(
    await screen.findByRole("button", { name: "Details" }),
  ).toHaveAttribute("aria-expanded", "true");
});

test("empty lists say so", async () => {
  stubBackend([]);
  render(<Incidents />);
  expect(await screen.findByText("No open incidents.")).toBeInTheDocument();
  await press("Resolved");
  expect(await screen.findByText("No incidents.")).toBeInTheDocument();
});

test("?id= opens the detail, of a resolved incident too", async () => {
  window.history.replaceState(null, "", "/incidents?id=7");
  const backend = stubBackend([incident({ state: "resolved" })]);
  backend.lookups = [
    {
      ts: new Date(2026, 11, 27, 21, 52, 7).toISOString(),
      name: "update-node7.invalid",
      qtype: "AAAA",
      result: "threat_blocked",
      cached: false,
      answerIp: "::",
      note: "",
      answerInfo: null,
      answerPublic: false,
      answerNetwork: null,
    },
    {
      ts: new Date(2026, 11, 27, 21, 40, 1).toISOString(),
      name: "update-node7.invalid",
      qtype: "A",
      result: "allowed",
      cached: false,
      answerIp: "192.0.2.7",
      note: "paused",
      answerInfo: null,
      answerPublic: false,
      answerNetwork: null,
    },
  ];
  backend.deliveries = [
    {
      channel: "Phone",
      state: "sent",
      attempts: 1,
      error: "",
      at: new Date().toISOString(),
    },
    { channel: "Mail", state: "pending", attempts: 2, error: "", at: null },
    {
      channel: "Chat",
      state: "failed",
      attempts: 5,
      error: "HTTP 403",
      at: null,
    },
  ];
  render(<Incidents />);
  const lookup = within(await screen.findByRole("row", { name: /^21:52:07/ }));
  expect(lookup.getByText("AAAA")).toBeInTheDocument();
  expect(lookup.getByText("Threat blocked")).toHaveClass("bad");
  expect(lookup.getByText("::")).toBeInTheDocument();
  expect(screen.getByRole("row", { name: /^21:40:01/ })).toHaveTextContent(
    "Allowed, paused",
  );
  expect(screen.getByText("Sent")).toHaveClass("ok");
  expect(screen.getByText("Pending, 2 attempts")).toHaveClass("muted");
  expect(screen.getByText("Failed")).toHaveClass("warn");
  expect(screen.getByText("HTTP 403")).toBeInTheDocument();
  expect(
    screen.queryByRole("button", { name: "Mark as resolved" }),
  ).not.toBeInTheDocument();

  await press("Details");
  expect(screen.queryByText("AAAA")).not.toBeInTheDocument();
});

test("an opened incident looks its public addresses up, once and in batches", async () => {
  const backend = stubBackend([incident()]);
  backend.keySet = true;
  const addresses = Array.from({ length: 30 }, (_, i) => `198.18.0.${i + 1}`);
  backend.lookups = [
    ...addresses.map((address) => lookup(address)),
    lookup(addresses[0]!),
    lookup("192.168.1.7", false),
  ];
  render(<Incidents />);
  await press("Details");
  expect(await screen.findByText("On 30 threat lists")).toBeInTheDocument();
  // Twice in the table, asked for once.
  expect(await screen.findAllByText("On 1 threat list")).toHaveLength(2);
  expect(backend.lookedUp).toEqual([
    addresses.slice(0, 25),
    addresses.slice(25),
  ]);

  // The detail is loaded again, now with one more address.
  backend.lookups = [lookup("198.18.0.99"), ...backend.lookups];
  await press("Mute device (24 h)");
  expect(
    await screen.findByRole("button", { name: "About 198.18.0.99" }),
  ).toBeInTheDocument();
  expect(screen.getByText("On 30 threat lists")).toBeInTheDocument();
  expect(backend.lookedUp).toHaveLength(2);
});

test("A and AAAA of a lookup share a row", async () => {
  const backend = stubBackend([incident()]);
  backend.lookups = [
    { ...lookup("2001:db8::7", false), qtype: "AAAA" },
    { ...lookup("192.168.1.7", false), qtype: "A" },
  ];
  render(<Incidents />);
  await press("Details");
  const row = (await screen.findByText("A, AAAA")).closest("tr")!;
  expect(row).toHaveTextContent("192.168.1.7");
  expect(row).toHaveTextContent("2001:db8::7");
});

test("details stay open when the other lookup of the pair comes", async () => {
  const backend = stubBackend([incident()]);
  backend.lookups = [{ ...lookup("198.18.0.1"), qtype: "A" }];
  render(<Incidents />);
  await press("Details");
  await press("About 198.18.0.1");
  // A poll brings it on top, the incident's detail is loaded again.
  backend.lookups = [
    { ...lookup("2001:db8::7", false), qtype: "AAAA" },
    ...backend.lookups,
  ];
  await press("Mute device (24 h)");
  await screen.findByText("A, AAAA");
  expect(
    screen.getByRole("button", { name: "About 198.18.0.1" }),
  ).toHaveAttribute("aria-expanded", "true");
});

test("an incident opened without a public address looks no later one up", async () => {
  const backend = stubBackend([incident()]);
  backend.keySet = true;
  backend.lookups = [lookup("192.168.1.7", false)];
  render(<Incidents />);
  await press("Details");
  await screen.findByText("192.168.1.7");
  backend.lookups = [lookup("198.18.0.1"), ...backend.lookups];
  await press("Mute device (24 h)");
  // A button: the key is known, so it could have been looked up by now.
  const button = await screen.findByRole("button", {
    name: "About 198.18.0.1",
  });
  expect(button).toBeEnabled();
  expect(backend.lookedUp).toEqual([]);
  fireEvent.click(button);
  expect(await screen.findAllByText("On 1 threat list")).toHaveLength(2);
  expect(backend.lookedUp).toEqual([["198.18.0.1"]]);
});

test("an unfolded answer stays with its lookup when new ones come", async () => {
  const backend = stubBackend([incident()]);
  backend.keySet = true;
  backend.lookups = [lookup("198.18.0.1")];
  render(<Incidents />);
  await press("Details");
  await screen.findByText("On 1 threat list");
  await press("About 198.18.0.1");
  backend.lookups = [
    { ...lookup("198.18.0.2"), answerInfo: addressInfo("198.18.0.2") },
    ...backend.lookups,
  ];
  await press("Mute device (24 h)");
  expect(
    await screen.findByRole("button", { name: "About 198.18.0.2" }),
  ).toHaveAttribute("aria-expanded", "false");
  expect(
    screen.getByRole("button", { name: "About 198.18.0.1" }),
  ).toHaveAttribute("aria-expanded", "true");
});

test("a failed lookup leaves the incident as it is", async () => {
  const backend = stubBackend([incident()]);
  backend.keySet = true;
  backend.failing = true;
  backend.lookups = [lookup("198.18.0.1")];
  render(<Incidents />);
  await press("Details");
  await waitFor(() =>
    expect(backend.calls).toContain(
      // Nobody clicked: what is known already will do.
      'POST addrinfo/lookup {"addresses":["198.18.0.1"],"fresh":false}',
    ),
  );
  const button = await screen.findByRole("button", {
    name: "About 198.18.0.1",
  });
  await waitFor(() => expect(button).toBeEnabled());
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

test("without a key an opened incident looks nothing up", async () => {
  const backend = stubBackend([incident()]);
  backend.lookups = [lookup("198.18.0.1")];
  render(<Incidents />);
  await press("Details");
  await screen.findByText("198.18.0.1");
  expect(backend.calls).toContain("GET addrinfo");
  // Loaded once more, after the answer that there is no key.
  await press("Mute device (24 h)");
  await screen.findByRole("button", { name: "Unmute device" });
  await press("About 198.18.0.1");
  expect(screen.getByText(/^Not checked against/)).toBeInTheDocument();
  expect(backend.lookedUp).toEqual([]);
});

test("counts those that are cut off and says so", async () => {
  const backend = stubBackend([incident()]);
  const { unmount } = render(<Incidents />);
  await screen.findByText("1 open incident.");
  expect(screen.queryByText(/^Showing the latest/)).not.toBeInTheDocument();
  unmount();
  backend.cutOff = 1_300;
  render(<Incidents />);
  expect(await screen.findByText("1,301 open incidents.")).toBeInTheDocument();
  expect(screen.getByText("Showing the latest 1.")).toBeInTheDocument();
});

test("those left out are the latest in the standard order only", async () => {
  stubBackend([incident()]).cutOff = 1_300;
  render(<Incidents />);
  await screen.findByText("Showing the latest 1.");
  await press("Count");
  expect(await screen.findByText("Showing the first 1.")).toBeInTheDocument();
  await press("Last seen");
  expect(await screen.findByText("Showing the latest 1.")).toBeInTheDocument();
  await press("Last seen");
  expect(await screen.findByText("Showing the first 1.")).toBeInTheDocument();
});

test("a new order leaves the rows, the focus and the detail until it is there", async () => {
  const backend = stubBackend([incident()]);
  backend.keySet = true;
  backend.lookups = [lookup("198.51.100.7")];
  render(<Incidents />);
  await press("Details");
  await waitFor(() => expect(backend.lookedUp).toHaveLength(1));

  const answer = vi.mocked(fetch).getMockImplementation()!;
  let release = () => {};
  const gate = new Promise<void>((resolve) => (release = resolve));
  vi.mocked(fetch).mockImplementation(async (path, init) => {
    if (String(path).includes("sort=")) {
      backend.calls.push("held");
      await gate;
      backend.incidents = [incident({ count: 38 })];
    }
    return answer(path, init);
  });
  // The same element: a detail mounted anew would load again. Its requests are
  // no measure, it polls.
  const detail = screen.getByRole("button", { name: "Mark as resolved" });
  const head = screen.getByRole("button", { name: "Count" });
  head.focus();
  fireEvent.click(head);
  await waitFor(() => expect(backend.calls).toContain("held"));
  expect(screen.getByRole("cell", { name: "37" })).toBeInTheDocument();
  expect(head).toHaveFocus();

  release();
  expect(await screen.findByRole("cell", { name: "38" })).toBeInTheDocument();
  expect(head).toHaveFocus();
  expect(detail).toBeInTheDocument();
  expect(backend.calls.filter((call) => call === "GET addrinfo")).toHaveLength(
    1,
  );
  expect(backend.lookedUp).toHaveLength(1);
});

test("the actions come first in the detail, the lookups last", async () => {
  stubBackend([incident()]);
  render(<Incidents />);
  await press("Details");
  const action = await screen.findByRole("button", { name: "Allow name" });
  const [notifications, lookups] = ["Notifications", "Lookups"].map((name) =>
    screen.getByRole("heading", { name }),
  );
  const { DOCUMENT_POSITION_FOLLOWING: after } = Node;
  expect(action.compareDocumentPosition(notifications!) & after).toBeTruthy();
  expect(notifications!.compareDocumentPosition(lookups!) & after).toBeTruthy();
});

test.each([
  [false, 1, "Before listed", ""],
  [false, 2, "Before listed", " Asked for again since, 1 time."],
  [true, 3, "Not blocked", " Asked for again since, 2 times."],
])(
  "a name asked for before it was listed, passed: %s, count: %s",
  async (passed, count, label, again) => {
    stubBackend([
      incident({
        origin: "lookback",
        // Another year, so the text does not depend on today.
        askedAt: new Date(2020, 10, 3, 8, 5).toISOString(),
        passed,
        count,
      }),
    ]);
    render(<Incidents />);
    expect(await screen.findByText(label)).toHaveClass("bad");
    await press("Details");
    const sentence = await screen.findByText(/^Asked for last on/);
    expect(sentence.textContent).toBe(
      `Asked for last on 3 Nov 2020 08:05, before the list knew the name. It was not blocked then.${again}`,
    );
    expect(
      screen.getByRole("button", { name: "Allow name" }),
    ).toBeInTheDocument();
  },
);

test("an incident that got through a pause does not pass for blocked", async () => {
  stubBackend([incident({ passed: true })]);
  render(<Incidents />);
  expect(await screen.findByText("Not blocked")).toHaveClass("bad");
  expect(screen.queryByText("Blocked")).not.toBeInTheDocument();
});

/** An incident with two signals. */
function stubBehaviour() {
  const backend = stubBackend([
    incident({
      kind: "behaviour",
      indicator: "behaviour",
      listId: 0,
      listName: "",
    }),
  ]);
  const signal = {
    deviceId: 4,
    deviceName: "garden-camera",
    deviceIp: "192.168.1.52",
    state: "escalated",
    count: 1,
    firstSeen: new Date().toISOString(),
    lastSeen: new Date().toISOString(),
    incidentId: 7,
    registeredAt: null,
    verdict: null,
    damped: false,
  } as const;
  backend.signals = [
    {
      ...signal,
      id: 1,
      kind: "beacon",
      subject: "telemetry.invalid",
      reason: "Asks for it every 5 minutes.",
    },
    {
      ...signal,
      id: 2,
      kind: "nx_burst",
      subject: "",
      reason: "Asked for 60 names that do not exist.",
    },
  ];
  return backend;
}

test("names the provider of a resolver among an incident's signals", async () => {
  const backend = stubBehaviour();
  backend.signals = [
    {
      ...backend.signals[0]!,
      kind: "bypass",
      subject: "private-relay",
      subjectName: "iCloud Private Relay",
      reason: "Its traffic may go past this server.",
    },
  ];
  render(<Incidents />);
  await press("Details");
  expect(await screen.findByText("iCloud Private Relay")).not.toHaveClass(
    "mono",
  );
  expect(screen.queryByText("private-relay")).not.toBeInTheDocument();
});

test("a signal of an incident can be marked as normal", async () => {
  const backend = stubBehaviour();
  const announced = vi.fn();
  function Counter() {
    useSignalsChanged(announced);
    return null;
  }
  render(
    <>
      <Incidents />
      <Counter />
    </>,
  );
  await press("Details");
  await press(
    "This is normal for this device: Regular contact, telemetry.invalid on garden-camera",
  );
  expect(await screen.findByText("Marked normal")).toBeInTheDocument();
  expect(announced).toHaveBeenCalledTimes(1);
  expect(backend.calls).toContain("POST signals/1/normal");
  const [beacon, burst] = screen.getAllByRole("listitem");
  expect(within(beacon!).queryByRole("button")).not.toBeInTheDocument();
  expect(
    within(burst!).getByRole("button", { name: /^This is normal/ }),
  ).toBeInTheDocument();
  fireEvent.click(within(burst!).getByRole("button", { name: /^What to do/ }));
  expect(within(burst!).getByText(/random letters/)).toBeInTheDocument();
});

test("a behaviour incident shows its signals, no name and no lookups", async () => {
  stubBehaviour();
  render(<Incidents />);
  const row = within(await screen.findByRole("row", { name: /garden-camera/ }));
  expect(row.getByText("Unusual behaviour")).toBeInTheDocument();
  expect(row.queryByText("behaviour")).not.toBeInTheDocument();
  // Nothing was blocked.
  expect(row.getByText("Open")).toHaveClass("bad");

  await press("Details");
  expect(
    await screen.findByRole("heading", { name: "Signals" }),
  ).toBeInTheDocument();
  const [beacon, burst] = screen.getAllByRole("listitem");
  expect(within(beacon!).getByText("Regular contact")).toHaveClass("warn");
  expect(
    within(beacon!).getByText("Asks for it every 5 minutes."),
  ).toBeInTheDocument();
  expect(within(beacon!).getByText("telemetry.invalid")).toHaveClass("mono");
  expect(within(beacon!).getByText(/^last seen/)).toBeInTheDocument();
  expect(
    within(burst!).getByText("Burst of unknown names"),
  ).toBeInTheDocument();
  expect(
    screen.queryByRole("heading", { name: "Lookups" }),
  ).not.toBeInTheDocument();
  expect(
    screen.getByRole("heading", { name: "Notifications" }),
  ).toBeInTheDocument();
  expect(
    screen.queryByRole("button", { name: "Allow name" }),
  ).not.toBeInTheDocument();
  expect(
    screen.getByRole("button", { name: "Mute device (24 h)" }),
  ).toBeInTheDocument();

  await press("Mark as resolved");
  expect(await screen.findByText("No open incidents.")).toBeInTheDocument();
});

test("a behaviour incident says what it could mean and how its signals were rated", async () => {
  const backend = stubBehaviour();
  backend.explanation = "The camera may look for a control server.";
  backend.signals = backend.signals.map((s) =>
    s.id === 1 ? { ...s, verdict: "likely_malicious" } : s,
  );
  render(<Incidents />);
  await press("Details");
  const block = within(
    (await screen.findByRole("heading", { name: "What this could mean" }))
      .parentElement!,
  );
  expect(
    block.getByText("The camera may look for a control server."),
  ).toBeInTheDocument();
  expect(block.getByText("Written by a model")).toHaveClass("text-muted");
  const [beacon, burst] = screen.getAllByRole("listitem");
  expect(within(beacon!).getByText("Likely malicious")).toHaveClass("warn");
  expect(burst!.querySelectorAll(".pill")).toHaveLength(1);
});

test("without an explanation there is no block for it", async () => {
  stubBehaviour();
  render(<Incidents />);
  await press("Details");
  await screen.findByRole("heading", { name: "Signals" });
  expect(
    screen.queryByRole("heading", { name: "What this could mean" }),
  ).not.toBeInTheDocument();
  expect(screen.queryByText("Written by a model")).not.toBeInTheDocument();
});

test("a muted device is the reason that nothing was reported", async () => {
  stubBackend([incident({ muted: true })]);
  render(<Incidents />);
  await press("Details");
  expect(
    await screen.findByText("Not reported: the device is muted."),
  ).toBeInTheDocument();
  expect(screen.queryByText(/No channel was notified/)).not.toBeInTheDocument();
});

test("a held incident waits for the device's others", async () => {
  const backend = stubBackend([incident()]);
  backend.held = true;
  render(<Incidents />);
  await press("Details");
  expect(
    await screen.findByText(
      "Waiting to be reported together with this device's other threats.",
    ),
  ).toBeInTheDocument();
  expect(screen.queryByText(/No channel was notified/)).not.toBeInTheDocument();
  expect(screen.queryByText(/^Reported together/)).not.toBeInTheDocument();
});

test("a bundled incident shows the deliveries of the message about all", async () => {
  const backend = stubBackend([incident()]);
  backend.bundled = true;
  backend.deliveries = [
    {
      channel: "Phone",
      state: "sent",
      attempts: 1,
      error: "",
      at: new Date().toISOString(),
    },
  ];
  render(<Incidents />);
  await press("Details");
  expect(
    await screen.findByText(
      "Reported together with other threats on this device.",
    ),
  ).toBeInTheDocument();
  expect(screen.getByText("Phone")).toBeInTheDocument();
  expect(screen.getByText("Sent")).toHaveClass("ok");
});

test("without a delivery the detail points to the settings", async () => {
  stubBackend([incident()]);
  render(<Incidents />);
  await press("Details");
  expect(
    await screen.findByText(/No channel was notified\./),
  ).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Set up channels" })).toHaveAttribute(
    "href",
    "/settings?tab=notifications",
  );
});

test.each([
  ["Mark as resolved", "POST incidents/7/resolve"],
  ["Allow name", "POST incidents/7/allow"],
])("%s takes the incident off the open list", async (name, call) => {
  const backend = stubBackend([incident()]);
  render(<Incidents />);
  await press("Details");
  await press(name);
  expect(await screen.findByText("No open incidents.")).toBeInTheDocument();
  expect(backend.calls).toContain(call);
});

test("mutes the device and unmutes it", async () => {
  const backend = stubBackend([incident()]);
  render(<Incidents />);
  await press("Details");
  await press("Mute device (24 h)");
  // Both the detail and the list were asked again. The list first: unmuting takes its pill away.
  expect(await screen.findByText("Muted")).toBeInTheDocument();
  await press("Unmute device");
  await screen.findByRole("button", { name: "Mute device (24 h)" });
  await waitFor(() =>
    expect(screen.queryByText("Muted")).not.toBeInTheDocument(),
  );
  expect(backend.calls.filter((call) => call.startsWith("POST"))).toEqual([
    'POST devices/4/mute {"hours":24}',
    'POST devices/4/mute {"hours":0}',
  ]);
});

test("a failed action says why and changes nothing", async () => {
  const backend = stubBackend([incident()]);
  backend.failing = true;
  render(<Incidents />);
  await press("Details");
  await press("Mark as resolved");
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "database is locked",
  );
  expect(screen.getByText("Blocked")).toBeInTheDocument();
});

test("a list that cannot be loaded says why", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => Promise.reject(new TypeError("Failed to fetch"))),
  );
  render(<Incidents />);
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Homeguard is not answering.",
  );
});
