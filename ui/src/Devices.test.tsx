import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

import type {
  Device,
  FrozenDomain,
  Identified,
  MergeTarget,
  Policy,
  SilentDevice,
} from "./api";
import { Devices } from "./Devices";
import { navigate } from "./router";
import { useIncidentsChanged, useSignalsChanged } from "./ui";

const device = (change: Partial<Device>): Device => ({
  id: 1,
  name: "garden-camera",
  label: change.name ?? "garden-camera",
  nameOwner: false,
  autoName: "",
  mac: "02:00:00:00:00:52",
  macs: [],
  sameAs: null,
  addresses: ["192.168.1.52"],
  firstSeen: new Date(2026, 11, 1, 9, 30).toISOString(),
  lastSeen: new Date(Date.now() - 4 * 60_000 - 10_000).toISOString(),
  queries: 3_051,
  blocked: 214,
  openIncidents: 0,
  openSignals: 0,
  vendor: "",
  kind: "",
  guess: null,
  randomMac: false,
  learning: { state: "watching", activeDays: 7, learnedAt: null },
  mutedUntil: null,
  policy: 1,
  frozenDomains: 0,
  freeze: "",
  macVisible: true,
  ...change,
});

const unfoldButton = (name: string) =>
  screen.findByRole("button", {
    name: (label) => label === name || label.startsWith(`${name} `),
    expanded: false,
  });

/** Unfolds the first device of that name and gives what shows below its row. */
async function unfold(name: string) {
  const button = await unfoldButton(name);
  fireEvent.click(button);
  const detail = document.getElementById(
    button.getAttribute("aria-controls")!,
  )!;
  expect(button.closest("tr")!.nextElementSibling).toBe(detail);
  return within(detail);
}

/** The value beside a label of what is unfolded. */
const fact = (detail: ReturnType<typeof within>, label: string) =>
  detail.getByText(label, { selector: "dt" }).nextElementSibling as HTMLElement;

const policy = (id: number, name: string): Policy => ({
  id,
  name,
  default: id === 1,
  allow: [],
  block: [],
  lists: [],
  pausedUntil: null,
  devices: 0,
  safeSearch: false,
  youtube: "",
  services: [],
  freeTimes: [],
  servicesFreeUntil: null,
});

function stubBackend(devices: Device[], policies = [policy(1, "Default")]) {
  const backend = {
    devices,
    /** Merge targets that the list leaves out. */
    unlisted: [] as MergeTarget[],
    targetsFail: false,
    /** The merge targets wait for it. */
    targetsGate: undefined as Promise<void> | undefined,
    muteFails: false,
    policyFails: false,
    /** Why anything but a mute or a change of the profile is refused. */
    refusal: "",
    /** Of any frozen device; freezing one starts with these. */
    frozen: ["known.example"],
    /** The next answer to a change of the profile waits for it. */
    gate: undefined as Promise<void> | undefined,
    calls: [] as string[],
    silent: [] as SilentDevice[],
    /** What asking any device brings; it waits for gate. */
    identified: {} as Partial<Identified>,
    /** What was found about any device before. */
    earlier: {} as Partial<Identified>,
  };
  const nothing: Identified = {
    asked: null,
    askedAt: null,
    guess: null,
    dhcp: null,
    name: "",
    answered: false,
    claims: [],
    services: [],
    ports: [],
    mac: "",
    vendor: "",
    hints: [],
    domains: [],
  };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (path: string, init: RequestInit) => {
      const call = `${init.method} ${path.replace("/api/v1/", "")}`;
      if (call === "GET devices")
        return Response.json({ devices: backend.devices });
      if (call === "GET silent-devices")
        return Response.json({ devices: backend.silent });
      if (call === "GET devices/merge-targets") {
        await backend.targetsGate;
        if (backend.targetsFail)
          return Response.json({ error: "internal error" }, { status: 500 });
        const listed = backend.devices.map(
          ({ id, label, addresses, lastSeen, frozenAt, bannedAt }) => ({
            id,
            name: label,
            address: addresses[0] ?? "",
            lastSeen,
            frozen: frozenAt !== undefined,
            banned: bannedAt !== undefined,
          }),
        );
        return Response.json({ devices: [...listed, ...backend.unlisted] });
      }
      if (call === "GET policies") return Response.json({ policies });
      if (/^GET devices\/\d+\/identify$/.test(call))
        return Response.json({ ...nothing, ...backend.earlier });
      if (/^GET devices\/\d+\/frozen$/.test(call))
        return Response.json({
          domains: backend.frozen.map((domain): FrozenDomain => ({
            domain,
            source: "snapshot",
            addedAt: new Date().toISOString(),
          })),
        });
      backend.calls.push(init.body ? `${call} ${init.body as string}` : call);
      if (/^POST devices\/\d+\/identify$/.test(call)) {
        await backend.gate;
        if (backend.refusal)
          return Response.json({ error: backend.refusal }, { status: 409 });
        return Response.json({
          ...nothing,
          asked: ["192.168.1.52"],
          askedAt: new Date().toISOString(),
          answered: true,
          ...backend.identified,
        } satisfies Identified);
      }
      const silent = /^(PUT|DELETE) silent-devices\/(.+)\/expected$/.exec(call);
      if (silent) {
        if (backend.refusal)
          return Response.json({ error: backend.refusal }, { status: 404 });
        const [, method, mac] = silent;
        backend.silent = backend.silent.map((device) =>
          device.mac === decodeURIComponent(mac!)
            ? { ...device, expected: method === "PUT" }
            : device,
        );
        return new Response(null, { status: 204 });
      }
      const own = /^(?:DELETE devices\/(\d+)|PUT devices\/(\d+)\/name)$/.exec(
        call,
      );
      if (own) {
        if (backend.refusal)
          return Response.json({ error: backend.refusal }, { status: 400 });
        const [, removed, renamed] = own;
        if (removed)
          backend.devices = backend.devices.filter(
            ({ id }) => id !== Number(removed),
          );
        else {
          const { name } = JSON.parse(init.body as string) as Device;
          backend.devices = backend.devices.map((device) =>
            device.id === Number(renamed)
              ? { ...device, name, label: name, nameOwner: name !== "" }
              : device,
          );
        }
        return new Response(null, { status: 204 });
      }
      const freeze =
        /^(PUT|DELETE) devices\/(\d+)\/fr(?:eeze|ozen\/(.+))$/.exec(call);
      if (freeze) {
        if (backend.refusal)
          return Response.json({ error: backend.refusal }, { status: 409 });
        const [, method, id, domain] = freeze;
        const others = backend.frozen.filter((each) => each !== domain);
        if (domain)
          backend.frozen =
            method === "PUT" ? [...others, domain].sort() : others;
        const frozenAt =
          domain || method === "PUT"
            ? new Date(2026, 11, 3, 9).toISOString()
            : undefined;
        backend.devices = backend.devices.map((device) =>
          device.id === Number(id)
            ? { ...device, frozenAt, frozenDomains: backend.frozen.length }
            : device,
        );
        return new Response(null, { status: 204 });
      }
      const ban = /^(PUT|DELETE) devices\/(\d+)\/ban$/.exec(call);
      if (ban) {
        if (backend.refusal)
          return Response.json({ error: backend.refusal }, { status: 409 });
        const bannedAt =
          ban[1] === "PUT" ? new Date(2026, 11, 3, 9).toISOString() : undefined;
        backend.devices = backend.devices.map((device) =>
          device.id === Number(ban[2]) ? { ...device, bannedAt } : device,
        );
        return new Response(null, { status: 204 });
      }
      const same =
        /^(?:POST devices\/(\d+)\/merge|DELETE devices\/(\d+)\/same-as)$/.exec(
          call,
        );
      if (same) {
        if (backend.refusal)
          return Response.json({ error: backend.refusal }, { status: 404 });
        const [, merged, declined] = same;
        backend.devices = merged
          ? backend.devices.filter(({ id }) => id !== Number(merged))
          : backend.devices.map((device) =>
              device.id === Number(declined)
                ? { ...device, sameAs: null }
                : device,
            );
        return new Response(null, { status: 204 });
      }
      const of = /^PUT devices\/(\d+)\/policy$/.exec(call)?.[1];
      if (of) {
        await backend.gate;
        if (backend.policyFails)
          return Response.json({ error: "no such profile" }, { status: 400 });
        const { policy } = JSON.parse(init.body as string) as Device;
        backend.devices = backend.devices.map((device) =>
          device.id === Number(of) ? { ...device, policy } : device,
        );
        return new Response(null, { status: 204 });
      }
      if (backend.muteFails)
        return Response.json({ error: "no such device" }, { status: 404 });
      const { hours } = JSON.parse(init.body as string) as { hours: number };
      backend.devices = backend.devices.map((device) => ({
        ...device,
        mutedUntil: hours
          ? new Date(Date.now() + hours * 3_600_000).toISOString()
          : null,
      }));
      return new Response(null, { status: 204 });
    }),
  );
  return backend;
}

afterEach(() => {
  vi.unstubAllGlobals();
  window.history.replaceState(null, "", "/");
});

/** The devices' names as listed, top down. */
const listed = () =>
  screen
    .getAllByRole("button", { expanded: false })
    .map((button) => within(button).getByTitle(/./).textContent);
const head = (name: string) => screen.getByRole("columnheader", { name });
const sortByHead = (name: string) =>
  fireEvent.click(within(head(name)).getByRole("button"));

/** The comboboxes but for the one of the order. */
const otherChoices = () =>
  screen
    .getAllByRole("combobox")
    .filter((choice) => choice.getAttribute("aria-label") !== "Sort by");

const seenAt = (minute: number) =>
  new Date(2026, 11, 2, 9, minute).toISOString();

/** Every column orders these differently. */
const mixed = () => [
  device({
    id: 1,
    name: "cam 10",
    lastSeen: seenAt(2),
    queries: 30,
    blocked: 4,
    openSignals: 1,
  }),
  device({
    id: 2,
    name: "Cam 9",
    lastSeen: seenAt(3),
    queries: 10,
    blocked: 1,
    openIncidents: 1,
  }),
  device({
    id: 3,
    name: "",
    addresses: ["10.0.0.7"],
    lastSeen: seenAt(1),
    queries: 20,
    blocked: 3,
  }),
];

async function showMixed(search = "") {
  window.history.replaceState(null, "", `/devices${search}`);
  stubBackend(mixed());
  render(<Devices />);
  await screen.findByText("3 devices");
}

test("starts with the last lookup on top", async () => {
  await showMixed();
  expect(listed()).toEqual(["Cam 9", "cam 10", "10.0.0.7"]);
  expect(head("Last lookup")).toHaveAttribute("aria-sort", "descending");
  expect(window.location.search).toBe("");
});

test.each([
  ["Device", "device", "asc", ["10.0.0.7", "Cam 9", "cam 10"]],
  ["Queries", "queries", "desc", ["cam 10", "10.0.0.7", "Cam 9"]],
  ["Blocked", "blocked", "desc", ["10.0.0.7", "cam 10", "Cam 9"]],
  ["Behaviour", "behaviour", "desc", ["Cam 9", "cam 10", "10.0.0.7"]],
])(
  "the head %s sorts, a second click turns it",
  async (label, key, first, names) => {
    await showMixed();
    sortByHead(label);
    expect(listed()).toEqual(names);
    expect(head(label)).toHaveAttribute("aria-sort", `${first}ending`);
    expect(head("Last lookup")).not.toHaveAttribute("aria-sort");
    expect(window.location.search).toBe(`?sort=${key}`);

    const turned = first === "asc" ? "desc" : "asc";
    sortByHead(label);
    expect(listed()).toEqual([...names].reverse());
    expect(head(label)).toHaveAttribute("aria-sort", `${turned}ending`);
    expect(window.location.search).toBe(`?sort=${key}&dir=${turned}`);
  },
);

test("the head of the standard order turns it and back", async () => {
  await showMixed();
  sortByHead("Last lookup");
  expect(listed()).toEqual(["10.0.0.7", "cam 10", "Cam 9"]);
  expect(head("Last lookup")).toHaveAttribute("aria-sort", "ascending");
  expect(window.location.search).toBe("?dir=asc");
  sortByHead("Last lookup");
  expect(listed()).toEqual(["Cam 9", "cam 10", "10.0.0.7"]);
  expect(window.location.search).toBe("");
});

test("starts with the order in the address", async () => {
  await showMixed("?sort=queries");
  expect(listed()).toEqual(["cam 10", "10.0.0.7", "Cam 9"]);
  expect(head("Queries")).toHaveAttribute("aria-sort", "descending");
});

test("sorts by the choice above the cards too", async () => {
  await showMixed();
  fireEvent.change(screen.getByRole("combobox", { name: "Sort by" }), {
    target: { value: "blocked" },
  });
  expect(listed()).toEqual(["10.0.0.7", "cam 10", "Cam 9"]);
  expect(window.location.search).toBe("?sort=blocked");
  fireEvent.click(screen.getByRole("button", { name: "Descending" }));
  expect(listed()).toEqual(["Cam 9", "cam 10", "10.0.0.7"]);
  expect(screen.getByRole("button", { name: "Ascending" })).toBeVisible();
});

test("behaviour: incidents, then signals, then learning, then watching", async () => {
  const learning = {
    state: "learning",
    activeDays: 2,
    learnedAt: null,
  } as const;
  stubBackend([
    device({ id: 1, name: "watching", lastSeen: seenAt(9) }),
    device({ id: 2, name: "learning", lastSeen: seenAt(1), learning }),
    device({ id: 3, name: "signals", lastSeen: seenAt(1), openSignals: 9 }),
    device({ id: 4, name: "one", lastSeen: seenAt(9), openIncidents: 1 }),
    device({
      id: 5,
      name: "one and signals",
      lastSeen: seenAt(1),
      openIncidents: 1,
      openSignals: 2,
    }),
    device({ id: 6, name: "two", lastSeen: seenAt(1), openIncidents: 2 }),
  ]);
  render(<Devices />);
  await screen.findByText("6 devices");
  sortByHead("Behaviour");
  expect(listed()).toEqual([
    "two",
    "one and signals",
    "one",
    "signals",
    "learning",
    "watching",
  ]);
});

test("equal ones stay by last lookup in both directions", async () => {
  stubBackend([
    device({ id: 1, name: "early", lastSeen: seenAt(1) }),
    device({ id: 2, name: "late, low id", lastSeen: seenAt(2) }),
    device({ id: 3, name: "late, high id", lastSeen: seenAt(2) }),
    device({ id: 4, name: "busy", lastSeen: seenAt(0), queries: 9_000 }),
  ]);
  render(<Devices />);
  await screen.findByText("4 devices");
  const equal = ["late, high id", "late, low id", "early"];
  sortByHead("Queries");
  expect(listed()).toEqual(["busy", ...equal]);
  sortByHead("Queries");
  expect(listed()).toEqual([...equal, "busy"]);
});

test("blocked goes by the share shown, none without a query", async () => {
  stubBackend([
    device({ id: 1, name: "many", queries: 10_000, blocked: 100 }),
    device({ id: 2, name: "half", queries: 10, blocked: 5 }),
    device({
      id: 3,
      name: "silent",
      lastSeen: seenAt(2),
      queries: 0,
      blocked: 0,
    }),
    device({
      id: 4,
      name: "clean",
      lastSeen: seenAt(1),
      queries: 50,
      blocked: 0,
    }),
  ]);
  render(<Devices />);
  await screen.findByText("4 devices");
  sortByHead("Blocked");
  expect(listed()).toEqual(["half", "many", "silent", "clean"]);
  sortByHead("Blocked");
  expect(listed()).toEqual(["silent", "clean", "many", "half"]);
});

test("a click on a head unfolds no device", async () => {
  await showMixed();
  sortByHead("Device");
  expect(
    screen.queryByRole("button", { expanded: true }),
  ).not.toBeInTheDocument();
});

test("lists who is online but does not ask", async () => {
  const backend = stubBackend([device({})]);
  backend.silent = [
    {
      mac: "00:80:77:00:00:02",
      address: "192.168.1.8",
      name: "printer.lan",
      vendor: "Brother",
      randomMac: false,
      askedAt: null,
      lastSeen: new Date().toISOString(),
      expected: false,
    },
    {
      mac: "02:00:00:00:00:01",
      address: "192.168.1.7",
      name: "",
      vendor: "",
      randomMac: true,
      askedAt: new Date(Date.now() - 3 * 86_400_000 - 10_000).toISOString(),
      lastSeen: new Date().toISOString(),
      expected: false,
    },
  ];
  render(<Devices />);
  const section = within(
    await screen.findByRole("region", { name: "Online but not asking" }),
  );
  const [printer, phone] = section.getAllByRole("listitem");
  expect(printer).toHaveTextContent(
    "printer.lanBrother · 192.168.1.8 · 00:80:77:00:00:02Never asked",
  );
  expect(phone).toHaveTextContent(
    "192.168.1.7Private address · 02:00:00:00:00:01Last asked 3 days ago",
  );

  fireEvent.click(
    section.getByRole("button", { name: "That is expected: printer.lan" }),
  );
  const undo = await section.findByRole("button", {
    name: "Not expected: printer.lan",
  });
  backend.refusal = "not found";
  await waitFor(() => expect(undo).toBeEnabled());
  fireEvent.click(undo);
  expect(await section.findByText(/not found/i)).toBeInTheDocument();
  expect(backend.calls).toEqual([
    "PUT silent-devices/00%3A80%3A77%3A00%3A00%3A02/expected",
    "DELETE silent-devices/00%3A80%3A77%3A00%3A00%3A02/expected",
  ]);
});

test("says nothing of silent devices when all ask", async () => {
  stubBackend([device({})]);
  render(<Devices />);
  await screen.findByText("1 device");
  await waitFor(() =>
    expect(fetch).toHaveBeenCalledWith(
      "/api/v1/silent-devices",
      expect.anything(),
    ),
  );
  expect(screen.queryByText("Online but not asking")).not.toBeInTheDocument();
});

test("lists what is known about each device", async () => {
  stubBackend([
    device({ openIncidents: 2 }),
    device({
      id: 2,
      name: "",
      mac: "",
      addresses: ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"],
    }),
  ]);
  render(<Devices />);
  expect(screen.getByText("Loading …")).toBeInTheDocument();
  expect(await screen.findByText("2 devices")).toBeInTheDocument();
  const camera = within(screen.getByRole("row", { name: /^garden-camera/ }));
  expect(camera.getByText("4 minutes ago")).toHaveAttribute("title");
  expect(camera.getByText("3,051")).toBeInTheDocument();
  expect(camera.getByText("7%")).toBeInTheDocument();
  expect(camera.getByRole("link", { name: "2 incidents" })).toHaveAttribute(
    "href",
    "/incidents",
  );
  // The seldom needed only once it is unfolded.
  expect(screen.queryByText("02:00:00:00:00:52")).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /^Rename/ })).toBeNull();
  const details = await unfold("garden-camera");
  expect(details.getByText("02:00:00:00:00:52")).toBeInTheDocument();
  expect(fact(details, "First seen")).toHaveTextContent(/1 Dec/);

  const unnamed = within(screen.getByRole("row", { name: /^10\.0\.0\.1/ }));
  expect(unnamed.getAllByRole("cell")[0]).toHaveTextContent(/^10\.0\.0\.1$/);
  expect(unnamed.getByText("10.0.0.1")).toHaveClass("text-muted");
  const more = await unfold("10.0.0.1");
  expect(fact(more, "MAC address")).toHaveTextContent(/^not visible$/);
  // There can be dozens.
  expect(more.getByText("10.0.0.3")).toBeInTheDocument();
  expect(more.queryByText("10.0.0.4")).not.toBeInTheDocument();
  const toggle = more.getByRole("button", {
    name: "+2 more addresses: 10.0.0.1",
  });
  fireEvent.click(toggle);
  expect(toggle).toHaveAttribute("aria-expanded", "true");
  expect(more.getByText("10.0.0.5")).toBeInTheDocument();
});

test("a row unfolds by its button and by a click anywhere but on a link", async () => {
  stubBackend([
    device({ openIncidents: 1 }),
    device({ id: 2, name: "tablet", addresses: ["192.168.1.2"] }),
  ]);
  render(<Devices />);
  const button = await unfoldButton("garden-camera");
  const details = () => screen.queryAllByText("MAC address");
  fireEvent.click(button);
  expect(details()).toHaveLength(1);
  fireEvent.click(button);
  expect(button).toHaveAttribute("aria-expanded", "false");
  expect(details()).toHaveLength(0);

  fireEvent.click(screen.getByRole("link", { name: "1 incident" }));
  expect(details()).toHaveLength(0);
  const figures = screen.getAllByText("7%");
  figures.forEach((figure) => fireEvent.click(figure));
  expect(details()).toHaveLength(2);

  // Text marked to be copied.
  window.getSelection()!.selectAllChildren(figures[0]);
  fireEvent.click(figures[0]);
  expect(details()).toHaveLength(2);
  window.getSelection()!.removeAllRanges();
  fireEvent.click(figures[0]);
  expect(details()).toHaveLength(1);
});

test("the figure leads to the device's queries, an address to its own", async () => {
  stubBackend([device({ id: 4, addresses: ["fd00::1", "192.168.1.52"] })]);
  render(<Devices />);
  const details = await unfold("garden-camera");
  const target = (link: HTMLElement) => link.getAttribute("href");
  expect(target(screen.getByRole("link", { name: "3,051" }))).toBe(
    "/queries?device=4",
  );
  expect(target(details.getByRole("link", { name: "02:00:00:00:00:52" }))).toBe(
    "/queries?device=4",
  );
  expect(target(details.getByRole("link", { name: "192.168.1.52" }))).toBe(
    "/queries?client=192.168.1.52",
  );
  expect(target(details.getByRole("link", { name: "fd00::1" }))).toBe(
    "/queries?client=fd00%3A%3A1",
  );
});

test("a row stays unfolded when the list is loaded again", async () => {
  const backend = stubBackend([device({})]);
  render(<Devices />);
  const details = await unfold("garden-camera");
  backend.devices[0].queries = 3_052;
  fireEvent.click(details.getByRole("button", { name: /^Mute 24 h/ }));
  expect(await screen.findByText("3,052")).toBeInTheDocument();
  expect(screen.getByText("02:00:00:00:00:52")).toBeInTheDocument();
});

test("says below the name what the device is", async () => {
  const v6 = "fd00::1";
  stubBackend(
    [
      device({
        vendor: "Example Cameras Ltd",
        kind: "camera",
        addresses: ["192.168.1.52", v6],
      }),
      device({ id: 2, name: "phone", vendor: "ignored", randomMac: true }),
      device({ id: 3, name: "plug", addresses: [v6] }),
      device({ id: 4, name: "gadget", vendor: "Samsung", kind: "other" }),
      device({ id: 5, name: "", kind: "tv" }),
      device({ id: 6, name: "", addresses: ["192.168.1.60", v6] }),
    ].map((each) => ({ ...each, lastSeen: seenAt(10 - each.id) })),
  );
  render(<Devices />);
  await screen.findByRole("table");
  expect(
    screen
      .getAllByRole("row")
      .slice(1)
      .map((row) =>
        within(row).getAllByRole("cell")[0].textContent.replace(/\s+/g, " "),
      ),
  ).toEqual([
    "garden-camera Example Cameras Ltd, probably a camera, 192.168.1.52",
    "phone Private address, 192.168.1.52",
    "plug fd00::1",
    "gadget Samsung, 192.168.1.52",
    "Probably a TV 192.168.1.52",
    "192.168.1.60 ",
  ]);
});

test("a phone gets cards: the figures say what they count", async () => {
  stubBackend([device({}), device({ id: 2, name: "tablet", queries: 1 })]);
  render(<Devices />);
  const table = await screen.findByRole("table");
  expect(table).toHaveClass("t", "cards", "devices");
  const units = (name: RegExp) =>
    within(screen.getByRole("row", { name }))
      .getAllByRole("cell")
      .map((td) => td.dataset.unit);
  expect(units(/^garden-camera/)).toEqual([
    undefined,
    undefined,
    "queries,",
    "blocked,",
    undefined,
  ]);
  expect(units(/^tablet/)[2]).toBe("query,");
});

test("shows how far the behaviour of each device is known", async () => {
  const learning = (activeDays: number): Device["learning"] => ({
    state: "learning",
    activeDays,
    learnedAt: null,
  });
  stubBackend([
    device({ name: "new", learning: learning(0) }),
    device({ id: 2, name: "tv", learning: learning(3) }),
    device({ id: 3, name: "nas", learning: learning(8) }),
    device({ id: 4, name: "plug" }),
    device({ id: 5, name: "camera", openSignals: 2 }),
    device({ id: 6, name: "lamp", openSignals: 1, openIncidents: 1 }),
    // Some are raised while it is learning.
    device({ id: 7, name: "phone", openSignals: 1, learning: learning(2) }),
  ]);
  render(<Devices />);
  const row = async (name: RegExp) =>
    within(await screen.findByRole("row", { name }));
  expect((await row(/^new/)).getByText("Learning, day 1 of 7")).toBeVisible();
  const tv = (await row(/^tv/)).getByText("Learning, day 3 of 7");
  expect(tv).toBeVisible();
  expect(
    Array.from(tv.previousElementSibling!.children, (tick) => tick.className),
  ).toEqual(["on", "on", "on", "", "", "", ""]);
  expect((await row(/^nas/)).getByText("Learning, day 7 of 7")).toBeVisible();
  expect((await row(/^plug/)).getByText("Watching")).toBeVisible();
  const signals = (await row(/^camera/)).getByRole("link", {
    name: "2 signals",
  });
  expect(signals).toHaveAttribute("href", "/signals?device=5");
  expect(signals.firstChild).toHaveClass("warn");
  const lamp = await row(/^lamp/);
  expect(lamp.getByText("1 signal")).toBeVisible();
  expect(lamp.getByText("1 incident")).toHaveClass("bad");
  expect((await row(/^phone/)).getByText("1 signal")).toBeVisible();
});

test("mutes for a day and unmutes", async () => {
  const backend = stubBackend([device({})]);
  render(<Devices />);
  await unfold("garden-camera");
  fireEvent.click(await screen.findByRole("button", { name: /^Mute 24 h/ }));
  const unmute = await screen.findByRole("button", { name: /^Unmute/ });
  expect(screen.getByText(/^Muted until/)).toBeInTheDocument();
  // In the row, which says so folded as well.
  expect(screen.getByText("Muted")).toHaveClass("pill");
  fireEvent.click(unmute);
  expect(
    await screen.findByRole("button", { name: /^Mute 24 h/ }),
  ).toBeInTheDocument();
  expect(screen.queryByText("Muted")).not.toBeInTheDocument();
  expect(backend.calls).toEqual([
    'POST devices/1/mute {"hours":24}',
    'POST devices/1/mute {"hours":0}',
  ]);
});

test("a mute that ran out is none, and a failed one says why", async () => {
  const backend = stubBackend([
    device({ mutedUntil: new Date(Date.now() - 60_000).toISOString() }),
  ]);
  backend.muteFails = true;
  render(<Devices />);
  await unfold("garden-camera");
  expect(screen.queryByText("Muted")).not.toBeInTheDocument();
  fireEvent.click(await screen.findByRole("button", { name: /^Mute 24 h/ }));
  expect(await screen.findByRole("alert")).toHaveTextContent("no such device");
});

test("with one profile there is none to choose", async () => {
  stubBackend([device({})]);
  render(<Devices />);
  await unfold("garden-camera");
  expect(otherChoices()).toEqual([]);
  expect(screen.queryByText("Profile")).not.toBeInTheDocument();
});

test("a device's profile is chosen below its row and saved at once", async () => {
  const backend = stubBackend(
    [device({}), device({ id: 2, name: "tablet", policy: 2 })],
    [policy(1, "Default"), policy(2, "Kids")],
  );
  let open!: () => void;
  backend.gate = new Promise((resolve) => (open = resolve));
  render(<Devices />);
  const camera = (await unfold("garden-camera")).getByLabelText(
    "Profile of garden-camera",
  );
  const tablet = (await unfold("tablet")).getByLabelText("Profile of tablet");
  expect(camera).toHaveDisplayValue("Default");
  expect(tablet).toHaveDisplayValue("Kids");

  fireEvent.change(camera, { target: { value: "2" } });
  // The server has not answered yet.
  expect(camera).toHaveDisplayValue("Kids");
  expect(camera).toBeDisabled();
  open();
  await waitFor(() => expect(camera).toBeEnabled());
  expect(camera).toHaveDisplayValue("Kids");
  expect(tablet).toHaveDisplayValue("Kids");
  expect(backend.calls).toEqual(['PUT devices/1/policy {"policy":2}']);
});

test("a refused profile goes back and says why", async () => {
  const backend = stubBackend(
    [device({})],
    [policy(1, "Default"), policy(2, "Kids")],
  );
  backend.policyFails = true;
  render(<Devices />);
  await unfold("garden-camera");
  const choice = await screen.findByRole("combobox", { name: /^Profile of/ });
  fireEvent.change(choice, { target: { value: "2" } });
  expect(await screen.findByRole("alert")).toHaveTextContent("no such profile");
  expect(choice).toHaveDisplayValue("Default");
});

const press = (name: string) =>
  fireEvent.click(screen.getByRole("button", { name }));

test("renames a device, empty for the automatic name", async () => {
  const backend = stubBackend([device({})]);
  render(<Devices />);
  await unfold("garden-camera");
  const field = () => screen.getByLabelText(/^New name/);
  const type = (value: string) =>
    fireEvent.change(field(), { target: { value } });

  // Unchanged: a name that was looked up stays one.
  press("Rename garden-camera");
  expect(field()).toHaveValue("garden-camera");
  expect(field()).toHaveFocus();
  expect(screen.queryByText(/about 2 minutes/)).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  type(" garden-camera ");
  expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  press("Cancel");
  expect(screen.queryByLabelText(/^New name/)).not.toBeInTheDocument();
  expect(
    screen.getByRole("button", { name: "Rename garden-camera" }),
  ).toHaveFocus();
  press("Rename garden-camera");
  type("Never sent");
  press("Cancel");
  expect(screen.queryByLabelText(/^New name/)).not.toBeInTheDocument();
  expect(backend.calls).toEqual([]);

  press("Rename garden-camera");
  type(" Terrace ");
  backend.refusal = "the name is longer than 80 characters";
  press("Save");
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "the name is longer than 80 characters",
  );
  expect(field()).toHaveValue(" Terrace ");
  backend.refusal = "";
  press("Save");
  await screen.findByRole("button", { name: "Rename Terrace" });
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();

  press("Rename Terrace");
  expect(screen.getByText(/about 2 minutes/)).toBeInTheDocument();
  type("");
  press("Save");
  await screen.findByRole("button", { name: "Rename 192.168.1.52" });
  expect(backend.calls).toEqual([
    'PUT devices/1/name {"name":"Terrace"}',
    'PUT devices/1/name {"name":"Terrace"}',
    'PUT devices/1/name {"name":""}',
  ]);
});

test("what tells two of one name apart is no part of the name", async () => {
  stubBackend([
    device({ label: "watch · 00:52", name: "watch" }),
    device({ id: 2, label: "watch · 00:53", name: "watch" }),
  ]);
  render(<Devices />);
  await unfold("watch · 00:53");
  press("Rename watch · 00:53");
  expect(screen.getByLabelText(/^New name/)).toHaveValue("watch");
});

test("a renamed device still shows its automatic name", async () => {
  stubBackend([
    device({ name: "Terrace", nameOwner: true, autoName: "cam-7.lan" }),
    device({ id: 2, name: "nas.lan", nameOwner: true, autoName: "nas.lan" }),
  ]);
  render(<Devices />);
  expect(await unfoldButton("Terrace")).toHaveTextContent(
    "Terrace cam-7.lan, 192.168.1.52",
  );
  // The same one is not said twice.
  expect(await unfoldButton("nas.lan")).toHaveTextContent(
    /^nas\.lan 192\.168\.1\.52$/,
  );
  await unfold("Terrace");
  press("Rename Terrace");
  expect(
    screen.getByText("The automatic name is cam-7.lan."),
  ).toBeInTheDocument();
});

test("removes a device after asking, and says that its incidents and signals went", async () => {
  const backend = stubBackend([device({}), device({ id: 2, name: "tablet" })]);
  const incidents = vi.fn();
  const signals = vi.fn();
  function Counts() {
    useIncidentsChanged(incidents);
    useSignalsChanged(signals);
    return null;
  }
  render(
    <>
      <Counts />
      <Devices />
    </>,
  );
  await unfold("garden-camera");
  press("Remove garden-camera");
  expect(screen.getByText(/^Remove this device\?/)).toHaveTextContent(
    "the query log stays",
  );
  press("No");
  expect(screen.queryByText(/^Remove this device\?/)).not.toBeInTheDocument();
  expect(backend.calls).toEqual([]);

  backend.refusal = "no such device";
  press("Remove garden-camera");
  press("Yes");
  expect(await screen.findByRole("alert")).toHaveTextContent("no such device");
  expect(incidents).not.toHaveBeenCalled();
  expect(signals).not.toHaveBeenCalled();

  backend.refusal = "";
  press("Yes");
  expect(await screen.findByText("1 device")).toBeInTheDocument();
  expect(screen.queryByText("garden-camera")).not.toBeInTheDocument();
  expect(screen.getByText("tablet")).toBeInTheDocument();
  expect(incidents).toHaveBeenCalledOnce();
  expect(signals).toHaveBeenCalledOnce();
  expect(backend.calls).toEqual(["DELETE devices/1", "DELETE devices/1"]);
});

const daysAgo = (days: number) =>
  new Date(Date.now() - days * 86_400_000 - 60_000).toISOString();

const suggestion = (name = "old phone") =>
  device({
    id: 2,
    name: "phone",
    addresses: ["192.168.1.60"],
    sameAs: { id: 3, name, lastSeen: daysAgo(3), why: "name" },
  });

test("a device that looks like another one is merged into it", async () => {
  const backend = stubBackend([suggestion(), device({})]);
  const incidents = vi.fn();
  const signals = vi.fn();
  function Counts() {
    useIncidentsChanged(incidents);
    useSignalsChanged(signals);
    return null;
  }
  render(
    <>
      <Counts />
      <Devices />
    </>,
  );
  // Folded, the row says it too.
  expect(
    await screen.findByText("192.168.1.60, looks like old phone"),
  ).toBeVisible();
  await unfold("phone");
  expect(screen.getByText("This is probably old phone")).toBeVisible();
  const text =
    "Both report the same name. Merge them unless you own two of these. old phone's profile then counts for both. This cannot be undone.";
  expect(screen.getByText(text)).toBeVisible();

  backend.refusal = "no such device";
  press("Yes, merge phone into old phone");
  expect(await screen.findByRole("alert")).toHaveTextContent("no such device");
  expect(screen.getByText(text)).toBeVisible();
  expect(incidents).not.toHaveBeenCalled();

  backend.refusal = "";
  press("Yes, merge phone into old phone");
  expect(await screen.findByText("1 device")).toBeInTheDocument();
  expect(screen.queryByText(text)).not.toBeInTheDocument();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  expect(incidents).toHaveBeenCalledOnce();
  expect(signals).toHaveBeenCalledOnce();
  expect(backend.calls).toEqual([
    'POST devices/2/merge {"into":3}',
    'POST devices/2/merge {"into":3}',
  ]);
});

test("a suggested device is declined", async () => {
  const backend = stubBackend([suggestion()]);
  render(<Devices />);
  await unfold("phone");
  press("No, different device: phone is not old phone");
  await waitFor(() =>
    expect(screen.queryByText(/^This is probably/)).not.toBeInTheDocument(),
  );
  expect(screen.getByRole("button", { name: "Rename phone" })).toHaveFocus();
  expect(backend.calls).toEqual(["DELETE devices/2/same-as"]);
});

test("a suggested device without a name goes by its address, if it is listed", async () => {
  const backend = stubBackend([suggestion("")]);
  const { unmount } = render(<Devices />);
  await unfold("phone");
  expect(
    await screen.findByText("This is probably Unnamed device"),
  ).toBeInTheDocument();
  unmount();
  backend.devices.push(device({ id: 3, name: "" }));
  render(<Devices />);
  await unfold("phone");
  expect(
    await screen.findByText("This is probably 192.168.1.52"),
  ).toBeInTheDocument();
});

test("merges two devices by hand, after asking", async () => {
  const backend = stubBackend([
    device({}),
    device({ id: 2, name: "tablet", label: "tablet · 00:02" }),
    device({ id: 3, name: "tablet", label: "tablet · 00:03" }),
    device({ id: 4, name: "", addresses: ["192.168.1.4"] }),
  ]);
  // Neither is in the list: seen too long ago, restored from a backup.
  backend.unlisted = [
    {
      id: 5,
      name: "old phone",
      address: "192.168.1.5",
      lastSeen: daysAgo(21),
      frozen: false,
      banned: false,
    },
    {
      id: 6,
      name: "",
      address: "",
      lastSeen: "1970-01-01T00:00:00Z",
      frozen: false,
      banned: false,
    },
  ];
  let answer!: () => void;
  backend.targetsGate = new Promise((resolve) => (answer = resolve));
  render(<Devices />);
  await unfold("garden-camera");
  const open = "Same device as…: garden-camera";
  const select = () =>
    screen.getByLabelText("garden-camera is the same device as");
  const choose = (value: string) =>
    fireEvent.change(select(), { target: { value } });
  const loaded = () =>
    screen.findByLabelText("garden-camera is the same device as");

  press(open);
  expect(screen.getByText("Loading …")).toBeVisible();
  expect(otherChoices()).toEqual([]);
  answer();
  expect(await loaded()).toHaveFocus();
  expect(screen.queryByText("Loading …")).not.toBeInTheDocument();
  expect(
    within(select())
      .getAllByRole("option")
      .map((option) => option.textContent),
  ).toEqual([
    "Choose a device",
    "tablet · 00:02, last seen 4 minutes ago",
    "tablet · 00:03, last seen 4 minutes ago",
    "192.168.1.4, last seen 4 minutes ago",
    "old phone, last seen 21 days ago",
    "Unnamed device, not seen yet",
  ]);
  expect(screen.queryByText(/cannot be undone/)).not.toBeInTheDocument();
  choose("3");
  expect(screen.getByText(/cannot be undone/)).toHaveTextContent(
    /^Merge garden-camera into tablet · 00:03\? tablet · 00:03 keeps its name and profile\. This cannot be undone\.$/,
  );
  press("Cancel");
  expect(screen.queryByText(/cannot be undone/)).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: open })).toHaveFocus();
  expect(backend.calls).toEqual([]);

  press(open);
  await loaded();
  choose("5");
  backend.refusal = "no such device";
  press("Merge garden-camera into old phone");
  expect(await screen.findByRole("alert")).toHaveTextContent("no such device");
  backend.refusal = "";
  press("Merge garden-camera into old phone");
  expect(await screen.findByText("3 devices")).toBeInTheDocument();
  expect(screen.queryByText("garden-camera")).not.toBeInTheDocument();
  expect(backend.calls).toEqual([
    'POST devices/1/merge {"into":5}',
    'POST devices/1/merge {"into":5}',
  ]);
});

test("says why there is nothing to merge with when the devices do not load", async () => {
  const backend = stubBackend([device({}), device({ id: 2, name: "tablet" })]);
  backend.targetsFail = true;
  render(<Devices />);
  await unfold("garden-camera");
  press("Same device as…: garden-camera");
  expect(await screen.findByRole("alert")).toHaveTextContent("internal error");
  expect(screen.queryByText("Loading …")).not.toBeInTheDocument();
  expect(otherChoices()).toEqual([]);
  press("Cancel");
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

test("says so when the name given by the owner replaces one that was looked up", async () => {
  const backend = stubBackend([
    device({ nameOwner: true }),
    device({ id: 2, name: "tablet" }),
    device({ id: 3, name: "nas", nameOwner: true }),
  ]);
  backend.unlisted = [
    {
      id: 4,
      name: "old phone",
      address: "",
      lastSeen: daysAgo(21),
      frozen: false,
      banned: false,
    },
  ];
  render(<Devices />);
  await unfold("garden-camera");
  press("Same device as…: garden-camera");
  const select = await screen.findByLabelText(/is the same device as$/);
  fireEvent.change(select, { target: { value: "2" } });
  expect(screen.getByText(/cannot be undone/)).toHaveTextContent(
    "tablet keeps its profile and takes the name garden-camera.",
  );
  fireEvent.change(select, { target: { value: "3" } });
  expect(screen.getByText(/cannot be undone/)).toHaveTextContent(
    "nas keeps its name and profile.",
  );
  // Who gave it its name is not known here.
  fireEvent.change(select, { target: { value: "4" } });
  expect(screen.getByText(/cannot be undone/)).toHaveTextContent(
    "old phone keeps its profile, and its name if you gave it one. Otherwise it takes the name garden-camera.",
  );
});

test("a single device has none to be merged with", async () => {
  stubBackend([device({})]);
  render(<Devices />);
  await unfold("garden-camera");
  press("Same device as…: garden-camera");
  expect(await screen.findByText("There is no other device.")).toBeVisible();
  expect(otherChoices()).toEqual([]);
});

test("unfolds the earlier MACs, and says which one was recognised by its name", async () => {
  const never = "1970-01-01T00:00:00Z";
  const year = new Date().getFullYear();
  const seen = new Date(year, 1, 21, 12).toISOString();
  const mac = (
    end: string,
    joined: Device["macs"][number]["joined"],
    at = seen,
  ) => ({
    mac: `02:00:00:00:00:${end}`,
    firstSeen: at,
    lastSeen: at,
    joined,
  });
  stubBackend([
    device({ macs: [mac("52", "name"), mac("51", "seen")] }),
    device({
      id: 2,
      name: "tablet",
      macs: [mac("52", "seen"), mac("61", "name"), mac("62", "seen", never)],
    }),
    device({ id: 3, name: "plug", macs: [mac("52", "owner")] }),
  ]);
  render(<Devices />);
  const cell = async (name: string) =>
    within(fact(await unfold(name), "MAC address"));
  const camera = await cell("garden-camera");
  expect(camera.getByText("Recognised by its name on 21 Feb")).toBeVisible();
  expect(camera.queryByText("02:00:00:00:00:51")).not.toBeInTheDocument();
  const toggle = camera.getByRole("button", {
    name: "+1 earlier: garden-camera",
  });
  expect(toggle).toHaveAttribute("aria-expanded", "false");
  fireEvent.click(toggle);
  expect(toggle).toHaveAttribute("aria-expanded", "true");
  expect(camera.getByText("02:00:00:00:00:51")).toHaveClass("mono");
  expect(camera.getByText("last seen 21 Feb")).toBeVisible();
  fireEvent.click(toggle);
  expect(camera.queryByText("02:00:00:00:00:51")).not.toBeInTheDocument();

  const tablet = await cell("tablet");
  expect(tablet.queryByText(/^Recognised/)).not.toBeInTheDocument();
  fireEvent.click(tablet.getByRole("button", { name: /^\+2 earlier/ }));
  expect(
    tablet.getAllByRole("listitem").map((item) => item.textContent),
  ).toEqual([
    "02:00:00:00:00:61last seen 21 Feb",
    "02:00:00:00:00:62not seen yet",
  ]);

  const plug = await cell("plug");
  expect(plug.queryByText(/^Recognised/)).not.toBeInTheDocument();
  expect(plug.queryByRole("button")).not.toBeInTheDocument();
});

test("a restored device that has not asked yet has no dates", async () => {
  const never = new Date(0).toISOString();
  stubBackend([device({ firstSeen: never, lastSeen: never })]);
  render(<Devices />);
  const details = await unfold("garden-camera");
  const [last, ...others] = screen.getAllByText("not seen yet");
  expect(last).not.toHaveAttribute("title");
  expect(others).toHaveLength(1);
  expect(others[0]).toBe(fact(details, "First seen"));
  expect(screen.queryByText(/1970/)).not.toBeInTheDocument();
});

const freezeOf = async (name: string) =>
  within((await unfold(name)).getByRole("group", { name: `Freeze: ${name}` }));

test("says why a device cannot be frozen, and where a frozen one is not held to it", async () => {
  stubBackend([
    device({ id: 1, name: "tv", freeze: "learning" }),
    device({ id: 2, name: "nas", freeze: "mac" }),
    device({
      id: 3,
      name: "plug",
      freeze: "mac",
      frozenAt: new Date().toISOString(),
      frozenDomains: 2,
    }),
    device({ id: 4 }),
  ]);
  render(<Devices />);
  const tv = await freezeOf("tv");
  expect(tv.queryByRole("button")).not.toBeInTheDocument();
  expect(
    tv.getByText("Possible after the 7 days of learning."),
  ).toBeInTheDocument();
  const nas = await freezeOf("nas");
  expect(nas.queryByRole("button")).not.toBeInTheDocument();
  expect(
    nas.getByText("Not possible: its MAC address is not visible here."),
  ).toBeInTheDocument();
  const plug = await freezeOf("plug");
  expect(
    plug.getByText(
      "Frozen, not enforced here: its MAC address is not visible.",
    ),
  ).toBeInTheDocument();
  expect(plug.getByRole("button", { name: "Unfreeze" })).toBeEnabled();
  // In the row, which says so folded as well.
  expect(screen.getByText("Frozen, not enforced")).toHaveClass("pill", "warn");
  expect(screen.queryByText("Frozen")).not.toBeInTheDocument();
  const camera = await freezeOf("garden-camera");
  expect(camera.getByRole("button", { name: "Freeze" })).toBeEnabled();
});

test("freezes a device after asking, changes its domains and unfreezes it", async () => {
  const backend = stubBackend([device({})]);
  render(<Devices />);
  const camera = await freezeOf("garden-camera");
  const click = (name: string) =>
    fireEvent.click(camera.getByRole("button", { name }));
  const domains = async (...want: string[]) => {
    await waitFor(() =>
      expect(
        screen
          .queryAllByRole("listitem")
          .map((item) => item.firstElementChild?.textContent),
      ).toEqual(want),
    );
    expect(
      await camera.findByRole("button", {
        name: `${want.length} ${want.length === 1 ? "domain" : "domains"}`,
      }),
    ).toHaveAttribute("aria-expanded", "true");
  };

  click("Freeze");
  expect(
    camera.getByText(
      "Freeze garden-camera? The domains it has used so far and everything below them stay reachable, everything else is refused.",
    ),
  ).toBeVisible();
  click("No");
  expect(backend.calls).toEqual([]);
  click("Freeze");
  backend.refusal = "its MAC address is not visible here";
  click("Yes");
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "its MAC address is not visible here",
  );
  backend.refusal = "";
  click("Yes");
  expect(await camera.findByText(/^Frozen since 3 Dec/)).toBeVisible();
  expect(screen.getByText("Frozen")).toHaveClass("pill");
  expect(screen.getByRole("group", { name: /^Freeze/ })).toHaveFocus();

  expect(screen.queryByRole("textbox")).not.toBeInTheDocument();
  click("1 domain");
  await domains("known.example");
  const field = screen.getByRole("textbox", { name: "Domain to allow" });
  expect(
    document.getElementById(
      camera
        .getByRole("button", { name: "1 domain" })
        .getAttribute("aria-controls")!,
    ),
  ).toContainElement(field);
  press("Add"); // nothing in it
  fireEvent.change(field, { target: { value: " new.example " } });
  backend.refusal = "no domain";
  press("Add");
  expect(await screen.findByRole("alert")).toHaveTextContent("no domain");
  expect(field).toHaveValue(" new.example ");
  backend.refusal = "";
  press("Add");
  await domains("known.example", "new.example");
  expect(field).toHaveValue("");
  press("Remove known.example");
  press("No");
  expect(
    screen.getByRole("button", { name: "Remove known.example" }),
  ).toHaveFocus();
  press("Remove known.example");
  press("Yes");
  await domains("new.example");

  click("Unfreeze");
  click("Yes");
  expect(await camera.findByRole("button", { name: "Freeze" })).toBeEnabled();
  expect(screen.queryByRole("textbox")).not.toBeInTheDocument();
  click("Freeze");
  click("Yes");
  expect(
    await camera.findByRole("button", { name: "1 domain" }),
  ).toHaveAttribute("aria-expanded", "false");
  expect(backend.calls).toEqual([
    "PUT devices/1/freeze",
    "PUT devices/1/freeze",
    "PUT devices/1/frozen/new.example",
    "PUT devices/1/frozen/new.example",
    "DELETE devices/1/frozen/known.example",
    "DELETE devices/1/freeze",
    "PUT devices/1/freeze",
  ]);
});

test("a merge says which frozen profile stays", async () => {
  const frozenAt = new Date().toISOString();
  const backend = stubBackend([
    device({ id: 1, name: "tv" }),
    device({
      id: 2,
      name: "nas",
      frozenAt,
      sameAs: { id: 1, name: "tv", lastSeen: daysAgo(3), why: "" },
    }),
  ]);
  backend.unlisted = [
    {
      id: 3,
      name: "plug",
      address: "",
      lastSeen: daysAgo(21),
      frozen: true,
      banned: false,
    },
  ];
  render(<Devices />);
  await unfold("tv");
  await unfold("nas");
  expect(await screen.findByText(/^Merge them if/)).toHaveTextContent(
    "Merge them if they are the same device. tv's profile then counts for both. tv is not frozen and stays so; nas's frozen profile is dropped. This cannot be undone.",
  );
  const asked = async (name: string, into: string) => {
    press(`Same device as…: ${name}`);
    fireEvent.change(await screen.findByLabelText(/is the same device as$/), {
      target: { value: into },
    });
    const text = screen.getByText(/^Merge .+\? .+ undone/).textContent;
    press("Cancel");
    return text;
  };
  expect(await asked("nas", "1")).toBe(
    "Merge nas into tv? tv keeps its name and profile. tv is not frozen and stays so; nas's frozen profile is dropped. This cannot be undone.",
  );
  expect(await asked("nas", "3")).toBe(
    "Merge nas into plug? plug keeps its name and profile. plug keeps its own frozen profile; nas's is dropped. This cannot be undone.",
  );
  expect(await asked("tv", "3")).toBe(
    "Merge tv into plug? plug keeps its name and profile. plug keeps its own frozen profile, which then counts for tv too. This cannot be undone.",
  );
});

const banOf = async (name: string) =>
  within((await unfold(name)).getByRole("group", { name: `Ban: ${name}` }));

test("says where a device cannot be banned, and where a ban is not enforced", async () => {
  stubBackend([
    device({ id: 1, name: "nas", macVisible: false }),
    device({
      id: 2,
      name: "plug",
      macVisible: false,
      bannedAt: new Date().toISOString(),
    }),
  ]);
  render(<Devices />);
  const nas = await banOf("nas");
  expect(nas.queryByRole("button")).not.toBeInTheDocument();
  expect(
    nas.getByText("Not possible: its MAC address is not visible here."),
  ).toBeInTheDocument();
  const plug = await banOf("plug");
  expect(plug.getByRole("button", { name: "Unban" })).toBeEnabled();
  expect(screen.getByText("Banned, not enforced")).toHaveClass("pill", "warn");
});

test("names the addresses a ban and a freeze miss", async () => {
  const held = { bannedAt: new Date().toISOString() };
  stubBackend([
    device({
      ...held,
      name: "tablet",
      frozenAt: held.bannedAt,
      unenforced: ["fd00:1::3"],
    }),
  ]);
  render(<Devices />);
  const missed =
    /, but not for fd00:1::3: the router does not know its MAC address\.$/;
  expect((await banOf("tablet")).getByText(missed)).toBeInTheDocument();
  expect(screen.getAllByText(missed)).toHaveLength(2);
  for (const pill of ["Banned, not everywhere", "Frozen, not everywhere"])
    expect(screen.getByText(pill)).toHaveClass("pill", "warn");
});

test("bans a device after asking, also while it is learning, and lifts the ban", async () => {
  const backend = stubBackend([device({ freeze: "learning" })]);
  render(<Devices />);
  const camera = await banOf("garden-camera");
  const click = (name: string) =>
    fireEvent.click(camera.getByRole("button", { name }));
  click("Ban");
  expect(
    camera.getByText(
      "Ban garden-camera? Every DNS lookup is refused, also while blocking is paused. Connections that need no DNS go on.",
    ),
  ).toBeVisible();
  click("No");
  expect(backend.calls).toEqual([]);
  click("Ban");
  backend.refusal = "its MAC address is not visible here";
  click("Yes");
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "its MAC address is not visible here",
  );
  backend.refusal = "";
  click("Yes");
  expect(await camera.findByText(/^Banned since 3 Dec/)).toBeVisible();
  expect(screen.getByText("Banned")).toHaveClass("pill");
  expect(screen.getByRole("group", { name: /^Ban/ })).toHaveFocus();
  click("Unban");
  click("Yes");
  expect(await camera.findByRole("button", { name: "Ban" })).toBeEnabled();
  expect(screen.queryByText("Banned")).not.toBeInTheDocument();
  expect(backend.calls).toEqual([
    "PUT devices/1/ban",
    "PUT devices/1/ban",
    "DELETE devices/1/ban",
  ]);
});

test("a merge says whose ban stays", async () => {
  const bannedAt = new Date().toISOString();
  stubBackend([
    device({ id: 1, name: "old", bannedAt }),
    device({
      id: 2,
      name: "new",
      sameAs: { id: 1, name: "old", lastSeen: daysAgo(3), why: "" },
    }),
    device({
      id: 3,
      name: "gone",
      bannedAt,
      sameAs: { id: 4, name: "free", lastSeen: daysAgo(3), why: "" },
    }),
    device({ id: 4, name: "free" }),
  ]);
  render(<Devices />);
  await unfold("new");
  await unfold("gone");
  expect(await screen.findByText(/old stays banned/)).toHaveTextContent(
    "old stays banned, which then counts for new too.",
  );
  expect(screen.getByText(/free is not banned/)).toHaveTextContent(
    "free is not banned and stays so; the ban of gone ends.",
  );
});

test("a merge does not promise a ban or freeze where no MAC address is known", async () => {
  const now = new Date().toISOString();
  stubBackend([
    device({
      id: 1,
      name: "tv",
      bannedAt: now,
      frozenAt: now,
      mutedUntil: new Date(Date.now() + 3_600_000).toISOString(),
    }),
    device({
      id: 2,
      name: "",
      mac: "",
      addresses: ["fd00:1::3"],
      sameAs: { id: 1, name: "tv", lastSeen: daysAgo(0), why: "address" },
    }),
  ]);
  render(<Devices />);
  await unfold("fd00:1::3");
  expect(
    await screen.findByText(/^tv says it also uses an address/),
  ).toHaveTextContent(
    "tv says it also uses an address of this device. Merge them unless you know this to be another device. tv's profile then counts for both. tv stays banned, but that does not reach fd00:1::3: the router does not know its MAC address. tv keeps its own frozen profile, but that does not reach fd00:1::3: the router does not know its MAC address. Both are muted then. This cannot be undone.",
  );
});

test("identifies a device on a click, and shows what it says", async () => {
  const backend = stubBackend([device({})]);
  let answer = () => {};
  backend.gate = new Promise((resolve) => (answer = resolve));
  backend.identified = {
    claims: [
      { source: "bonjour", name: "Kitchen", maker: "", model: "Speaker5,1" },
      { source: "upnp", name: "", maker: "Maker", model: "X 55" },
    ],
    services: ["_airplay._tcp", "_raop._tcp"],
    ports: [
      { port: 80, service: "Web page" },
      { port: 7000, service: "AirPlay" },
    ],
    mac: "00:00:0c:01:02:03",
    vendor: "Cisco Systems, Inc",
    hints: [
      { name: "time.android.com", hint: "Android" },
      { name: "connectivitycheck.android.com", hint: "Android" },
    ],
    domains: ["often.example", "rare.example"],
  };
  render(<Devices />);
  const detail = await unfold("garden-camera");
  expect(backend.calls).toEqual([]); // the page never asks by itself

  press("Identify garden-camera");
  const button = screen.getByRole("button", { name: "Identify garden-camera" });
  expect(button).toBeDisabled();
  expect(button).toHaveTextContent("Asking the device …");
  answer();
  expect(await detail.findByText("Bonjour")).toBeInTheDocument();
  expect(button).toBeEnabled();
  expect(fact(detail, "Bonjour")).toHaveTextContent("Kitchen, Speaker5,1");
  expect(fact(detail, "UPnP")).toHaveTextContent("Maker, X 55");
  expect(fact(detail, "Reported MAC")).toHaveTextContent(
    "00:00:0c:01:02:03Cisco Systems, Inc",
  );
  expect(fact(detail, "Looks like")).toHaveTextContent(
    "AndroidIt asked for time.android.com, connectivitycheck.android.com",
  );
  expect(fact(detail, "Asks most for")).toHaveTextContent(
    "often.example, rare.example",
  );
  expect(fact(detail, "Open ports")).toHaveTextContent(
    "80 (Web page), 7000 (AirPlay)",
  );
  expect(fact(detail, "Services")).toHaveTextContent(
    "_airplay._tcp, _raop._tcp",
  );
  expect(detail.getByText(/what the device says of itself/)).toBeVisible();
  expect(backend.calls).toEqual(["POST devices/1/identify"]);
});

test("a device without a name is headed with what it probably is", async () => {
  const unnamed = { name: "", label: "" };
  const guess = (label: string, kind: string): Device["guess"] => ({
    label,
    kind,
    source: "upnp",
  });
  stubBackend([
    device({ ...unnamed, guess: guess("Acme X1", "tv") }),
    device({
      ...unnamed,
      id: 2,
      addresses: ["192.168.1.2"],
      guess: guess("", "phone"),
    }),
    device({ ...unnamed, id: 3, addresses: ["192.168.1.3"], kind: "printer" }),
    device({ id: 4, name: "deco.home", guess: guess("Acme Mesh", "network") }),
    device({
      id: 5,
      name: "Den",
      nameOwner: true,
      guess: guess("Acme Z", "tv"),
    }),
  ]);
  render(<Devices />);
  const row = async (name: string) =>
    (await unfoldButton(name)).closest("tr")!.cells[0]!.textContent;
  expect(await row("Probably Acme X1")).toBe("Probably Acme X1  192.168.1.52");
  expect(await row("Probably a phone")).toContain("192.168.1.2");
  expect(await row("Probably a printer")).toContain("192.168.1.3");
  expect(await row("deco.home")).toContain("probably Acme Mesh, 192.168.1.52");
  expect(await row("Den")).not.toContain("Acme");

  // Two can have the same guess: what is done to one goes by its address.
  await unfold("Probably Acme X1");
  expect(
    screen.getByRole("button", { name: "Rename 192.168.1.52" }),
  ).toBeVisible();

  searchFor("tv");
  expect(screen.getByText("Probably Acme X1")).toBeVisible();
  expect(screen.getByText("Den")).not.toBeVisible();
});

test("shows what was found about a device earlier without a click", async () => {
  const backend = stubBackend([device({})]);
  backend.earlier = {
    askedAt: new Date(Date.now() - 3 * 3_600_000 - 10_000).toISOString(),
    answered: true,
    guess: { label: "Acme X1", kind: "tv", source: "dhcp" },
    dhcp: { hostname: "den", vendorClass: "acme-dhcp", params: "1,3" },
    claims: [{ source: "snmp", name: "", maker: "", model: "Acme X1" }],
  };
  render(<Devices />);
  const detail = await unfold("garden-camera");
  expect(await detail.findByText("Best guess")).toBeVisible();
  expect(fact(detail, "Best guess")).toHaveTextContent(
    "Acme X1, probably a TVGoing by its request for an address",
  );
  expect(fact(detail, "SNMP")).toHaveTextContent("Acme X1");
  expect(fact(detail, "DHCP")).toHaveTextContent("den, acme-dhcp");
  expect(fact(detail, "Last looked at")).toHaveTextContent("3 hours ago");

  // A click replaces it.
  press("Identify garden-camera");
  expect(await detail.findByText(/^It is there, but/)).toBeVisible();
  expect(detail.queryByText("Best guess")).not.toBeInTheDocument();
  expect(backend.calls).toEqual(["POST devices/1/identify"]);
});

test.each([
  ["is not reachable", { asked: [], answered: false }, /^Not reachable/],
  ["does not answer", { answered: false }, /^No answer/],
  ["says nothing", {}, /^It is there, but/],
])("says so when a device %s", async (_, identified, text) => {
  const backend = stubBackend([device({})]);
  backend.identified = {
    ...identified,
    hints: [{ name: "captive.apple.com", hint: "Apple" }],
  };
  render(<Devices />);
  const detail = await unfold("garden-camera");
  press("Identify garden-camera");
  expect(await detail.findByText(text)).toBeInTheDocument();
  // What its lookups tell holds all the same.
  expect(fact(detail, "Looks like")).toHaveTextContent("Apple");
  expect(detail.queryByText(/says of itself/)).not.toBeInTheDocument();
});

test("a failed identify says why, and the next one goes through", async () => {
  const backend = stubBackend([device({})]);
  backend.refusal = "this device is being asked already";
  render(<Devices />);
  const detail = await unfold("garden-camera");
  press("Identify garden-camera");
  expect(await detail.findByRole("alert")).toHaveTextContent(backend.refusal);
  backend.refusal = "";
  press("Identify garden-camera");
  expect(await detail.findByText(/^It is there, but/)).toBeInTheDocument();
  expect(detail.queryByRole("alert")).not.toBeInTheDocument();
});

const searchField = () =>
  screen.getByRole("searchbox", { name: "Search devices" });
const searchFor = (text: string) =>
  fireEvent.change(searchField(), { target: { value: text } });

const findable = () => [
  device({
    id: 1,
    name: "Anna's phone",
    autoName: "iphone-7.lan",
    nameOwner: true,
    randomMac: true,
    kind: "phone",
    mac: "a6:00:00:00:00:01",
    macs: [
      {
        mac: "a6:00:00:00:00:01",
        firstSeen: seenAt(1),
        lastSeen: seenAt(2),
        joined: "seen",
      },
      {
        mac: "b2:11:22:33:44:55",
        firstSeen: seenAt(0),
        lastSeen: seenAt(1),
        joined: "seen",
      },
    ],
    addresses: ["192.168.1.20", "fd00::1", "fd00::2", "fd00::3"],
    openSignals: 1,
    learning: { state: "learning", activeDays: 2, learnedAt: null },
    mutedUntil: new Date(Date.now() + 3_600_000).toISOString(),
    lastSeen: seenAt(3),
  }),
  device({
    id: 2,
    name: "Living room",
    vendor: "Sony",
    kind: "tv",
    mac: "00:04:1f:00:00:02",
    addresses: ["192.168.1.30"],
    policy: 2,
    frozenAt: seenAt(0),
    frozenDomains: 1,
    openIncidents: 1,
    lastSeen: seenAt(2),
  }),
  device({
    id: 3,
    name: "",
    vendor: "Espressif",
    mac: "24:0a:c4:00:00:03",
    addresses: ["192.168.1.40"],
    sameAs: { id: 2, name: "Living room", lastSeen: seenAt(2), why: "name" },
    bannedAt: seenAt(0),
    learning: { state: "learning", activeDays: 1, learnedAt: null },
    lastSeen: seenAt(1),
  }),
];

const phone = "Anna's phone";
const tv = "Living room";
const chip = "192.168.1.40";

async function showFindable(search = "") {
  window.history.replaceState(null, "", `/devices${search}`);
  stubBackend(findable(), [policy(1, "Default"), policy(2, "Kids")]);
  render(<Devices />);
  await screen.findByText(/3 devices/);
}

test("a device is found by all that is known of it", async () => {
  await showFindable();
  for (const [text, names] of [
    ["ANNA", [phone]],
    ["iphone", [phone]],
    ["private", [phone]],
    ["fd00::3", [phone]],
    ["b21122", [phone]],
    ["muted", [phone]],
    ["signal", [phone]],
    ["signals", [phone]],
    ["sony", [tv]],
    ["living", [tv, chip]],
    ["kids", [tv]],
    ["frozen", [tv]],
    ["incident", [tv]],
    ["banned", [chip]],
    ["learning", [phone, chip]],
    ["1.40", [chip]],
    ["default learning espressif", [chip]],
    ["tv", [tv]],
  ] as const) {
    searchFor(text);
    expect(listed(), text).toEqual(names);
    expect(screen.getByText(`${names.length} of 3 devices`)).toBeVisible();
  }
  // "probably a" stands before every kind.
  searchFor("prob");
  expect(
    screen.getByText("No match among the devices that ask."),
  ).toBeVisible();
  expect(screen.queryByRole("table")).not.toBeInTheDocument();
  searchFor(" ");
  expect(listed()).toEqual([phone, tv, chip]);
  expect(screen.getByText("3 devices")).toBeVisible();
});

test("a device is found by what its row says of a ban and its behaviour", async () => {
  stubBackend([
    device({ id: 1, name: "calm" }),
    device({ id: 2, name: "loose", bannedAt: seenAt(0), macVisible: false }),
    device({ id: 3, name: "busy", openIncidents: 2 }),
  ]);
  render(<Devices />);
  await screen.findByText("3 devices");
  searchFor("not enforced");
  expect(listed()).toEqual(["loose"]);
  searchFor("incidents");
  expect(listed()).toEqual(["busy"]);
  searchFor("watching calm");
  expect(listed()).toEqual(["calm"]);
});

test("a row says what was found when it does not show it", async () => {
  await showFindable();
  const row = () => screen.getAllByRole("row")[1];
  for (const [text, unseen] of [
    ["b2:11", "b2:11:22:33:44:55"],
    ["::3", "fd00::3"],
    ["kids", "profile Kids"],
    ["muted learning", "learning"],
  ] as const) {
    expect(row()).not.toHaveTextContent(unseen);
    searchFor(text);
    expect(row()).toHaveTextContent(unseen);
    searchFor("");
  }
});

test("the search stands in the address beside the order, and follows it", async () => {
  await showFindable("?sort=device&q=living");
  expect(searchField()).toHaveValue("living");
  expect(listed()).toEqual([chip, tv]);
  searchFor("sony ");
  await waitFor(() =>
    expect(window.location.search).toBe("?sort=device&q=sony"),
  );
  expect(searchField()).toHaveValue("sony ");
  // As the menu entry does.
  act(() => navigate("/devices"));
  expect(searchField()).toHaveValue("");
  expect(listed()).toEqual([phone, tv, chip]);
});

test("what is typed below a row outlives a search that leaves it out", async () => {
  await showFindable();
  const detail = await unfold(tv);
  fireEvent.click(detail.getByRole("button", { name: "Rename Living room" }));
  const field = detail.getByRole("textbox", { name: /New name/ });
  fireEvent.change(field, { target: { value: "Den" } });
  searchFor("anna");
  expect(field).not.toBeVisible();
  searchFor("");
  expect(field).toBeVisible();
  expect(field).toHaveValue("Den");
});

test("the search counts for the silent devices too", async () => {
  const printer: SilentDevice = {
    mac: "00:80:77:00:00:02",
    address: "192.168.1.8",
    name: "printer.lan",
    vendor: "Brother",
    randomMac: false,
    askedAt: null,
    lastSeen: seenAt(0),
    expected: false,
  };
  const backend = stubBackend([device({})]);
  backend.silent = [
    printer,
    { ...printer, mac: "02:00:00:00:00:01", name: "switch", vendor: "" },
  ];
  render(<Devices />);
  const section = await screen.findByRole("region", {
    name: "Online but not asking",
  });
  for (const text of ["printer", "brother", "008077", "00:80"]) {
    searchFor(text);
    expect(within(section).getAllByRole("listitem"), text).toHaveLength(1);
  }
  searchFor("garden");
  expect(section).not.toBeInTheDocument();
});

test("many frozen domains can be searched, a few need no field", async () => {
  const backend = stubBackend([
    device({ frozenAt: seenAt(0), frozenDomains: 11 }),
  ]);
  backend.frozen = Array.from({ length: 11 }, (_, i) => `host${i}.example`);
  render(<Devices />);
  const detail = await unfold("garden-camera");
  fireEvent.click(detail.getByRole("button", { name: "11 domains" }));
  const field = await detail.findByRole("searchbox", {
    name: "Search domains",
  });
  const type = (text: string) =>
    fireEvent.change(field, { target: { value: text } });
  type("T1");
  expect(
    detail.getAllByRole("listitem").map((item) => item.textContent),
  ).toEqual(["host1.example×", "host10.example×"]);
  type("none");
  expect(detail.getByText("No domain matches.")).toBeVisible();

  // Down to ten: the field stays while it holds something.
  type("host10");
  fireEvent.click(
    detail.getByRole("button", { name: "Remove host10.example" }),
  );
  fireEvent.click(detail.getByRole("button", { name: "Yes" }));
  expect(await detail.findByText("No domain matches.")).toBeVisible();
  type("");
  expect(field).not.toBeInTheDocument();
  expect(detail.getAllByRole("listitem")).toHaveLength(10);
});

test("no devices yet", async () => {
  stubBackend([]);
  render(<Devices />);
  expect(
    await screen.findByText("No devices asked in the last 7 days."),
  ).toBeInTheDocument();
  expect(screen.queryByRole("table")).not.toBeInTheDocument();
});
