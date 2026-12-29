import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

import type { Device, MergeTarget, Policy } from "./api";
import { Devices } from "./Devices";
import { useIncidentsChanged, useSignalsChanged } from "./ui";

const device = (change: Partial<Device>): Device => ({
  id: 1,
  name: "garden-camera",
  nameOwner: false,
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
  randomMac: false,
  learning: { state: "watching", activeDays: 7, learnedAt: null },
  mutedUntil: null,
  policy: 1,
  ...change,
});

const lead = (count: string) =>
  `${count}: those that asked in the last 7 days, and those with a name or profile of yours.`;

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
    /** Why a rename, a removal, a merge or a declined suggestion is refused. */
    refusal: "",
    /** The next answer to a change of the profile waits for it. */
    gate: undefined as Promise<void> | undefined,
    calls: [] as string[],
  };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (path: string, init: RequestInit) => {
      const call = `${init.method} ${path.replace("/api/v1/", "")}`;
      if (call === "GET devices")
        return Response.json({ devices: backend.devices });
      if (call === "GET devices/merge-targets") {
        await backend.targetsGate;
        if (backend.targetsFail)
          return Response.json({ error: "internal error" }, { status: 500 });
        const listed = backend.devices.map(
          ({ id, name, addresses, lastSeen }) => ({
            id,
            name,
            address: addresses[0] ?? "",
            lastSeen,
          }),
        );
        return Response.json({ devices: [...listed, ...backend.unlisted] });
      }
      if (call === "GET policies") return Response.json({ policies });
      backend.calls.push(init.body ? `${call} ${init.body as string}` : call);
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
              ? { ...device, name, nameOwner: name !== "" }
              : device,
          );
        }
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
  expect(await screen.findByText(lead("2 devices"))).toBeInTheDocument();
  const camera = within(screen.getByRole("row", { name: /^garden-camera/ }));
  expect(camera.getByText("02:00:00:00:00:52")).toBeInTheDocument();
  expect(camera.getByText("4 minutes ago")).toHaveAttribute("title");
  expect(camera.getByText("3,051")).toBeInTheDocument();
  expect(camera.getByText("7%")).toBeInTheDocument();
  expect(camera.getByRole("link", { name: "2 open" })).toHaveAttribute(
    "href",
    "/incidents",
  );
  const unnamed = within(screen.getByRole("row", { name: /^10\.0\.0\.1/ }));
  expect(unnamed.getAllByRole("cell")[0]).toHaveTextContent(
    /^10\.0\.0\.1RenameRemoveSame device as…$/,
  );
  expect(unnamed.getAllByRole("cell")[0]).toHaveClass("text-muted");
  expect(unnamed.getByText("not visible")).toBeInTheDocument();
  expect(unnamed.getByText("10.0.0.3")).toBeInTheDocument();
  expect(unnamed.queryByText("10.0.0.4")).not.toBeInTheDocument();
  expect(unnamed.getByText("+2 more")).toBeInTheDocument();
  expect(unnamed.getByText("none")).toBeInTheDocument();
});

test("names the vendor, or a private address, or nothing", async () => {
  stubBackend([
    device({ vendor: "Example Cameras Ltd" }),
    device({ id: 2, name: "phone", vendor: "ignored", randomMac: true }),
    device({ id: 3, name: "plug" }),
  ]);
  render(<Devices />);
  const mac = async (name: RegExp) =>
    within(await screen.findByRole("row", { name })).getAllByRole("cell")[2];
  expect(await mac(/^garden-camera/)).toHaveTextContent(
    /^02:00:00:00:00:52Example Cameras Ltd$/,
  );
  expect(await mac(/^phone/)).toHaveTextContent(
    /^02:00:00:00:00:52Private address$/,
  );
  expect(await mac(/^plug/)).toHaveTextContent(/^02:00:00:00:00:52$/);
});

test("puts the guessed kind beside the vendor", async () => {
  stubBackend([
    device({ name: "living-room", vendor: "Samsung", kind: "tv" }),
    device({ id: 2, name: "hall", kind: "tv" }),
    device({ id: 3, name: "mobile", randomMac: true, kind: "phone" }),
    device({ id: 4, name: "gadget", vendor: "Samsung", kind: "other" }),
  ]);
  render(<Devices />);
  const mac = async (name: RegExp) =>
    within(await screen.findByRole("row", { name })).getAllByRole("cell")[2]
      .lastChild;
  expect(await mac(/^living-room/)).toHaveTextContent(
    /^Samsung, probably a TV$/,
  );
  expect(await mac(/^hall/)).toHaveTextContent(/^probably a TV$/);
  expect(await mac(/^mobile/)).toHaveTextContent(
    /^Private address, probably a phone$/,
  );
  expect(await mac(/^gadget/)).toHaveTextContent(/^Samsung$/);
});

test("a phone gets cards: every cell has its area and its label", async () => {
  stubBackend([device({})]);
  render(<Devices />);
  const table = await screen.findByRole("table");
  expect(table).toHaveClass(
    "t",
    "cards",
    "devices",
    "min-[820px]:min-w-[1240px]",
  );
  expect(table).not.toHaveClass("min-w-[1240px]");
  const titles = within(table)
    .getAllByRole("columnheader")
    .map((th) => th.textContent);
  const cells = within(table).getAllByRole("cell");
  expect(cells.map((td) => td.dataset.label)).toEqual(
    titles.map((title) =>
      title === "Device" || title === "Behaviour" ? undefined : title,
    ),
  );
  expect(
    cells.map((td) => /\[grid-area:(\w+)\]/.exec(td.className)?.[1]),
  ).toEqual([
    "device",
    "addresses",
    "mac",
    "first",
    "last",
    "queries",
    "blocked",
    "behaviour",
    "incidents",
    "notifications",
  ]);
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
    device({ id: 6, name: "lamp", openSignals: 1 }),
  ]);
  render(<Devices />);
  const row = async (name: RegExp) =>
    within(await screen.findByRole("row", { name }));
  expect((await row(/^new/)).getByText("learning, day 1 of 7")).toBeVisible();
  expect((await row(/^tv/)).getByText("learning, day 3 of 7")).toBeVisible();
  expect((await row(/^nas/)).getByText("learning, day 7 of 7")).toBeVisible();
  expect((await row(/^plug/)).getByText("watching")).toBeVisible();
  const signals = (await row(/^camera/)).getByRole("link", {
    name: "2 signals",
  });
  expect(signals).toHaveAttribute("href", "/signals?device=5");
  expect(signals.firstChild).toHaveClass("warn");
  expect((await row(/^lamp/)).getByText("1 signal")).toBeVisible();
});

test("mutes for a day and unmutes", async () => {
  const backend = stubBackend([device({})]);
  render(<Devices />);
  fireEvent.click(await screen.findByRole("button", { name: /^Mute 24 h/ }));
  const unmute = await screen.findByRole("button", { name: /^Unmute/ });
  expect(screen.getByText(/^muted until/)).toBeInTheDocument();
  fireEvent.click(unmute);
  expect(
    await screen.findByRole("button", { name: /^Mute 24 h/ }),
  ).toBeInTheDocument();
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
  fireEvent.click(await screen.findByRole("button", { name: /^Mute 24 h/ }));
  expect(await screen.findByRole("alert")).toHaveTextContent("no such device");
});

test("with one profile there is none to choose", async () => {
  stubBackend([device({})]);
  render(<Devices />);
  await screen.findByRole("table");
  expect(screen.queryByRole("combobox")).not.toBeInTheDocument();
  expect(screen.queryByText("Profile")).not.toBeInTheDocument();
});

test("a device's profile is chosen in its row and saved at once", async () => {
  const backend = stubBackend(
    [device({}), device({ id: 2, name: "tablet", policy: 2 })],
    [policy(1, "Default"), policy(2, "Kids")],
  );
  let open!: () => void;
  backend.gate = new Promise((resolve) => (open = resolve));
  render(<Devices />);
  const camera = await screen.findByLabelText("Profile of garden-camera");
  const tablet = screen.getByLabelText("Profile of tablet");
  expect(camera).toHaveDisplayValue("Default");
  expect(tablet).toHaveDisplayValue("Kids");
  // Under the name, in the first column: a column of its own would be cut off
  // at 1280 px.
  expect(camera.closest("td")).toBe(
    within(screen.getByRole("row", { name: /^garden-camera/ })).getAllByRole(
      "cell",
    )[0],
  );
  expect(screen.getByRole("table")).toHaveClass("min-[820px]:min-w-[1240px]");
  expect(screen.getAllByRole("columnheader")).toHaveLength(10);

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
  const choice = await screen.findByRole("combobox");
  fireEvent.change(choice, { target: { value: "2" } });
  expect(await screen.findByRole("alert")).toHaveTextContent("no such profile");
  expect(choice).toHaveDisplayValue("Default");
});

const press = (name: string) =>
  fireEvent.click(screen.getByRole("button", { name }));

test("renames a device, empty for the automatic name", async () => {
  const backend = stubBackend([device({})]);
  render(<Devices />);
  await screen.findByRole("table");
  const field = () => screen.getByLabelText(/^New name/);
  const type = (value: string) =>
    fireEvent.change(field(), { target: { value } });

  // Unchanged: a name that was looked up stays one.
  press("Rename garden-camera");
  expect(field()).toHaveValue("garden-camera");
  expect(field()).toHaveFocus();
  expect(screen.queryByText(/about 2 minutes/)).not.toBeInTheDocument();
  press("Save");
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
  await screen.findByRole("table");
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
  expect(await screen.findByText(lead("1 device"))).toBeInTheDocument();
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
    sameAs: { id: 3, name, lastSeen: daysAgo(3) },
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
  const text = "Looks like old phone, last seen 3 days ago. Same device?";
  expect(await screen.findByText(text)).toBeVisible();

  backend.refusal = "no such device";
  press("Merge phone into old phone");
  expect(await screen.findByRole("alert")).toHaveTextContent("no such device");
  expect(screen.getByText(text)).toBeVisible();
  expect(incidents).not.toHaveBeenCalled();

  backend.refusal = "";
  press("Merge phone into old phone");
  expect(await screen.findByText(lead("1 device"))).toBeInTheDocument();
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
  await screen.findByText(/^Looks like/);
  press("Different device: phone is not old phone");
  await waitFor(() =>
    expect(screen.queryByText(/^Looks like/)).not.toBeInTheDocument(),
  );
  expect(screen.getByRole("button", { name: "Rename phone" })).toHaveFocus();
  expect(backend.calls).toEqual(["DELETE devices/2/same-as"]);
});

test("a suggested device without a name goes by its address, if it is listed", async () => {
  const backend = stubBackend([suggestion("")]);
  const { unmount } = render(<Devices />);
  expect(
    await screen.findByText(/^Looks like Unnamed device,/),
  ).toBeInTheDocument();
  unmount();
  backend.devices.push(device({ id: 3, name: "" }));
  render(<Devices />);
  expect(
    await screen.findByText(/^Looks like 192\.168\.1\.52,/),
  ).toBeInTheDocument();
});

test("merges two devices by hand, after asking", async () => {
  const backend = stubBackend([
    device({}),
    device({ id: 2, name: "tablet", addresses: ["192.168.1.2"] }),
    device({ id: 3, name: "tablet", addresses: ["192.168.1.3"] }),
    device({ id: 4, name: "", addresses: ["192.168.1.4"] }),
  ]);
  // Neither is in the list: seen too long ago, restored from a backup.
  backend.unlisted = [
    { id: 5, name: "old phone", address: "192.168.1.5", lastSeen: daysAgo(21) },
    { id: 6, name: "", address: "", lastSeen: "1970-01-01T00:00:00Z" },
  ];
  let answer!: () => void;
  backend.targetsGate = new Promise((resolve) => (answer = resolve));
  render(<Devices />);
  await screen.findByRole("table");
  const open = "Same device as…: garden-camera";
  const select = () =>
    screen.getByLabelText("garden-camera is the same device as");
  const choose = (value: string) =>
    fireEvent.change(select(), { target: { value } });
  const loaded = () =>
    screen.findByLabelText("garden-camera is the same device as");

  press(open);
  expect(screen.getByText("Loading …")).toBeVisible();
  expect(screen.queryByRole("combobox")).not.toBeInTheDocument();
  answer();
  expect(await loaded()).toHaveFocus();
  expect(screen.queryByText("Loading …")).not.toBeInTheDocument();
  expect(
    within(select())
      .getAllByRole("option")
      .map((option) => option.textContent),
  ).toEqual([
    "Choose a device",
    "tablet (192.168.1.2), last seen 4 minutes ago",
    "tablet (192.168.1.3), last seen 4 minutes ago",
    "192.168.1.4, last seen 4 minutes ago",
    "old phone, last seen 21 days ago",
    "Unnamed device, not seen yet",
  ]);
  expect(screen.queryByText(/cannot be undone/)).not.toBeInTheDocument();
  choose("3");
  expect(screen.getByText(/cannot be undone/)).toHaveTextContent(
    /^Merge garden-camera into tablet \(192\.168\.1\.3\)\? tablet \(192\.168\.1\.3\) keeps its name and profile\. This cannot be undone\.$/,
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
  expect(await screen.findByText(lead("3 devices"))).toBeInTheDocument();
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
  await screen.findByRole("table");
  press("Same device as…: garden-camera");
  expect(await screen.findByRole("alert")).toHaveTextContent("internal error");
  expect(screen.queryByText("Loading …")).not.toBeInTheDocument();
  expect(screen.queryByRole("combobox")).not.toBeInTheDocument();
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
    { id: 4, name: "old phone", address: "", lastSeen: daysAgo(21) },
  ];
  render(<Devices />);
  await screen.findByRole("table");
  press("Same device as…: garden-camera");
  const select = await screen.findByRole("combobox");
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
  await screen.findByRole("table");
  press("Same device as…: garden-camera");
  expect(await screen.findByText("There is no other device.")).toBeVisible();
  expect(screen.queryByRole("combobox")).not.toBeInTheDocument();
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
  const cell = async (name: RegExp) =>
    within(
      within(await screen.findByRole("row", { name })).getAllByRole("cell")[2],
    );
  const camera = await cell(/^garden-camera/);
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

  const tablet = await cell(/^tablet/);
  expect(tablet.queryByText(/^Recognised/)).not.toBeInTheDocument();
  fireEvent.click(tablet.getByRole("button", { name: /^\+2 earlier/ }));
  expect(
    tablet.getAllByRole("listitem").map((item) => item.textContent),
  ).toEqual([
    "02:00:00:00:00:61last seen 21 Feb",
    "02:00:00:00:00:62not seen yet",
  ]);

  const plug = await cell(/^plug/);
  expect(plug.queryByText(/^Recognised/)).not.toBeInTheDocument();
  expect(plug.queryByRole("button")).not.toBeInTheDocument();
});

test("a restored device that has not asked yet has no dates", async () => {
  const never = new Date(0).toISOString();
  stubBackend([device({ firstSeen: never, lastSeen: never })]);
  render(<Devices />);
  const row = within(
    await screen.findByRole("row", { name: /^garden-camera/ }),
  );
  const cells = row.getAllByText("not seen yet");
  expect(cells.map((cell) => cell.dataset.label)).toEqual([
    "First seen",
    "Last lookup",
  ]);
  expect(cells[1]).not.toHaveAttribute("title");
  expect(row.queryByText(/1970/)).not.toBeInTheDocument();
});

test("no devices yet", async () => {
  stubBackend([]);
  render(<Devices />);
  expect(
    await screen.findByText("No devices asked in the last 7 days."),
  ).toBeInTheDocument();
  expect(screen.queryByRole("table")).not.toBeInTheDocument();
});
