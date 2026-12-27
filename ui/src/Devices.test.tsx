import { fireEvent, render, screen, within } from "@testing-library/react";

import type { Device } from "./api";
import { Devices } from "./Devices";

const device = (change: Partial<Device>): Device => ({
  id: 1,
  name: "garden-camera",
  mac: "02:00:00:00:00:52",
  addresses: ["192.168.1.52"],
  firstSeen: new Date(2026, 11, 1, 9, 30).toISOString(),
  lastSeen: new Date(Date.now() - 4 * 60_000 - 10_000).toISOString(),
  queries: 3_051,
  blocked: 214,
  openIncidents: 0,
  openSignals: 0,
  vendor: "",
  randomMac: false,
  learning: { state: "watching", activeDays: 7, learnedAt: null },
  mutedUntil: null,
  ...change,
});

function stubBackend(devices: Device[]) {
  const backend = { devices, muteFails: false, calls: [] as string[] };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (path: string, init: RequestInit) => {
      const call = `${init.method} ${path.replace("/api/v1/", "")}`;
      if (call === "GET devices")
        return Response.json({ devices: backend.devices });
      backend.calls.push(`${call} ${init.body as string}`);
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
  expect(
    await screen.findByRole("heading", {
      name: "2 devices asked in the last 7 days.",
    }),
  ).toBeInTheDocument();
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
  expect(unnamed.getAllByRole("cell")[0]).toHaveTextContent(/^10\.0\.0\.1$/);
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

test("no devices yet", async () => {
  stubBackend([]);
  render(<Devices />);
  expect(
    await screen.findByRole("heading", {
      name: "No devices asked in the last 7 days.",
    }),
  ).toBeInTheDocument();
  expect(screen.queryByRole("table")).not.toBeInTheDocument();
});
