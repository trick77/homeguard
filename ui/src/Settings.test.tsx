import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

import type { Channel, ChannelTest } from "./api";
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
  expect(screen.getByText("Loading …")).toBeInTheDocument();
  await act(() => vi.advanceTimersByTimeAsync(0));
  backend.failing.add("GET channels");
  await act(() => vi.advanceTimersByTimeAsync(10_000));
  expect(screen.getByRole("alert")).toHaveTextContent("GET channels failed");
  expect(screen.getByText("Channel 1")).toBeInTheDocument();
});
