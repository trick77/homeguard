import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

import type { Policy, Rules, SafeSearch, ServiceCatalogue } from "./api";
import { Profiles } from "./Profiles";
import { UnsavedDialog } from "./UnsavedDialog";

const policy = (id: number, more: Partial<Policy> = {}): Policy => ({
  id,
  name: id === 1 ? "Default" : `Profile ${id}`,
  default: id === 1,
  allow: [],
  block: [],
  lists: [],
  pausedUntil: null,
  devices: 0,
  safeSearch: false,
  youtube: "",
  keepDns: false,
  services: [],
  freeTimes: [],
  servicesFreeUntil: null,
  ...more,
});

function stubBackend(policies: Policy[]) {
  const backend = {
    policies,
    /** Calls that answer with an error. */
    failing: new Set<string>(),
    /** Calls that answer once the promise is through. */
    held: new Map<string, Promise<void>>(),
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
      await backend.held.get(call);
      if (backend.failing.has(call))
        return Response.json({ error: `${call} failed` }, { status: 409 });
      if (call === "GET policies")
        return Response.json({ policies: backend.policies });
      if (call === "GET safesearch")
        return Response.json({
          enforced: ["Finder", "Seeker"],
          youtube: ["video.example"],
          blocked: ["unsafe.example", "other.example"],
        } satisfies SafeSearch);
      if (call === "GET services")
        return Response.json({
          services: [
            { id: "chirp", name: "Chirp", group: "social" },
            { id: "clips", name: "Clips", group: "social" },
            { id: "films", name: "Films", group: "streaming" },
          ],
          now: "2026-01-02T14:32:05+01:00",
        } satisfies ServiceCatalogue);
      if (call === "POST policies") {
        const added = policy(9, { ...body });
        backend.policies = [...backend.policies, added];
        return Response.json(added, { status: 201 });
      }
      const [, owner, own, removed] =
        /^(?:PUT|DELETE) policies\/(\d+)\/rules\/([^?]+)(?:\?action=(\w+))?$/.exec(
          call,
        ) ?? [];
      if (own) {
        backend.policies = backend.policies.map((p) => {
          if (p.id !== Number(owner)) return p;
          // Of the action removed alone, or of both to write it anew.
          const without = (action: keyof Rules) =>
            p[action].filter(
              (d) => d !== own || (removed && removed !== action),
            );
          const next = {
            ...p,
            allow: without("allow"),
            block: without("block"),
          };
          if (body) next[body.action as keyof Rules].push(own);
          return next;
        });
        return none();
      }
      const [, method, of, pause] =
        /^(\w+) policies\/(\d+)(\/pause)?$/.exec(call) ?? [];
      if (!of) throw new Error(`unexpected ${call}`);
      const change = (part: Partial<Policy>) => {
        backend.policies = backend.policies.map((p) =>
          p.id === Number(of) ? { ...p, ...part } : p,
        );
      };
      if (pause) {
        const pausedUntil =
          method === "PUT"
            ? new Date(Date.now() + body.minutes * 60_000).toISOString()
            : null;
        change({ pausedUntil });
        return Response.json({ pausedUntil });
      }
      if (method === "DELETE")
        backend.policies = backend.policies.filter((p) => p.id !== Number(of));
      else change(body);
      return none();
    }),
  );
  return backend;
}

beforeEach(() => {
  vi.stubGlobal("scrollTo", vi.fn());
  window.history.replaceState(null, "", "/profiles");
});
afterEach(() => {
  vi.unstubAllGlobals();
});

const type = (field: HTMLElement, value: string) =>
  fireEvent.change(field, { target: { value } });
const press = (name: string) =>
  fireEvent.click(screen.getByRole("button", { name }));
/** The link of a profile in the list, once it is there. */
const link = (name: string) =>
  screen.findByRole("link", { name: new RegExp(`^${name} .*device`) });
/** Chooses a profile in the list; its section. */
const profile = async (name: string) => {
  fireEvent.click(await link(name));
  return within(screen.getByRole("region", { name }));
};

test("lists the profiles with what sets them apart", async () => {
  const pausedUntil = new Date();
  pausedUntil.setHours(23, 59, 0, 0);
  stubBackend([
    policy(1, { devices: 1 }),
    policy(2, {
      name: "Kids",
      devices: 3,
      safeSearch: true,
      youtube: "strict",
      services: ["clips"],
      keepDns: true,
    }),
    policy(3, {
      name: "Guests",
      safeSearch: true,
      pausedUntil: pausedUntil.toISOString(),
    }),
  ]);
  render(<Profiles />);
  expect(screen.getByText("Loading …")).toBeInTheDocument();
  expect((await link("Default")).textContent).toBe(
    "Default Default 1 device Lists only",
  );
  expect((await link("Kids")).textContent).toBe(
    "Kids  3 devices Safe Search, YouTube strict, 1 service blocked, DNS stays here",
  );
  expect(await link("Guests")).toHaveTextContent(/Paused until 23:59$/);
  expect(screen.getByText(/Threat lists apply to every/)).toBeInTheDocument();
});

test("shows one profile, the default one first", async () => {
  stubBackend([
    policy(1, { devices: 1, allow: ["shop.example"] }),
    policy(2, { name: "Kids", devices: 3, block: ["games.example"] }),
  ]);
  render(<Profiles />);
  const first = within(await screen.findByRole("region", { name: "Default" }));
  expect(await link("Default")).toHaveAttribute("aria-current", "page");
  expect(await link("Kids")).not.toHaveAttribute("aria-current");
  expect(first.getByText("1 device")).toBeInTheDocument();
  expect(first.getByText("shop.example")).toBeInTheDocument();
  expect(
    first.getByText(/make the default profile the strict one/),
  ).toBeInTheDocument();

  const kids = await profile("Kids");
  expect(window.location.search).toBe("?profile=2");
  expect(await link("Kids")).toHaveAttribute("aria-current", "page");
  expect(await link("Default")).not.toHaveAttribute("aria-current");
  expect(screen.queryByRole("region", { name: "Default" })).toBeNull();
  expect(kids.getByText("3 devices")).toBeInTheDocument();
  expect(kids.getByText("games.example")).toBeInTheDocument();
  expect(
    kids.getByText(/count for this profile only and win over/),
  ).toBeInTheDocument();
  expect(kids.queryByText(/the strict one/)).toBeNull();
});

test("the address names the profile, one that is gone is the default one", async () => {
  stubBackend([policy(1), policy(2, { name: "Kids" })]);
  window.history.replaceState(null, "", "/profiles?profile=2");
  const { unmount } = render(<Profiles />);
  expect(
    await screen.findByRole("region", { name: "Kids" }),
  ).toBeInTheDocument();
  unmount();
  window.history.replaceState(null, "", "/profiles?profile=7");
  render(<Profiles />);
  expect(
    await screen.findByRole("region", { name: "Default" }),
  ).toBeInTheDocument();
});

test("what is open does not go along to another profile", async () => {
  stubBackend([policy(1), policy(2, { name: "Kids" })]);
  render(<Profiles />);
  await profile("Kids");
  press("Rename Kids");
  await profile("Default");
  expect(screen.queryByLabelText("New name")).toBeNull();
});

test("shows a profile that is out of sight below the list", async () => {
  stubBackend([policy(1), policy(2, { name: "Kids" })]);
  const scrollIntoView = vi.fn();
  Element.prototype.scrollIntoView = scrollIntoView;
  const rect = vi
    .spyOn(Element.prototype, "getBoundingClientRect")
    .mockReturnValue(new DOMRect(0, window.innerHeight));
  render(<Profiles />);
  await screen.findByRole("region", { name: "Default" });
  expect(scrollIntoView).not.toHaveBeenCalled();
  // The one that is shown already, too.
  await profile("Default");
  expect(scrollIntoView).toHaveBeenCalledTimes(1);
  await profile("Kids");
  expect(scrollIntoView).toHaveBeenCalledTimes(2);
  // For a new tab nothing moves here; jsdom cannot open one.
  const kids = await link("Kids");
  kids.addEventListener("click", (event) => event.preventDefault());
  fireEvent.click(kids, { ctrlKey: true });
  expect(scrollIntoView).toHaveBeenCalledTimes(2);
  rect.mockRestore();
});

/** Holds a call back; what is returned lets it through. */
const hold = (backend: ReturnType<typeof stubBackend>, call: string) => {
  let release!: () => void;
  backend.held.set(call, new Promise((resolve) => (release = resolve)));
  return release;
};

test("a change that fails after another profile was chosen still says so", async () => {
  const backend = stubBackend([policy(1), policy(2, { name: "Kids" })]);
  const release = hold(backend, "PUT policies/2");
  backend.failing.add("PUT policies/2");
  render(<Profiles />);
  const kids = await profile("Kids");
  fireEvent.click(kids.getByRole("switch", { name: "Safe Search for Kids" }));
  await profile("Default");
  expect(screen.queryByRole("alert")).toBeNull();
  release();
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Kids: PUT policies/2 failed",
  );
  await profile("Kids");
  expect(screen.queryByRole("alert")).toBeNull();
});

test("a new profile is shown once it is in the list, no other one before", async () => {
  const backend = stubBackend([policy(1), policy(2, { name: "Kids" })]);
  render(<Profiles />);
  await profile("Kids");
  press("Add profile");
  type(screen.getByLabelText("Name"), "Guests");
  const release = hold(backend, "GET policies");
  press("Add profile");
  await waitFor(() => expect(screen.queryByLabelText("Name")).toBeNull());
  expect(screen.getByRole("region", { name: "Kids" })).toBeInTheDocument();
  expect(window.location.search).toBe("?profile=2");
  release();
  await screen.findByRole("region", { name: "Guests" });
  expect(window.location.search).toBe("?profile=9");
});

test("a new profile does not take one back from where one went since", async () => {
  const backend = stubBackend([policy(1), policy(2, { name: "Kids" })]);
  const release = hold(backend, "POST policies");
  render(<Profiles />);
  await link("Kids");
  press("Add profile");
  type(screen.getByLabelText("Name"), "Guests");
  press("Add profile");
  await profile("Kids");
  release();
  await link("Guests");
  expect(window.location.search).toBe("?profile=2");
  expect(screen.getByRole("region", { name: "Kids" })).toBeInTheDocument();
});

test("another profile asks for what this one would lose, not for a new one", async () => {
  stubBackend([policy(1), policy(2, { name: "Kids" })]);
  render(
    <>
      <Profiles />
      <UnsavedDialog />
    </>,
  );
  await profile("Default");
  press("Add profile");
  type(screen.getByLabelText("Name"), "Guests");
  await profile("Kids");
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  expect(screen.getByLabelText("Name")).toHaveValue("Guests");

  press("Rename Kids");
  type(screen.getByLabelText("New name"), "Teens");
  fireEvent.click(await link("Default"));
  expect(screen.getByRole("dialog")).toHaveTextContent(
    "Not saved yet: Rename Kids.",
  );
  expect(window.location.search).toBe("?profile=2");
});

test("the default profile is the same one with and without its id", async () => {
  stubBackend([policy(1), policy(2, { name: "Kids" })]);
  render(
    <>
      <Profiles />
      <UnsavedDialog />
    </>,
  );
  await link("Default");
  press("Rename Default");
  type(screen.getByLabelText("New name"), "Home");
  fireEvent.click(await link("Default"));
  expect(window.location.search).toBe("?profile=1");
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  expect(screen.getByLabelText("New name")).toHaveValue("Home");
});

test("a name changed elsewhere does not count as typed here", async () => {
  const backend = stubBackend([policy(1)]);
  render(<Profiles />);
  await link("Default");
  press("Rename Default");
  backend.policies = [policy(1, { name: "House" })];
  // Has the profiles loaded again.
  fireEvent.click(screen.getByRole("switch", { name: /^Safe Search/ }));
  await screen.findByRole("region", { name: "House" });
  expect(screen.getByLabelText("New name")).toHaveValue("Default");
  expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
});

test("a new profile is not shown over what is typed", async () => {
  stubBackend([policy(1)]);
  render(
    <>
      <Profiles />
      <UnsavedDialog />
    </>,
  );
  await link("Default");
  press("Rename Default");
  type(screen.getByLabelText("New name"), "Home");
  press("Add profile");
  type(screen.getByLabelText("Name"), "Guests");
  press("Add profile");
  await link("Guests");
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  expect(window.location.search).toBe("");
  expect(screen.getByLabelText("New name")).toHaveValue("Home");
});

test("a new profile does not call one back to the page", async () => {
  const backend = stubBackend([policy(1)]);
  const release = hold(backend, "POST policies");
  const { unmount } = render(<Profiles />);
  await link("Default");
  press("Add profile");
  type(screen.getByLabelText("Name"), "Guests");
  press("Add profile");
  unmount();
  window.history.replaceState(null, "", "/devices");
  const answer = vi.mocked(fetch).mock.results.slice(-1)[0]!
    .value as Promise<Response>;
  release();
  expect((await answer).status).toBe(201);
  // What waits for the answer has run by the next task.
  await new Promise((done) => setTimeout(done));
  expect(window.location.pathname).toBe("/devices");
});

test("names the limits once they are unfolded", async () => {
  stubBackend([policy(1)]);
  render(<Profiles />);
  await profile("Default");
  expect(screen.queryByText(/gets past Safe Search/)).toBeNull();
  press("What gets past a profile");
  expect(
    screen.getByText(/encrypted DNS or a VPN gets past Safe Search/),
  ).toBeInTheDocument();
});

test("adds a profile and shows it", async () => {
  const backend = stubBackend([policy(1)]);
  render(<Profiles />);
  await link("Default");
  press("Add profile");
  type(screen.getByLabelText("Name"), "Guests");
  press("Cancel");
  expect(screen.getByRole("button", { name: "Add profile" })).toHaveFocus();
  press("Add profile");
  const add = within(screen.getByRole("form", { name: "Add profile" }));
  const name = add.getByLabelText("Name");
  expect(name).toHaveValue("");
  expect(name).toHaveFocus();
  press("Add profile");
  expect(add.getByRole("alert")).toHaveTextContent("Enter a name.");
  expect(backend.sent("POST policies")).toEqual([]);

  type(name, " Kids ");
  backend.failing.add("POST policies");
  press("Add profile");
  await waitFor(() =>
    expect(add.getByRole("alert")).toHaveTextContent("POST policies failed"),
  );
  expect(name).toHaveValue(" Kids ");
  backend.failing.clear();
  press("Add profile");
  expect(await screen.findByRole("region", { name: "Kids" })).toBeVisible();
  expect(window.location.search).toBe("?profile=9");
  expect(screen.getByRole("heading", { name: "Kids" })).toHaveFocus();
  expect(name).not.toBeInTheDocument();
  expect(backend.sent("POST policies")).toEqual(
    Array(2).fill({ name: "Kids" }),
  );
});

test("renames a profile, the default one too", async () => {
  const backend = stubBackend([policy(1)]);
  render(<Profiles />);
  await profile("Default");
  // Unchanged: nothing to send.
  press("Rename Default");
  const field = () => screen.getByLabelText("New name");
  expect(field()).toHaveValue("Default");
  expect(field()).toHaveFocus();
  expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  press("Cancel");
  expect(screen.queryByLabelText("New name")).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Rename Default" })).toHaveFocus();
  expect(backend.sent("PUT policies/1")).toEqual([]);

  press("Rename Default");
  type(field(), " ");
  press("Save");
  expect(screen.getByRole("alert")).toHaveTextContent("Enter a name.");
  type(field(), " Strict ");
  backend.failing.add("PUT policies/1");
  press("Save");
  await waitFor(() =>
    expect(screen.getByRole("alert")).toHaveTextContent("PUT policies/1"),
  );
  backend.failing.clear();
  press("Save");
  await screen.findByRole("region", { name: "Strict" });
  expect(await link("Strict")).toHaveTextContent(/^Strict Default/);
  expect(backend.sent("PUT policies/1")).toEqual(
    Array(2).fill({ name: "Strict" }),
  );
});

test("own domains are sent one at a time and build on what is stored", async () => {
  const backend = stubBackend([
    policy(1),
    policy(2, { name: "Kids", allow: ["a.example"], block: ["b.example"] }),
  ]);
  render(<Profiles />);
  const kids = await profile("Kids");
  // Written elsewhere since.
  backend.policies = backend.policies.map((p) =>
    p.id === 2 ? { ...p, block: ["b.example", "elsewhere.example"] } : p,
  );
  const [allow] = kids.getAllByLabelText("Domain");
  type(allow!, " B.Example ");
  fireEvent.click(kids.getByRole("button", { name: "Allow domain" }));
  await waitFor(() => expect(allow).toHaveValue(""));
  expect(await kids.findByText("elsewhere.example")).toBeInTheDocument();
  expect(kids.getAllByText("b.example")).toHaveLength(1);

  fireEvent.click(kids.getByRole("button", { name: "Remove a.example" }));
  await waitFor(() =>
    expect(kids.queryByText("a.example")).not.toBeInTheDocument(),
  );
  expect(backend.calls.filter(({ call }) => !call.startsWith("GET "))).toEqual([
    { call: "PUT policies/2/rules/b.example", body: { action: "allow" } },
    {
      call: "DELETE policies/2/rules/a.example?action=allow",
      body: undefined,
    },
  ]);
  expect(backend.policies[1]).toMatchObject({
    allow: ["b.example"],
    block: ["elsewhere.example"],
  });
});

test("stored domains show though the profiles do not load anew", async () => {
  const backend = stubBackend([
    policy(1),
    policy(2, { name: "Kids", allow: ["a.example"], block: ["b.example"] }),
  ]);
  render(<Profiles />);
  const kids = await profile("Kids");
  backend.failing.add("GET policies");
  const [allow] = kids.getAllByLabelText("Domain");
  type(allow!, "b.example");
  fireEvent.click(kids.getByRole("button", { name: "Allow domain" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "GET policies failed",
  );
  // It is no failed change: nothing beside the domains, the field is empty.
  expect(kids.queryByRole("alert")).not.toBeInTheDocument();
  expect(allow).toHaveValue("");
  const domains = () =>
    kids
      .getByRole("heading", { name: "Own domains" })
      .parentElement!.querySelectorAll("li .name");
  const shown = () => [...domains()].map((name) => name.textContent);
  expect(shown()).toEqual(["a.example", "b.example"]);
  // The next one builds on it.
  fireEvent.click(kids.getByRole("button", { name: "Remove a.example" }));
  await waitFor(() => expect(shown()).toEqual(["b.example"]));

  // An answer asked for since counts as it is.
  backend.policies[1]!.allow = ["elsewhere.example"];
  backend.failing.clear();
  type(allow!, "c.example");
  fireEvent.click(kids.getByRole("button", { name: "Allow domain" }));
  await waitFor(() =>
    expect(shown()).toEqual(["elsewhere.example", "c.example"]),
  );
});

test("a refused domain says so beside the domains", async () => {
  const backend = stubBackend([policy(1), policy(2, { name: "Kids" })]);
  const call = "PUT policies/2/rules/shop.example";
  backend.failing.add(call);
  render(<Profiles />);
  const kids = await profile("Kids");
  const [allow] = kids.getAllByLabelText("Domain");
  type(allow!, "shop.example");
  fireEvent.click(kids.getByRole("button", { name: "Allow domain" }));
  const alert = await kids.findByRole("alert");
  expect(alert).toHaveTextContent(`${call} failed`);
  // Not at the top.
  expect(
    kids
      .getByRole("heading", { name: "Own domains" })
      .compareDocumentPosition(alert),
  ).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
  expect(allow).toHaveValue("shop.example");
});

test("pauses one profile and resumes it", async () => {
  const backend = stubBackend([policy(1), policy(2, { name: "Kids" })]);
  render(<Profiles />);
  const kids = await profile("Kids");
  press("Pause Kids");
  const choice = within(
    screen.getByRole("group", { name: "Pause Kids for" }),
  ).getAllByRole("button");
  expect(choice.map((button) => button.textContent)).toEqual([
    "5 minutes",
    "30 minutes",
    "1 hour",
    "24 hours",
  ]);
  fireEvent.click(choice[1]!);
  expect(await kids.findByText(/^Paused until .*\d\d:\d\d\./)).toHaveRole(
    "status",
  );
  expect(kids.getByText(/^Paused until/)).toHaveTextContent(
    /Nothing is blocked for its devices, threats are still reported\.$/,
  );
  expect(choice[1]).not.toBeInTheDocument();
  expect(backend.sent("PUT policies/2/pause")).toEqual([{ minutes: 30 }]);
  expect(await link("Kids")).toHaveTextContent(/Paused until/);
  expect(await link("Default")).not.toHaveTextContent(/Paused/);
  // The button that was pressed is gone.
  const resume = screen.getByRole("button", { name: "Resume Kids" });
  expect(resume).toHaveFocus();

  await waitFor(() => {
    fireEvent.click(resume);
    expect(backend.sent("DELETE policies/2/pause")).toHaveLength(1);
  });
  expect(
    await screen.findByRole("button", { name: "Pause Kids" }),
  ).toBeInTheDocument();
  expect(screen.queryByText(/^Paused until/)).not.toBeInTheDocument();
});

const blockedWhileOn =
  "Other search engines are blocked while it is on (2 domains).";
const passWhilePaused =
  "Other search engines pass while the profile is paused (2 domains).";

test.each<[string, Partial<Policy>, string, string]>([
  ["nothing", {}, "", blockedWhileOn],
  [
    "Safe Search",
    { safeSearch: true },
    " Safe Search stays on.",
    passWhilePaused,
  ],
  [
    "YouTube",
    { youtube: "moderate" },
    " The YouTube setting stays on.",
    blockedWhileOn,
  ],
  [
    "both",
    { safeSearch: true, youtube: "strict" },
    " Safe Search and the YouTube setting stay on.",
    passWhilePaused,
  ],
  ["not DNS stays here", { keepDns: true }, "", blockedWhileOn],
])("a pause says what stays on: %s", async (_, set, staysOn, engines) => {
  const pausedUntil = new Date(Date.now() + 3_600_000).toISOString();
  stubBackend([policy(1, { ...set, pausedUntil })]);
  render(<Profiles />);
  const first = await profile("Default");
  expect(first.getByRole("status").textContent).toMatch(
    new RegExp(`threats are still reported\\.${staysOn}$`),
  );
  expect(
    await first.findByText(
      `Finder, Seeker answer with their safe mode. ${engines}`,
    ),
  ).toBeInTheDocument();
});

test("switches Safe Search for one profile and names what it covers", async () => {
  const backend = stubBackend([policy(1), policy(2, { name: "Kids" })]);
  render(<Profiles />);
  const kids = await profile("Kids");
  expect(
    await kids.findByText(
      "Finder, Seeker answer with their safe mode. Other search engines are blocked while it is on (2 domains).",
    ),
  ).toBeInTheDocument();
  expect(backend.sent("GET safesearch")).toHaveLength(1);

  const toggle = kids.getByRole("switch", { name: "Safe Search for Kids" });
  expect(toggle).not.toBeChecked();
  fireEvent.click(toggle);
  await waitFor(() =>
    expect(backend.sent("GET policies").length).toBeGreaterThanOrEqual(2),
  );
  await waitFor(() => expect(toggle).toBeEnabled());
  expect(toggle).toBeChecked();
  expect(backend.sent("PUT policies/2")).toEqual([{ safeSearch: true }]);
  expect(await link("Default")).toHaveTextContent(/Lists only$/);

  backend.failing.add("PUT policies/2");
  fireEvent.click(toggle);
  expect(await kids.findByRole("alert")).toHaveTextContent("PUT policies/2");
  expect(toggle).toBeChecked();
});

test("keeps the DNS of one profile here", async () => {
  const backend = stubBackend([
    policy(1, { keepDns: true }),
    policy(2, { name: "Kids" }),
  ]);
  render(<Profiles />);
  const first = await profile("Default");
  expect(
    first.getByRole("switch", { name: "DNS stays here for Default" }),
  ).toBeChecked();
  const kids = await profile("Kids");
  expect(
    kids.getByText(
      "Refuses the names of public encrypted DNS services and of iCloud Private Relay, so its devices keep asking here. A pause lifts it.",
    ),
  ).toBeInTheDocument();
  const toggle = kids.getByRole("switch", { name: "DNS stays here for Kids" });
  expect(toggle).not.toBeChecked();
  fireEvent.click(toggle);
  await waitFor(() =>
    expect(backend.sent("GET policies").length).toBeGreaterThanOrEqual(2),
  );
  await waitFor(() => expect(toggle).toBeEnabled());
  expect(toggle).toBeChecked();
  expect(backend.sent("PUT policies/2")).toEqual([{ keepDns: true }]);

  backend.failing.add("PUT policies/2");
  fireEvent.click(toggle);
  expect(await kids.findByRole("alert")).toHaveTextContent("PUT policies/2");
  expect(toggle).toBeChecked();
});

test("shows what is stored for Safe Search and YouTube", async () => {
  stubBackend([policy(1, { safeSearch: true, youtube: "moderate" })]);
  render(<Profiles />);
  const first = await profile("Default");
  expect(
    first.getByRole("switch", { name: "Safe Search for Default" }),
  ).toBeChecked();
  expect(
    first.getByRole("button", { name: "Moderate", pressed: true }),
  ).toBeInTheDocument();
});

test("chooses the YouTube level of a profile", async () => {
  const backend = stubBackend([policy(1), policy(2, { name: "Kids" })]);
  render(<Profiles />);
  const kids = await profile("Kids");
  const levels = within(kids.getByRole("group", { name: "YouTube for Kids" }));
  expect(
    levels.getAllByRole("button").map((button) => button.textContent),
  ).toEqual(["Off", "Moderate", "Strict"]);
  expect(
    levels.getByRole("button", { name: "Off", pressed: true }),
  ).toBeInTheDocument();
  fireEvent.click(levels.getByRole("button", { name: "Strict" }));
  expect(
    await levels.findByRole("button", { name: "Strict", pressed: true }),
  ).toBeInTheDocument();
  expect(backend.sent("PUT policies/2")).toEqual([{ youtube: "strict" }]);
});

const openServices = async (name: string) => {
  const row = await profile(name);
  const open = row.getByRole("button", { name: `Services of ${name}` });
  await waitFor(() => expect(open).toBeEnabled());
  fireEvent.click(open);
  return within(row.getByRole("form", { name: `Services of ${name}` }));
};

test("chooses the blocked services of a profile and their free times", async () => {
  const backend = stubBackend([
    policy(1),
    policy(2, { name: "Kids", services: ["films"] }),
  ]);
  render(<Profiles />);
  const kids = await profile("Kids");
  expect(kids.getByText("1 blocked")).toBeInTheDocument();
  const form = await openServices("Kids");
  expect(form.getByText(/where it is 14:32/)).toBeInTheDocument();
  // Closed at first, with how many are chosen.
  expect(form.queryByRole("button", { name: "Films" })).toBeNull();
  expect(
    form.getByRole("button", { name: "Social media 0 of 2" }),
  ).toBeInTheDocument();
  fireEvent.click(form.getByRole("button", { name: "Video and music 1 of 1" }));
  expect(
    form.getByRole("button", { name: "Films", pressed: true }),
  ).toBeInTheDocument();

  // The search only hides: what it hides stays chosen, "All" leaves it alone.
  type(form.getByLabelText("Find a service"), "cLi");
  expect(form.queryByRole("button", { name: "Films" })).toBeNull();
  fireEvent.click(
    form.getByRole("button", { name: "Choose all: Social media" }),
  );
  expect(form.getByText("2 services chosen")).toBeInTheDocument();
  type(form.getByLabelText("Find a service"), "nothing");
  expect(form.getByText(/^No service of that name/)).toBeInTheDocument();
  // The search opens what it finds.
  type(form.getByLabelText("Find a service"), "film");
  fireEvent.click(form.getByRole("button", { name: "Films" }));
  type(form.getByLabelText("Find a service"), "");

  fireEvent.click(form.getByRole("button", { name: "Add free time" }));
  for (const day of ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"])
    fireEvent.click(form.getByRole("button", { name: day }));
  type(form.getByLabelText("Start of free time 1"), "22:30");
  type(form.getByLabelText("End of free time 1"), "01:00");
  expect(form.getByText("the next day")).toBeInTheDocument();
  type(form.getByLabelText("End of free time 1"), "00:00");
  fireEvent.click(form.getByRole("button", { name: "Save" }));

  expect(await kids.findByText("Free: Sat, Sun 22:30–24:00")).toBeVisible();
  expect(kids.queryByRole("form")).not.toBeInTheDocument();
  expect(backend.sent("PUT policies/2")).toEqual([
    {
      services: ["clips"],
      freeTimes: [
        { weekday: 6, from: "22:30", to: "24:00" },
        { weekday: 7, from: "22:30", to: "24:00" },
      ],
    },
  ]);
});

test("keeps the services open when they were not saved", async () => {
  const backend = stubBackend([
    policy(1, {
      services: ["clips"],
      freeTimes: [{ weekday: 1, from: "10:00", to: "11:00" }],
    }),
  ]);
  render(<Profiles />);
  const form = await openServices("Default");
  const save = () =>
    fireEvent.click(form.getByRole("button", { name: "Save" }));
  // A day taken out and put back is no change.
  fireEvent.click(form.getByRole("button", { name: "Tuesday" }));
  expect(form.getByRole("button", { name: "Save" })).toBeEnabled();
  fireEvent.click(form.getByRole("button", { name: "Monday" }));
  fireEvent.click(form.getByRole("button", { name: "Monday" }));
  fireEvent.click(form.getByRole("button", { name: "Tuesday" }));
  expect(form.getByRole("button", { name: "Save" })).toBeDisabled();

  fireEvent.click(form.getByRole("button", { name: "Monday" }));
  save();
  expect(form.getByRole("alert")).toHaveTextContent("at least one day");
  fireEvent.click(form.getByRole("button", { name: "Sunday" }));
  type(form.getByLabelText("End of free time 1"), "");
  save();
  expect(form.getByRole("alert")).toHaveTextContent("starts and ends");
  expect(backend.sent("PUT policies/1")).toEqual([]);

  fireEvent.click(form.getByRole("button", { name: "Remove free time 1" }));
  for (const name of ["Choose all", "Clear", "Choose all"])
    fireEvent.click(
      form.getByRole("button", { name: `${name}: Social media` }),
    );
  backend.failing.add("PUT policies/1");
  save();
  expect(await form.findByText("PUT policies/1 failed")).toBeInTheDocument();
  expect(backend.sent("PUT policies/1")).toEqual([
    { services: ["clips", "chirp"], freeTimes: [] },
  ]);
  fireEvent.click(form.getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("form", { name: /^Services/ })).toBeNull();
});

test("saves only what was changed, on the services as they are by then", async () => {
  const backend = stubBackend([policy(1, { services: ["films"] })]);
  render(<Profiles />);
  let form = await openServices("Default");
  // Enter in the search is no save.
  expect(
    fireEvent.keyDown(form.getByLabelText("Find a service"), { key: "Enter" }),
  ).toBe(false);
  // Meanwhile elsewhere:
  backend.policies = [policy(1, { services: ["clips", "films"] })];
  for (const name of [/^Social media/, /^Video and music/])
    fireEvent.click(form.getByRole("button", { name }));
  fireEvent.click(form.getByRole("button", { name: "Films" }));
  fireEvent.click(form.getByRole("button", { name: "Chirp" }));
  fireEvent.click(form.getByRole("button", { name: "Save" }));
  await waitFor(() =>
    expect(backend.sent("PUT policies/1")).toEqual([
      { services: ["clips", "chirp"] },
    ]),
  );
  await waitFor(() =>
    expect(screen.queryByRole("form", { name: /^Services/ })).toBeNull(),
  );

  form = await openServices("Default");
  const save = form.getByRole("button", { name: "Save" });
  expect(save).toBeDisabled();
  fireEvent.click(form.getByRole("button", { name: /^Social media/ }));
  fireEvent.click(form.getByRole("button", { name: "Chirp" }));
  expect(save).toBeEnabled();
  fireEvent.click(form.getByRole("button", { name: "Chirp" }));
  expect(save).toBeDisabled();
  fireEvent.click(form.getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("form", { name: /^Services/ })).toBeNull();
  expect(backend.sent("PUT policies/1")).toHaveLength(1);

  form = await openServices("Default");
  backend.policies = [];
  fireEvent.click(form.getByRole("button", { name: "Add free time" }));
  fireEvent.click(form.getByRole("button", { name: "Save" }));
  expect(
    await form.findByText("This profile no longer exists."),
  ).toBeInTheDocument();
});

test("draws the free times on their days, by the server's clock", async () => {
  stubBackend([
    policy(1, {
      services: ["clips", "films"],
      freeTimes: [
        { weekday: 1, from: "12:00", to: "24:00" },
        // Past midnight, and past the end of the week.
        { weekday: 7, from: "18:00", to: "06:00" },
      ],
    }),
  ]);
  const { container } = render(<Profiles />);
  const first = await profile("Default");
  const names = await first.findByRole("list", { name: "Blocked services" });
  expect(names).toHaveTextContent("ClipsFilms");
  const parts = (day: string) =>
    [...container.querySelectorAll<HTMLElement>(`[data-day="${day}"] > i`)].map(
      ({ style }) => [style.left, style.width],
    );
  expect(parts("Mon")).toEqual([
    ["50%", "50%"],
    ["0%", "25%"],
  ]);
  expect(parts("Tue")).toEqual([]);
  expect(parts("Sun")).toEqual([["75%", "25%"]]);
  // It is Friday 14:32 there.
  expect(first.getByText("Now, 14:32")).toBeInTheDocument();
  const now = container.querySelectorAll<HTMLElement>("[data-day] > b");
  expect(now).toHaveLength(1);
  expect(now[0]!.parentElement).toHaveAttribute("data-day", "Fri");
  expect(parseFloat(now[0]!.style.left)).toBeCloseTo(60.56, 1);
});

test("says when the services are allowed", async () => {
  const until = new Date();
  until.setHours(23, 59, 0, 0);
  const free = { services: ["clips"], servicesFreeUntil: until.toISOString() };
  const all = [1, 2, 3, 4, 5, 6, 7];
  stubBackend([
    policy(1, {
      ...free,
      freeTimes: [
        ...all.map((weekday) => ({ weekday, from: "22:30", to: "23:59" })),
        ...[1, 2, 3, 6].map((weekday) => ({
          weekday,
          from: "12:00",
          to: "13:00",
        })),
      ],
    }),
    policy(2, { name: "Kids", ...free, pausedUntil: until.toISOString() }),
    policy(3, { name: "Guests", servicesFreeUntil: until.toISOString() }),
  ]);
  render(<Profiles />);
  const first = await profile("Default");
  expect(
    first.getByText("1 blocked, allowed now until 23:59"),
  ).toBeInTheDocument();
  expect(
    first.getByText("Free: Every day 22:30–23:59; Mon–Wed, Sat 12:00–13:00"),
  ).toBeInTheDocument();
  expect(
    (await profile("Kids")).getByText("1 blocked, paused"),
  ).toBeInTheDocument();
  expect(
    (await profile("Guests")).getByText("None blocked"),
  ).toBeInTheDocument();
});

test("says so when what Safe Search covers did not load", async () => {
  const backend = stubBackend([policy(1)]);
  backend.failing.add("GET safesearch");
  render(<Profiles />);
  await profile("Default");
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "GET safesearch failed",
  );
  expect(
    screen.getByRole("switch", { name: "Safe Search for Default" }),
  ).toBeEnabled();
});

test("says so when a pause was refused", async () => {
  const backend = stubBackend([policy(1)]);
  backend.failing.add("PUT policies/1/pause");
  render(<Profiles />);
  await profile("Default");
  press("Pause Default");
  press("5 minutes");
  expect(await screen.findByRole("alert")).toHaveTextContent("pause failed");
  expect(screen.queryByText(/^Paused until/)).not.toBeInTheDocument();
});

test("removes a profile after asking, never the default one", async () => {
  const backend = stubBackend([policy(1), policy(2, { name: "Kids" })]);
  render(<Profiles />);
  await profile("Kids");
  expect(
    screen.queryByRole("button", { name: "Remove Default" }),
  ).not.toBeInTheDocument();
  press("Remove Kids");
  expect(
    screen.getByText(/Its devices go back to the default profile/),
  ).toHaveTextContent(
    "Its own allowed and blocked domains are deleted. A list that only this profile used is switched off.",
  );
  press("No");
  expect(backend.sent("DELETE policies/2")).toEqual([]);
  press("Remove Kids");
  press("Yes");
  await waitFor(() =>
    expect(
      screen.queryByRole("region", { name: "Kids" }),
    ).not.toBeInTheDocument(),
  );
  expect(backend.sent("DELETE policies/2")).toHaveLength(1);
});
