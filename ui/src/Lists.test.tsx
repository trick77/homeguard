import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

import type { BlockList, DomainLookup, Rules } from "./api";
import { Lists } from "./Lists";

const list = (id: number, more: Partial<BlockList> = {}): BlockList => ({
  id,
  catalogId: `list-${id}`,
  name: `List ${id}`,
  description: "",
  url: `https://feeds.example/${id}.txt`,
  class: "threat",
  enabled: false,
  recommended: false,
  rules: 1000,
  updatedAt: new Date().toISOString(),
  error: "",
  ...more,
});

const lookups: Record<string, Omit<DomainLookup, "domain">> = {
  "evil.example": {
    blocked: true,
    rule: "evil.example",
    source: "Botnets",
    class: "threat",
  },
  "ads.example": {
    blocked: true,
    rule: "ads.example",
    source: "Banners",
    class: "ads",
  },
  "own.example": {
    blocked: true,
    rule: "own.example",
    source: "block",
    class: "",
  },
  "good.example": {
    blocked: false,
    rule: "good.example",
    source: "allow",
    class: "",
  },
};

function stubBackend(
  lists: BlockList[],
  rules: Rules = { allow: [], block: [] },
) {
  const backend = {
    lists,
    rules,
    /** Calls that answer with an error. */
    failing: new Set<string>(),
    /** Calls that wait for this before they answer. */
    gates: new Map<string, Promise<void>>(),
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
      await backend.gates.get(call);
      if (backend.failing.has(call))
        return Response.json({ error: `${call} failed` }, { status: 500 });
      const id = Number(/^\w+ lists\/(\d+)$/.exec(call)?.[1]);
      if (call.startsWith("PUT lists/")) {
        backend.lists = backend.lists.map((l) =>
          l.id === id ? { ...l, enabled: body.enabled } : l,
        );
        return none();
      }
      if (call.startsWith("DELETE lists/")) {
        backend.lists = backend.lists.filter((l) => l.id !== id);
        return none();
      }
      if (call.startsWith("GET lookup?")) {
        const domain = new URLSearchParams(call.split("?")[1]).get("domain")!;
        return Response.json({
          domain,
          ...(lookups[domain] ?? {
            blocked: false,
            rule: "",
            source: "",
            class: "",
          }),
        });
      }
      switch (call) {
        case "GET lists":
          return Response.json({ lists: backend.lists });
        case "POST lists": {
          const added = list(99, {
            catalogId: null,
            name: body.url.replace("https://", ""),
            url: body.url,
            class: body.class,
            enabled: true,
            rules: 0,
            updatedAt: null,
          });
          backend.lists = [...backend.lists, added];
          return Response.json(added);
        }
        case "GET rules":
          return Response.json(backend.rules);
        case "PUT rules":
          backend.rules = body;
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

const type = (field: HTMLElement, value: string) =>
  fireEvent.change(field, { target: { value } });
const press = (name: string) =>
  fireEvent.click(screen.getByRole("button", { name }));
const title = (name: string | RegExp) =>
  screen.findByRole("heading", { level: 1, name });
const section = (name: string) =>
  within(screen.getByRole("region", { name })).getAllByRole("listitem");
const ownDomains = () =>
  within(screen.getByRole("region", { name: "Own domains" }));

test("lists stand in the section of their class, enabled ones count", async () => {
  stubBackend([
    list(1, {
      name: "Botnets",
      description: "Control servers.",
      enabled: true,
      recommended: true,
      rules: 1_800_000,
    }),
    list(2, { name: "Phishing", updatedAt: null }),
    list(3, { name: "Banners", class: "ads", enabled: true, rules: 40_000 }),
    list(4, { name: "Trackers", class: "ads" }),
  ]);
  render(<Lists />);
  expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Lists");
  expect(await title(/^2 lists on, 1\.84\sM rules\.$/)).toBeInTheDocument();

  const [botnets, phishing] = section("Threats");
  expect(botnets).toHaveTextContent("Control servers.");
  expect(botnets).toHaveTextContent("feeds.example");
  expect(botnets).toHaveTextContent("recommended");
  expect(botnets).toHaveTextContent("1,800,000 rules");
  expect(botnets).toHaveTextContent("Updated");
  expect(phishing).toHaveTextContent("Not loaded yet");
  expect(phishing).not.toHaveTextContent("recommended");
  expect(section("Ads & tracking")).toHaveLength(2);
  expect(screen.getByRole("switch", { name: "Enable Banners" })).toBeChecked();
  expect(screen.getByText("Banners")).not.toHaveClass("text-muted");
  expect(screen.getByText("Trackers")).toHaveClass("text-muted");
  expect(
    screen.queryByRole("button", { name: "Enable recommended lists" }),
  ).not.toBeInTheDocument();
});

test("with no list on, one button enables the recommended ones", async () => {
  const backend = stubBackend([
    list(1, { recommended: true }),
    list(2),
    list(3, { recommended: true, class: "ads" }),
  ]);
  render(<Lists />);
  expect(await title("No list is on.")).toBeInTheDocument();
  press("Enable recommended lists");
  expect(await title(/^2 lists on/)).toBeInTheDocument();
  expect(backend.sent("PUT lists/1")).toEqual([{ enabled: true }]);
  expect(backend.sent("PUT lists/2")).toEqual([]);
  expect(backend.sent("PUT lists/3")).toEqual([{ enabled: true }]);
});

test("says so when only some recommended lists went on", async () => {
  const backend = stubBackend([
    list(1, { recommended: true }),
    list(2, { recommended: true }),
  ]);
  backend.failing.add("PUT lists/2");
  render(<Lists />);
  await title("No list is on.");
  press("Enable recommended lists");
  expect(await title(/^1 list on/)).toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent("PUT lists/2 failed");
});

test("a switch moves at once and stays", async () => {
  const backend = stubBackend([list(1)]);
  let open!: () => void;
  backend.gates.set("PUT lists/1", new Promise((resolve) => (open = resolve)));
  render(<Lists />);
  const toggle = await screen.findByRole("switch", { name: "Enable List 1" });
  fireEvent.click(toggle);
  expect(toggle).toBeChecked();
  // The server has not answered: the lists it sent still say off.
  expect(screen.getByText("No list is on.")).toBeInTheDocument();
  open();
  expect(await title(/^1 list on/)).toBeInTheDocument();
  expect(toggle).toBeChecked();
  expect(toggle).toBeEnabled();
});

test("a switch goes back when the call fails", async () => {
  const backend = stubBackend([list(1, { enabled: true })]);
  backend.failing.add("PUT lists/1");
  render(<Lists />);
  const toggle = await screen.findByRole("switch", { name: "Enable List 1" });
  fireEvent.click(toggle);
  expect(toggle).not.toBeChecked();
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "PUT lists/1 failed",
  );
  expect(toggle).toBeChecked();
});

test("a failed download names the copy that stays", async () => {
  stubBackend([
    list(1, {
      enabled: true,
      error: "timeout",
      updatedAt: "2020-03-04T12:00:00Z",
    }),
    list(2, { enabled: true, error: "not found", updatedAt: null }),
    list(3, { error: "refused", updatedAt: "2020-03-04T12:00:00Z" }),
  ]);
  render(<Lists />);
  await title(/^2 lists on/);
  const [kept, never, off] = section("Threats");
  expect(off).toHaveTextContent("Last download failed: refused");
  expect(off).not.toHaveTextContent("stays active");
  expect(kept).toHaveTextContent(
    /Last download failed: timeout\. The copy from 4 Mar 2020 \d\d:\d\d stays active\./,
  );
  expect(never).toHaveTextContent("Last download failed: not found");
  expect(never).not.toHaveTextContent("stays active");
});

test("adds a list by URL", async () => {
  const backend = stubBackend([list(1)]);
  render(<Lists />);
  await title("No list is on.");
  const url = screen.getByLabelText("URL");
  type(url, "ftp://my.example/list.txt");
  press("Add list");
  expect(screen.getByRole("alert")).toHaveTextContent("http:// or https://");
  expect(backend.sent("POST lists")).toEqual([]);

  backend.failing.add("POST lists");
  type(url, " https://my.example/list.txt ");
  fireEvent.change(screen.getByLabelText("Class"), {
    target: { value: "ads" },
  });
  press("Add list");
  await waitFor(() =>
    expect(screen.getByRole("alert")).toHaveTextContent("POST lists failed"),
  );
  expect(url).not.toHaveValue("");

  backend.failing.clear();
  press("Add list");
  expect(
    await screen.findByRole("switch", {
      name: "Enable my.example/list.txt",
    }),
  ).toBeChecked();
  expect(section("Ads & tracking")).toHaveLength(1);
  expect(url).toHaveValue("");
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  expect(backend.sent("POST lists")).toEqual(
    Array(2).fill({ url: "https://my.example/list.txt", class: "ads" }),
  );
});

test("removes an own list after asking, never one of the catalogue", async () => {
  const name = "my.example/list.txt";
  const backend = stubBackend([
    list(1),
    list(2, { catalogId: null, name, url: `https://${name}` }),
  ]);
  render(<Lists />);
  await title("No list is on.");
  expect(
    screen.queryByRole("button", { name: "Remove List 1" }),
  ).not.toBeInTheDocument();
  press(`Remove ${name}`);
  expect(screen.getByText("Remove this list?")).toBeInTheDocument();
  press("No");
  expect(backend.sent("DELETE lists/2")).toEqual([]);

  backend.failing.add("DELETE lists/2");
  press(`Remove ${name}`);
  press("Yes");
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "DELETE lists/2 failed",
  );
  backend.failing.clear();
  press("Yes");
  await waitFor(() => expect(section("Threats")).toHaveLength(1));
  expect(screen.queryByText(name)).not.toBeInTheDocument();
});

test("own domains are sent in full and stand on one list only", async () => {
  const backend = stubBackend([list(1)], {
    allow: ["a.example"],
    block: ["b.example", "c.example"],
  });
  render(<Lists />);
  expect(await screen.findByText("a.example")).toBeInTheDocument();
  const [allow, block] = ownDomains().getAllByLabelText("Domain");

  for (const wrong of ["", "localhost", "two words.example"]) {
    type(allow!, wrong);
    press("Allow domain");
    expect(ownDomains().getByRole("alert")).toHaveTextContent("Enter a domain");
  }
  expect(backend.sent("PUT rules")).toEqual([]);

  type(allow!, " B.Example ");
  press("Allow domain");
  await waitFor(() => expect(allow).toHaveValue(""));
  expect(backend.sent("PUT rules")).toEqual([
    { allow: ["a.example", "b.example"], block: ["c.example"] },
  ]);

  type(block!, "a.example");
  press("Block domain");
  await waitFor(() => expect(block).toHaveValue(""));
  press("Remove c.example");
  await waitFor(() =>
    expect(screen.queryByText("c.example")).not.toBeInTheDocument(),
  );
  expect(backend.sent("PUT rules").slice(1)).toEqual([
    { allow: ["b.example"], block: ["c.example", "a.example"] },
    { allow: ["b.example"], block: ["a.example"] },
  ]);
});

test("a domain with the root dot is the one on the other list", async () => {
  const backend = stubBackend([list(1)], {
    allow: ["shop.example"],
    block: [],
  });
  render(<Lists />);
  await screen.findByText("shop.example");
  const [, block] = ownDomains().getAllByLabelText("Domain");
  type(block!, "localhost.");
  press("Block domain");
  expect(ownDomains().getByRole("alert")).toHaveTextContent("Enter a domain");

  type(block!, " Shop.Example. ");
  press("Block domain");
  await waitFor(() => expect(block).toHaveValue(""));
  expect(backend.sent("PUT rules")).toEqual([
    { allow: [], block: ["shop.example"] },
  ]);
});

test("a change of the own domains keeps a rule written elsewhere", async () => {
  const backend = stubBackend([list(1)], { allow: ["a.example"], block: [] });
  render(<Lists />);
  await screen.findByText("a.example");
  backend.rules = { allow: ["a.example", "elsewhere.example"], block: [] };
  press("Remove a.example");
  expect(await screen.findByText("elsewhere.example")).toBeInTheDocument();
  expect(screen.queryByText("a.example")).not.toBeInTheDocument();

  // Already there: not a second time.
  const [allow] = ownDomains().getAllByLabelText("Domain");
  await waitFor(() =>
    expect(screen.getByRole("button", { name: "Allow domain" })).toBeEnabled(),
  );
  type(allow!, "elsewhere.example");
  press("Allow domain");
  await waitFor(() => expect(allow).toHaveValue(""));
  expect(backend.sent("PUT rules")).toEqual(
    Array(2).fill({ allow: ["elsewhere.example"], block: [] }),
  );
});

test("a refused change of the own domains leaves them as they were", async () => {
  const backend = stubBackend([list(1)], { allow: ["a.example"], block: [] });
  backend.failing.add("PUT rules");
  render(<Lists />);
  await screen.findByText("a.example");
  press("Remove a.example");
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "PUT rules failed",
  );
  expect(screen.getByText("a.example")).toBeInTheDocument();
});

test("own domains that did not load can be asked for again", async () => {
  const backend = stubBackend([list(1)], { allow: ["a.example"], block: [] });
  backend.failing.add("GET rules");
  render(<Lists />);
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "GET rules failed",
  );
  backend.failing.clear();
  press("Try again");
  expect(await screen.findByText("a.example")).toBeInTheDocument();
});

test.each([
  [
    " Evil.example",
    "evil.example is blocked by Botnets (rule evil.example)",
    "Threat",
  ],
  [
    "ads.example",
    "ads.example is blocked by Banners (rule ads.example)",
    "Ads & tracking",
  ],
  [
    "own.example",
    "own.example is blocked by your own domains (rule own.example)",
    "",
  ],
  ["good.example", "good.example is always allowed.", ""],
  ["new.example", "new.example is not on any list.", ""],
])("checks the name %s", async (name, sentence, pill) => {
  stubBackend([list(1)]);
  render(<Lists />);
  type(screen.getByLabelText("Name"), name);
  press("Check");
  // Exact: without a class there is no pill.
  const line = (await screen.findByText(sentence)).parentElement!;
  expect(line.textContent).toBe(sentence + pill);
});

test("a check without a name or an answer says so", async () => {
  const backend = stubBackend([list(1)]);
  render(<Lists />);
  press("Check");
  expect(screen.getByRole("alert")).toHaveTextContent("Enter a name");
  backend.failing.add("GET lookup?domain=x");
  type(screen.getByLabelText("Name"), "x");
  press("Check");
  await waitFor(() =>
    expect(screen.getByRole("alert")).toHaveTextContent("lookup?domain=x"),
  );
});

test("keeps the last lists while the backend is away", async () => {
  vi.useFakeTimers();
  const backend = stubBackend([list(1)]);
  render(<Lists />);
  await act(() => vi.advanceTimersByTimeAsync(0));
  backend.failing.add("GET lists");
  await act(() => vi.advanceTimersByTimeAsync(10_000));
  expect(screen.getByRole("alert")).toHaveTextContent("GET lists failed");
  expect(section("Threats")).toHaveLength(1);
});
