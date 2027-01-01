import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

import type { BlockList, DomainLookup, Policy, Rewrite, Rules } from "./api";
import { formatUntil } from "./format";
import { Lists } from "./Lists";

const list = (id: number, more: Partial<BlockList> = {}): BlockList => ({
  id,
  catalogId: `list-${id}`,
  name: `List ${id}`,
  description: "",
  url: `https://feeds.example/${id}.txt`,
  pasted: false,
  class: "threat",
  enabled: false,
  policies: [],
  routes: [],
  recommended: false,
  rules: 1000,
  updatedAt: new Date().toISOString(),
  publishedAt: null,
  error: "",
  ...more,
});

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

const lookups: Record<
  string,
  Pick<DomainLookup, "blocked" | "rule" | "source" | "class"> &
    Partial<
      Pick<
        DomainLookup,
        | "rewrite"
        | "rewriteTarget"
        | "safeSearch"
        | "keepDns"
        | "keepDnsName"
        | "keepDnsList"
        | "service"
      >
    >
> = {
  "www.clips.example": {
    blocked: false,
    rule: "",
    source: "",
    class: "",
    service: { name: "Clips", domain: "clips.example", freeUntil: null },
  },
  "www.films.example": {
    blocked: false,
    rule: "",
    source: "",
    class: "",
    service: {
      name: "Films",
      domain: "films.example",
      freeUntil: "2026-01-02T22:30:00",
    },
  },
  // The exception of a list does not lift it.
  "a.resolver.example": {
    blocked: false,
    rule: "a.resolver.example",
    source: "Known good",
    class: "",
    keepDns: "resolver.example",
    keepDnsName: "Example",
  },
  "dns.listed.example": {
    blocked: false,
    rule: "",
    source: "",
    class: "",
    keepDns: "listed.example",
    keepDnsName: "More resolvers",
    keepDnsList: true,
  },
  "listed-search.example": {
    blocked: false,
    rule: "",
    source: "",
    class: "",
    safeSearch: { action: "block", provider: "More engines", target: "" },
  },
  "blocked-resolver.example": {
    blocked: true,
    rule: "blocked-resolver.example",
    source: "Banners",
    class: "nuisance",
    keepDns: "blocked-resolver.example",
    keepDnsName: "Example",
  },
  "search.example": {
    blocked: false,
    // An own allowed domain does not lift the redirect.
    rule: "search.example",
    source: "allow",
    class: "",
    safeSearch: {
      action: "redirect",
      provider: "Example",
      target: "safe.search.example",
    },
  },
  "unsafe.example": {
    blocked: false,
    rule: "",
    source: "",
    class: "",
    safeSearch: { action: "block", provider: "", target: "" },
  },
  "blocked-search.example": {
    blocked: true,
    rule: "blocked-search.example",
    source: "Banners",
    class: "nuisance",
    safeSearch: { action: "block", provider: "", target: "" },
  },
  "rewritten-search.example": {
    blocked: false,
    rule: "",
    source: "",
    class: "",
    rewrite: ["192.168.1.10"],
    safeSearch: {
      action: "redirect",
      provider: "Example",
      target: "safe.search.example",
    },
  },
  "to-fine.example": {
    blocked: true,
    rule: "to-fine.example",
    source: "Banners",
    class: "nuisance",
    rewrite: ["new.example"],
    rewriteTarget: { blocked: false, rule: "", source: "", class: "" },
  },
  "to-evil.example": {
    blocked: false,
    rule: "",
    source: "",
    class: "",
    rewrite: ["www.evil.example"],
    rewriteTarget: {
      blocked: true,
      rule: "evil.example",
      source: "Botnets",
      class: "threat",
    },
  },
  "to-own.example": {
    blocked: false,
    rule: "",
    source: "",
    class: "",
    rewrite: ["own.example"],
    rewriteTarget: {
      blocked: true,
      rule: "own.example",
      source: "block",
      class: "",
    },
  },
  "fine.example": {
    blocked: false,
    rule: "fine.example",
    source: "Known good",
    class: "",
  },
  "nas.home.example": {
    blocked: true,
    rule: "home.example",
    source: "Banners",
    class: "nuisance",
    rewrite: ["192.168.1.10", "fd00::10"],
  },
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
    class: "nuisance",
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
    policies: [policy(1, "Default")],
    rules,
    rewrites: [] as Rewrite[],
    /** Of every pasted list. */
    content: "ads.example",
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
      const use = /^PUT policies\/(\d+)\/lists\/(\d+)$/.exec(call);
      if (use) {
        const [of, id] = [Number(use[1]), Number(use[2])];
        backend.lists = backend.lists.map((l) => {
          if (l.id !== id) return l;
          const policies = l.policies.filter((other) => other !== of);
          if (body.enabled) policies.push(of);
          return { ...l, policies, enabled: policies.length > 0 };
        });
        return none();
      }
      if (/^POST lists\/\d+\/refresh$/.test(call)) return none();
      const id = Number(/^\w+ lists\/(\d+)$/.exec(call)?.[1]);
      if (call.startsWith("PUT lists/")) {
        const { content, name, ...part } = body;
        if (content !== undefined) backend.content = content;
        if (name !== undefined) part.name = name;
        backend.lists = backend.lists.map((l) =>
          l.id === id ? { ...l, ...part } : l,
        );
        return none();
      }
      if (/^GET lists\/\d+\/content$/.test(call))
        return Response.json({ content: backend.content });
      if (call.startsWith("DELETE rewrites/")) {
        backend.rewrites = backend.rewrites.filter(
          (r) => call !== `DELETE rewrites/${r.id}`,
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
          rewrite: [],
          rewriteTarget: null,
          safeSearch: null,
          ...(lookups[domain] ?? {
            blocked: false,
            rule: "",
            source: "",
            class: "",
          }),
        });
      }
      const [, own, removed] =
        /^(?:PUT|DELETE) rules\/([^?]+)(?:\?action=(\w+))?$/.exec(call) ?? [];
      if (own) {
        // Of the action removed alone, or of both to write it anew.
        const without = (action: keyof Rules) =>
          backend.rules[action].filter(
            (d) => d !== own || (removed && removed !== action),
          );
        backend.rules = { allow: without("allow"), block: without("block") };
        if (body) backend.rules[body.action as keyof Rules].push(own);
        return none();
      }
      switch (call) {
        case "GET lists":
          return Response.json({ lists: backend.lists });
        case "GET policies":
          return Response.json({ policies: backend.policies });
        case "POST lists": {
          const added = list(99, {
            catalogId: null,
            name: body.name ?? body.url.replace("https://", ""),
            url: body.url ?? "",
            pasted: body.content !== undefined,
            class: body.class,
            enabled: true,
            rules: 0,
            updatedAt: null,
          });
          backend.lists = [...backend.lists, added];
          return Response.json(added);
        }
        case "GET rewrites":
          return Response.json({ rewrites: backend.rewrites });
        case "POST rewrites": {
          const added = { id: backend.rewrites.length + 1, ...body };
          backend.rewrites = [...backend.rewrites, added];
          return Response.json(added, { status: 201 });
        }
        case "GET rules":
          return Response.json(backend.rules);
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
/** The status line that starts with title. */
const line = async (title: string) =>
  (await screen.findByText(title)).closest<HTMLElement>(".status-line")!;
const section = (name: string) =>
  within(screen.getByRole("region", { name })).getAllByRole("listitem");
const region = (name: string) => within(screen.getByRole("region", { name }));
const ownDomains = () => region("Own domains");
/** What was sent to change the own domains. */
const ruleWrites = ({ calls }: ReturnType<typeof stubBackend>) =>
  calls.filter(({ call }) => /^(PUT|DELETE) rules/.test(call));
const nameToCheck = () => region("Check a name").getByLabelText("Name");

test("lists stand in the section of their class, enabled ones count", async () => {
  stubBackend([
    list(1, {
      name: "Botnets",
      description: "Control servers.",
      enabled: true,
      recommended: true,
      rules: 1_800_000,
      publishedAt: new Date(Date.now() - 9.5 * 3_600_000).toISOString(),
    }),
    list(2, { name: "Phishing", updatedAt: null }),
    list(3, {
      name: "Banners",
      class: "nuisance",
      enabled: true,
      rules: 40_000,
    }),
    list(4, { name: "Trackers", class: "nuisance" }),
  ]);
  render(<Lists />);
  expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Lists");
  expect(
    await screen.findByText(/^2 lists on, 1\.84M rules\.$/),
  ).toBeInTheDocument();

  const [botnets, phishing] = section("Threats");
  expect(botnets).toHaveTextContent("Control servers.");
  expect(botnets).toHaveTextContent("feeds.example");
  expect(botnets).toHaveTextContent("Recommended");
  expect(botnets).toHaveTextContent("1,800,000 rules");
  expect(botnets).toHaveTextContent("Source updated 9 hours ago");
  expect(botnets).toHaveTextContent("Downloaded just now");
  expect(phishing).not.toHaveTextContent("Source updated");
  expect(phishing).toHaveTextContent("Not loaded yet");
  expect(phishing).not.toHaveTextContent("Recommended");
  expect(section("Nuisance")).toHaveLength(2);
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
    list(3, { recommended: true, class: "nuisance" }),
  ]);
  render(<Lists />);
  const none = await line("No list is on");
  expect(none).toHaveTextContent(
    "Nothing is blocked and no threat can be detected",
  );
  expect(none.querySelector(".dot")).toHaveClass("warn");
  expect(
    screen.getByRole("heading", { level: 1, name: "Lists" }),
  ).toBeInTheDocument();
  press("Enable recommended lists");
  expect(await screen.findByText(/^2 lists on/)).toBeInTheDocument();
  expect(screen.queryByText("No list is on")).not.toBeInTheDocument();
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
  await line("No list is on");
  press("Enable recommended lists");
  expect(await screen.findByText(/^1 list on/)).toBeInTheDocument();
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
  expect(screen.getByText("No list is on")).toBeInTheDocument();
  open();
  expect(await screen.findByText(/^1 list on/)).toBeInTheDocument();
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
  await screen.findByText(/^2 lists on/);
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
  await line("No list is on");
  const url = screen.getByLabelText("URL");
  type(url, "ftp://my.example/list.txt");
  press("Add list");
  expect(screen.getByRole("alert")).toHaveTextContent("http:// or https://");
  expect(backend.sent("POST lists")).toEqual([]);

  type(url, " https://my.example/list.txt ");
  const name = screen.getByLabelText("Name, shown in the query log");
  type(name, "  ");
  press("Add list");
  expect(screen.getByRole("alert")).toHaveTextContent("Enter a name.");
  expect(backend.sent("POST lists")).toEqual([]);

  backend.failing.add("POST lists");
  type(name, "My trackers");
  fireEvent.change(screen.getByLabelText("Class"), {
    target: { value: "nuisance" },
  });
  press("Add list");
  await waitFor(() =>
    expect(screen.getByRole("alert")).toHaveTextContent("POST lists failed"),
  );
  expect(url).not.toHaveValue("");

  backend.failing.clear();
  press("Add list");
  expect(
    await screen.findByRole("switch", { name: "Enable My trackers" }),
  ).toBeChecked();
  expect(section("Nuisance")).toHaveLength(1);
  expect(url).toHaveValue("");
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  expect(backend.sent("POST lists")).toEqual(
    Array(2).fill({
      url: "https://my.example/list.txt",
      class: "nuisance",
      name: "My trackers",
    }),
  );
});

test("exceptions have their own section and block nothing by themselves", async () => {
  stubBackend([
    list(1, { recommended: true }),
    list(2, { name: "Known good", class: "allow", enabled: true }),
  ]);
  render(<Lists />);
  expect(await line("Only exceptions are on")).toHaveTextContent(
    "Nothing is blocked and no threat can be detected",
  );
  expect(
    screen.getByRole("button", { name: "Enable recommended lists" }),
  ).toBeInTheDocument();
  expect(section("Exceptions")).toHaveLength(1);
  expect(section("Threats")).toHaveLength(1);
  expect(region("Nuisance").getByText("No list here yet.")).toBeVisible();
  const heads = screen
    .getAllByRole("heading", { level: 2 })
    .map((head) => head.textContent);
  expect(heads.indexOf("Exceptions")).toBe(heads.indexOf("Nuisance") + 1);
});

test("lists of resolvers and of search engines have one switch for all profiles", async () => {
  const backend = stubBackend([
    list(1, { name: "More resolvers", class: "resolvers" }),
    list(2, { name: "More engines", class: "engines" }),
  ]);
  backend.policies = [policy(1, "Default"), policy(2, "Kids")];
  render(<Lists />);
  await line("No list is on");
  expect(
    region("Encrypted DNS").getByText(/profiles with "DNS stays here" refuse/),
  ).toBeInTheDocument();
  expect(
    region("Search engines").getByText(/profiles with Safe Search block/),
  ).toBeInTheDocument();
  for (const [id, title, name] of [
    [1, "Encrypted DNS", "More resolvers"],
    [2, "Search engines", "More engines"],
  ] as const) {
    expect(section(title)).toHaveLength(1);
    const toggle = region(title).getByRole("switch");
    expect(toggle).toHaveAccessibleName(`Enable ${name}`);
    expect(toggle).not.toBeChecked();
    expect(region(title).queryByRole("group")).not.toBeInTheDocument();
    expect(screen.getByText(name)).not.toHaveClass("text-muted");
    fireEvent.click(toggle);
    await waitFor(() =>
      expect(backend.sent(`PUT lists/${id}`)).toEqual([{ enabled: true }]),
    );
    // Neither finds a threat or a nuisance.
    expect(await line("No threat or nuisance list is on")).toHaveTextContent(
      "No nuisances are blocked and no threat can be detected",
    );
    expect(toggle).toBeChecked();
  }
  expect(
    backend.calls.filter(({ call }) => call.startsWith("PUT policies/")),
  ).toEqual([]);
});

test.each([
  ["resolvers", "Encrypted DNS"],
  ["engines", "Search engines"],
])("adds own lists of the class %s", async (listClass, title) => {
  const backend = stubBackend([list(1)]);
  render(<Lists />);
  await line("No list is on");
  type(screen.getByLabelText("Class"), listClass);
  expect(screen.getByLabelText("Class")).toHaveDisplayValue(title);
  type(screen.getByLabelText("URL"), "https://my.example/list.txt");
  type(screen.getByLabelText("Name, shown in the query log"), "Theirs");
  press("Add list");
  await region(title).findByRole("switch", { name: "Enable Theirs" });
  press("Paste or upload");
  type(screen.getByLabelText(pasteLabel), "one.example");
  type(screen.getByLabelText("Name, shown in the query log"), "Mine");
  press("Add list");
  await region(title).findByRole("switch", { name: "Enable Mine" });
  expect(backend.sent("POST lists")).toEqual([
    { url: "https://my.example/list.txt", class: listClass, name: "Theirs" },
    { content: "one.example", class: listClass, name: "Mine" },
  ]);
});

const pasteLabel = "List, one entry per line";
/** A file whose size does not follow from its text. */
const file = (text: string, size = text.length) =>
  Object.defineProperties(new File([], "my.txt"), {
    size: { value: size },
    text: { value: async () => text },
  });

test("adds a pasted list of exceptions with a name", async () => {
  const backend = stubBackend([list(1)]);
  render(<Lists />);
  await line("No list is on");
  press("Add list");
  expect(screen.getByRole("alert")).toHaveTextContent("http://");
  press("Paste or upload");
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  expect(screen.queryByLabelText("URL")).not.toBeInTheDocument();
  press("Add list");
  expect(screen.getByRole("alert")).toHaveTextContent("Paste the list");
  const field = screen.getByLabelText(pasteLabel);
  type(field, "é".repeat(1024 * 1024 + 1));
  press("Add list");
  expect(screen.getByRole("alert")).toHaveTextContent("larger than 2 MiB");

  type(field, "shop.example\nbank.example\n");
  type(screen.getByLabelText("Name, shown in the query log"), " Known good ");
  type(screen.getByLabelText("Class"), "allow");
  expect(screen.getByLabelText("Class")).toHaveDisplayValue("Exceptions");
  press("Add list");
  await screen.findByRole("switch", { name: "Enable Known good" });
  expect(backend.sent("POST lists")).toEqual([
    {
      content: "shop.example\nbank.example\n",
      class: "allow",
      name: "Known good",
    },
  ]);
  const [row] = section("Exceptions");
  expect(within(row!).getByText("Pasted")).toBeInTheDocument();
  expect(row).not.toHaveTextContent("Not loaded yet");
  expect(field).toHaveValue("");
  expect(screen.getByLabelText("Name, shown in the query log")).toHaveValue("");
});

test("reads a chosen file into the field, unless it is too large", async () => {
  stubBackend([list(1)]);
  render(<Lists />);
  await line("No list is on");
  press("Paste or upload");
  const picker = screen.getByLabelText("Choose file");
  const field = screen.getByLabelText(pasteLabel);
  fireEvent.change(picker, {
    target: { files: [file("a.example", 2 * 1024 * 1024 + 1)] },
  });
  expect(screen.getByRole("alert")).toHaveTextContent("larger than 2 MiB");
  expect(field).toHaveValue("");
  fireEvent.change(picker, { target: { files: [file("a.example")] } });
  await waitFor(() => expect(field).toHaveValue("a.example"));
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

test("renames an own list, never to nothing", async () => {
  const name = "my.example/list.txt";
  const backend = stubBackend([
    list(1),
    list(2, { catalogId: null, name, url: `https://${name}` }),
  ]);
  render(<Lists />);
  await line("No list is on");
  expect(
    screen.queryByRole("button", { name: "Rename List 1" }),
  ).not.toBeInTheDocument();
  expect(
    screen.queryByRole("button", { name: `Edit ${name}` }),
  ).not.toBeInTheDocument();
  const field = () => screen.getByLabelText(/^New name/);

  // Unchanged: a derived name stays one.
  press(`Rename ${name}`);
  expect(field()).toHaveValue(name);
  expect(field()).toHaveFocus();
  expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  press("Cancel");
  expect(screen.queryByLabelText(/^New name/)).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: `Rename ${name}` })).toHaveFocus();
  expect(backend.sent("PUT lists/2")).toEqual([]);

  press(`Rename ${name}`);
  type(field(), " Mine ");
  backend.failing.add("PUT lists/2");
  press("Save");
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "PUT lists/2 failed",
  );
  backend.failing.clear();
  press("Save");
  // The host says what the name no longer does.
  expect(await screen.findByText("my.example")).toBeInTheDocument();
  press("Rename Mine");
  type(field(), "  ");
  press("Save");
  expect(screen.getByRole("alert")).toHaveTextContent("Enter a name.");
  expect(backend.sent("PUT lists/2")).toEqual([
    { name: "Mine" },
    { name: "Mine" },
  ]);
});

test("edits the content of a pasted list", async () => {
  const backend = stubBackend([
    list(2, { catalogId: null, name: "Mine", url: "", pasted: true }),
  ]);
  render(<Lists />);
  await line("No list is on");
  backend.failing.add("GET lists/2/content");
  press("Edit Mine");
  expect(await screen.findByRole("alert")).toHaveTextContent("content failed");
  press("Edit Mine");
  backend.failing.clear();
  press("Edit Mine");
  const field = await screen.findByLabelText(pasteLabel);
  expect(field).toHaveValue("ads.example");
  expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  type(field, " ");
  press("Save");
  expect(screen.getByRole("alert")).toHaveTextContent("Paste the list");
  type(field, "ads.example\nmore.example");
  press("Save");
  await waitFor(() => expect(field).not.toBeInTheDocument());
  expect(backend.sent("PUT lists/2")).toEqual([
    { content: "ads.example\nmore.example" },
  ]);
  press("Edit Mine");
  expect(await screen.findByLabelText(pasteLabel)).toHaveValue(
    "ads.example\nmore.example",
  );
  press("Cancel");
  expect(screen.queryByLabelText(pasteLabel)).not.toBeInTheDocument();
});

test("adds and removes a rewrite", async () => {
  const backend = stubBackend([list(1)]);
  render(<Lists />);
  const rewrites = region("Rewrites");
  expect(await rewrites.findByText("No rewrite yet.")).toBeInTheDocument();
  expect(
    rewrites.getByText(
      "A rewritten name answers only what is set here; it wins over every list. A name as the answer is still checked against the lists.",
    ),
  ).toBeInTheDocument();
  const name = rewrites.getByLabelText("Name");
  const answer = rewrites.getByLabelText(/^Answer/);
  type(name, "nas.home.example");
  press("Add rewrite");
  expect(rewrites.getByRole("alert")).toHaveTextContent("a name and an answer");
  expect(backend.sent("POST rewrites")).toEqual([]);

  type(answer, " 192.168.1.10 ");
  backend.failing.add("POST rewrites");
  press("Add rewrite");
  await waitFor(() =>
    expect(rewrites.getByRole("alert")).toHaveTextContent(
      "POST rewrites failed",
    ),
  );
  expect(name).toHaveValue("nas.home.example");
  backend.failing.clear();
  press("Add rewrite");
  const row = await rewrites.findByRole("row", { name: /^nas\.home\.example/ });
  expect(row).toHaveTextContent("192.168.1.10");
  expect(name).toHaveValue("");
  expect(answer).toHaveValue("");
  expect(backend.sent("POST rewrites")[1]).toEqual({
    domain: "nas.home.example",
    answer: "192.168.1.10",
  });

  press("Remove nas.home.example to 192.168.1.10");
  expect(rewrites.getByText("Remove this rewrite?")).toBeInTheDocument();
  press("Yes");
  expect(await rewrites.findByText("No rewrite yet.")).toBeInTheDocument();
  expect(backend.sent("DELETE rewrites/1")).toHaveLength(1);
});

test("only a list with a URL that is on can be updated now", async () => {
  stubBackend([
    list(1, { enabled: true }),
    list(2),
    list(3, { enabled: true, catalogId: null }),
    list(4, { enabled: true, catalogId: null, url: "", pasted: true }),
  ]);
  render(<Lists />);
  await screen.findByText(/^3 lists on/);
  expect(
    screen
      .getAllByRole("button", { name: /^Update now/ })
      .map((button) => button.getAttribute("aria-label")),
  ).toEqual(["Update now: List 1", "Update now: List 3"]);
});

describe("Update now", () => {
  const refresh = "POST lists/1/refresh";
  const idle = () => screen.queryByRole("button", { name: /^Update now/ });
  const pending = () => screen.queryByRole("button", { name: /^Updating/ });
  const pass = async (ms: number) => {
    await act(() => vi.advanceTimersByTimeAsync(ms));
    // An answer takes a few turns after the timer that asked for it.
    for (let i = 0; i < 5; i++) await act(() => vi.advanceTimersByTimeAsync(0));
  };
  const start = async (more: Partial<BlockList> = {}) => {
    vi.useFakeTimers();
    const backend = stubBackend([list(1, { enabled: true, ...more })]);
    const view = render(<Lists />);
    await pass(0);
    return { backend, ...view };
  };

  test("is pending until the download shows", async () => {
    const { backend } = await start();
    press("Update now: List 1");
    await pass(0);
    expect(backend.sent(refresh)).toEqual([undefined]);
    expect(pending()).toBeDisabled();
    // Not through at the first look, but at the page's next one.
    await pass(2_000);
    expect(backend.sent("GET lists")).toHaveLength(2);
    expect(pending()).toBeDisabled();
    backend.lists = [
      { ...backend.lists[0]!, updatedAt: new Date().toISOString() },
    ];
    await pass(10_000);
    expect(backend.sent("GET lists")).toHaveLength(3);
    expect(pending()).not.toBeInTheDocument();
    expect(idle()).toBeEnabled();
  });

  test("ends with a failed download, which is shown", async () => {
    const { backend } = await start();
    press("Update now: List 1");
    backend.lists = [{ ...backend.lists[0]!, error: "timeout" }];
    await pass(2_000);
    expect(screen.getByText(/^Last download failed: timeout/)).toBeVisible();
    expect(idle()).toBeEnabled();
  });

  test("ends by itself when nothing changes", async () => {
    const { backend } = await start({ error: "timeout" });
    press("Update now: List 1");
    await pass(29_000);
    expect(pending()).toBeDisabled();
    await pass(1_000);
    expect(idle()).toBeEnabled();
    expect(backend.sent(refresh)).toHaveLength(1);
  });

  test("says why it was refused", async () => {
    const { backend } = await start();
    backend.failing.add(refresh);
    press("Update now: List 1");
    await pass(0);
    expect(screen.getByRole("alert")).toHaveTextContent(`${refresh} failed`);
    expect(idle()).toBeEnabled();
  });

  test("leaves no timer behind", async () => {
    const { unmount } = await start();
    press("Update now: List 1");
    await pass(0);
    expect(pending()).toBeInTheDocument();
    unmount();
    expect(vi.getTimerCount()).toBe(0);
  });
});

test("removes an own list after asking, never one of the catalogue", async () => {
  const name = "my.example/list.txt";
  const backend = stubBackend([
    list(1),
    list(2, { catalogId: null, name, url: `https://${name}` }),
  ]);
  render(<Lists />);
  await line("No list is on");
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

test("own domains are sent one at a time and stand on one list only", async () => {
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
  expect(ruleWrites(backend)).toEqual([]);

  type(allow!, " B.Example ");
  press("Allow domain");
  await waitFor(() => expect(allow).toHaveValue(""));
  expect(screen.getAllByText("b.example")).toHaveLength(1);

  type(block!, "a.example");
  press("Block domain");
  await waitFor(() => expect(block).toHaveValue(""));
  press("Remove c.example");
  await waitFor(() =>
    expect(screen.queryByText("c.example")).not.toBeInTheDocument(),
  );
  expect(ruleWrites(backend)).toEqual([
    { call: "PUT rules/b.example", body: { action: "allow" } },
    { call: "PUT rules/a.example", body: { action: "block" } },
    { call: "DELETE rules/c.example?action=block", body: undefined },
  ]);
  expect(backend.rules).toEqual({
    allow: ["b.example"],
    block: ["a.example"],
  });
});

test("a domain goes without its root dot", async () => {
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
  expect(ruleWrites(backend)).toEqual([
    { call: "PUT rules/shop.example", body: { action: "block" } },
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
  expect(ruleWrites(backend)).toEqual([
    { call: "DELETE rules/a.example?action=allow", body: undefined },
  ]);
  expect(backend.rules.allow).toEqual(["elsewhere.example"]);
});

test("a domain blocked meanwhile is not removed as an allowed one", async () => {
  const backend = stubBackend([list(1)], { allow: ["a.example"], block: [] });
  render(<Lists />);
  await screen.findByText("a.example");
  backend.rules = { allow: [], block: ["a.example"] };
  press("Remove a.example");
  await waitFor(() =>
    expect(screen.getByText("a.example").closest(".panel")).toHaveTextContent(
      "Always blocked",
    ),
  );
  expect(backend.rules.block).toEqual(["a.example"]);
});

test("a stored change shows though the own domains do not load anew", async () => {
  const backend = stubBackend([list(1)], {
    allow: ["a.example", "c.example"],
    block: ["b.example"],
  });
  render(<Lists />);
  await screen.findByText("a.example");
  backend.failing.add("GET rules");
  const [allow] = ownDomains().getAllByLabelText("Domain");
  type(allow!, "b.example");
  press("Allow domain");
  expect(await ownDomains().findByRole("alert")).toHaveTextContent(
    "GET rules failed",
  );
  // It is no failed change: the field is empty and both panels are right.
  expect(allow).toHaveValue("");
  const domains = () =>
    ownDomains()
      .queryAllByRole("listitem")
      .map((item) => item.firstChild!.textContent);
  expect(domains()).toEqual(["a.example", "b.example", "c.example"]);
  press("Remove a.example");
  await waitFor(() => expect(domains()).toEqual(["b.example", "c.example"]));
  expect(await ownDomains().findByRole("alert")).toHaveTextContent(
    "GET rules failed",
  );

  backend.failing.clear();
  backend.rules.block.push("elsewhere.example");
  press("Try again");
  expect(await screen.findByText("elsewhere.example")).toBeInTheDocument();
  expect(ownDomains().queryByRole("alert")).not.toBeInTheDocument();
});

test("a refused change of the own domains leaves them as they were", async () => {
  const backend = stubBackend([list(1)], { allow: ["a.example"], block: [] });
  backend.failing.add("DELETE rules/a.example?action=allow");
  render(<Lists />);
  await screen.findByText("a.example");
  press("Remove a.example");
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "DELETE rules/a.example?action=allow failed",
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
    "Nuisance",
  ],
  [
    "own.example",
    "own.example is blocked by your own domains (rule own.example)",
    "",
  ],
  ["good.example", "good.example is always allowed.", ""],
  ["new.example", "new.example is not on any list.", ""],
  [
    "a.resolver.example",
    `Refused by this profile's "DNS stays here": resolver.example is Example's encrypted DNS.`,
    "",
  ],
  [
    "www.clips.example",
    "www.clips.example is blocked by this profile: it belongs to Clips.",
    "",
  ],
  [
    "www.films.example",
    `Films is in a free time until ${formatUntil("2026-01-02T22:30:00")}. www.films.example is not on any list.`,
    "",
  ],
  [
    "blocked-resolver.example",
    "blocked-resolver.example is blocked by Banners (rule blocked-resolver.example)",
    "Nuisance",
  ],
  [
    "fine.example",
    "fine.example is allowed by Known good (rule fine.example)",
    "",
  ],
  [
    "nas.home.example",
    "nas.home.example is rewritten to 192.168.1.10, fd00::10. Lists do not apply.",
    "",
  ],
  [
    "to-fine.example",
    "to-fine.example is rewritten to new.example, which is not blocked.",
    "",
  ],
  [
    "to-evil.example",
    "to-evil.example is rewritten to www.evil.example, which is blocked by Botnets (rule evil.example).",
    "",
  ],
  [
    "to-own.example",
    "to-own.example is rewritten to own.example, which is blocked by your own domains (rule own.example).",
    "",
  ],
  [
    "search.example",
    "search.example is answered with Example's Safe Search address (safe.search.example).",
    "",
  ],
  [
    "dns.listed.example",
    `Refused by this profile's "DNS stays here": listed.example is on the list More resolvers.`,
    "",
  ],
  [
    "listed-search.example",
    "listed-search.example is blocked by Safe Search: it is on the list More engines.",
    "",
  ],
  [
    "unsafe.example",
    "unsafe.example is blocked by Safe Search: this search engine has no safe mode that can be enforced.",
    "",
  ],
  [
    "blocked-search.example",
    "blocked-search.example is blocked by Banners (rule blocked-search.example)",
    "Nuisance",
  ],
  [
    "rewritten-search.example",
    "rewritten-search.example is rewritten to 192.168.1.10. Lists do not apply.",
    "",
  ],
])("checks the name %s", async (name, sentence, pill) => {
  stubBackend([list(1)]);
  render(<Lists />);
  type(nameToCheck(), name);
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
  type(nameToCheck(), "x");
  press("Check");
  await waitFor(() =>
    expect(screen.getByRole("alert")).toHaveTextContent("lookup?domain=x"),
  );
});

const ofEachClass = () => [
  list(1, { name: "Botnets", enabled: true }),
  list(2, { name: "Banners", class: "nuisance", enabled: true, policies: [1] }),
  list(3, { name: "Known good", class: "allow", enabled: true, policies: [2] }),
];

test("with one profile every list has one switch and no profile shows", async () => {
  const backend = stubBackend(ofEachClass());
  render(<Lists />);
  await screen.findByText(/^3 lists on/);
  expect(
    screen.getAllByRole("switch").map((s) => s.getAttribute("aria-label")),
  ).toEqual(["Enable Botnets", "Enable Banners", "Enable Known good"]);
  expect(screen.queryByText("Default")).not.toBeInTheDocument();
  expect(screen.queryByLabelText("Profile")).not.toBeInTheDocument();
  expect(screen.queryByText(/every profile/)).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("switch", { name: "Enable Banners" }));
  await screen.findByText(/^2 lists on/);
  expect(backend.sent("PUT lists/2")).toEqual([{ enabled: false }]);
});

test("with two profiles nuisance and exceptions lists have a switch for each", async () => {
  const backend = stubBackend(ofEachClass());
  backend.policies = [policy(1, "Default"), policy(2, "Kids")];
  render(<Lists />);
  await screen.findByText(/^3 lists on/);
  expect(
    screen
      .getAllByRole("switch")
      .map((s) => [
        s.getAttribute("aria-label"),
        s.getAttribute("aria-checked"),
      ]),
  ).toEqual([
    ["Enable Botnets", "true"],
    ["Enable Banners for Default", "true"],
    ["Enable Banners for Kids", "false"],
    ["Enable Known good for Default", "false"],
    ["Enable Known good for Kids", "true"],
  ]);
  expect(screen.getByText(/Both count for every profile/)).toBeInTheDocument();

  const kids = screen.getByRole("switch", { name: "Enable Banners for Kids" });
  // The name beside it switches as well.
  fireEvent.click(within(kids.closest("label")!).getByText("Kids"));
  expect(kids).toBeChecked();
  await waitFor(() => expect(kids).toBeEnabled());
  fireEvent.click(
    screen.getByRole("switch", { name: "Enable Known good for Kids" }),
  );
  expect(await screen.findByText(/^2 lists on/)).toBeInTheDocument();
  expect(kids).toBeChecked();
  expect(backend.sent("PUT policies/2/lists/2")).toEqual([{ enabled: true }]);
  expect(backend.sent("PUT policies/2/lists/3")).toEqual([{ enabled: false }]);

  fireEvent.click(screen.getByRole("switch", { name: "Enable Botnets" }));
  expect(await screen.findByText(/^1 list on/)).toBeInTheDocument();
  expect(backend.sent("PUT lists/1")).toEqual([{ enabled: false }]);
});

test("a profile's switch goes back when the call fails", async () => {
  const backend = stubBackend(ofEachClass());
  backend.policies = [policy(1, "Default"), policy(2, "Kids")];
  backend.failing.add("PUT policies/1/lists/2");
  render(<Lists />);
  const toggle = await screen.findByRole("switch", {
    name: "Enable Banners for Default",
  });
  fireEvent.click(toggle);
  expect(toggle).not.toBeChecked();
  expect(await screen.findByRole("alert")).toHaveTextContent("lists/2 failed");
  expect(toggle).toBeChecked();
});

test("checks a name for the chosen profile", async () => {
  const backend = stubBackend(ofEachClass());
  backend.policies = [policy(1, "Default"), policy(2, "Kids")];
  render(<Lists />);
  const choice = await screen.findByLabelText("Profile");
  expect(choice).toHaveDisplayValue("Default");
  type(nameToCheck(), "ads.example");
  press("Check");
  await screen.findByText(/^ads\.example is blocked/);
  type(choice, "2");
  // It was about the other one.
  expect(screen.queryByText(/^ads\.example is/)).not.toBeInTheDocument();
  press("Check");
  await screen.findByText(/^ads\.example is blocked/);
  expect(backend.sent("GET lookup?domain=ads.example&policy=1")).toHaveLength(
    1,
  );
  expect(backend.sent("GET lookup?domain=ads.example&policy=2")).toHaveLength(
    1,
  );
  // It may be on one that only the other profile uses.
  type(nameToCheck(), "new.example");
  press("Check");
  expect(
    await screen.findByText(
      "new.example is not on any list this profile uses.",
    ),
  ).toBeInTheDocument();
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
