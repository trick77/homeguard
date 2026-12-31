import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

import type { DnsRoute, NewDnsRoute } from "./api";
import { DnsRoutes } from "./DnsRoutes";

const route = (id: number, more: Partial<DnsRoute> = {}): DnsRoute => ({
  id,
  name: `Route ${id}`,
  domains: [`site${id}.example`],
  lists: [],
  upstreams: [
    { id: 10 * id, address: `tls://192.0.2.${id}:853`, usual: false },
  ],
  failedSince: null,
  noEffect: false,
  ...more,
});

const lists = [
  { id: 1, catalogId: "oisd-nsfw", name: "oisd nsfw", class: "nuisance" },
  { id: 2, catalogId: "other", name: "Other", class: "nuisance" },
  { id: 3, catalogId: "bad", name: "Bad hosts", class: "threat" },
];

function stubBackend(routes: DnsRoute[]) {
  const backend = {
    routes,
    refusal: "",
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
      if (call === "GET lists") return Response.json({ lists });
      if (call === "GET upstreams")
        return Response.json({
          upstreams: [{ id: 1, address: "https://8.8.8.8/dns-query" }],
        });
      if (call === "GET dns-routes")
        return Response.json({ routes: backend.routes });
      if (backend.refusal)
        return Response.json({ error: backend.refusal }, { status: 400 });
      if (call === "PUT dns-routes/order") {
        backend.routes = (body as { ids: number[] }).ids.map((id) =>
          backend.routes.find((r) => r.id === id)!,
        );
        return none();
      }
      if (call === "POST dns-routes") {
        const added = route(9, { name: (body as NewDnsRoute).name });
        backend.routes = [...backend.routes, added];
        return Response.json(added, { status: 201 });
      }
      if (init.method === "DELETE")
        backend.routes = backend.routes.filter(
          ({ id }) => call !== `DELETE dns-routes/${id}`,
        );
      return none();
    }),
  );
  return backend;
}

const press = (name: string) =>
  fireEvent.click(screen.getByRole("button", { name }));
const type = (label: string | RegExp, value: string) =>
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
const names = () =>
  screen.getAllByText(/^Route \d$/).map((name) => name.textContent);

test("adds a route, with nothing chosen beforehand", async () => {
  const backend = stubBackend([]);
  render(<DnsRoutes restored={0} />);
  fireEvent.click(await screen.findByRole("button", { name: "Add route" }));
  expect(screen.getByLabelText("Route name")).toHaveValue("");
  type("Route name", "Sensitive sites");
  const adult = await screen.findByRole("switch", { name: "Route oisd nsfw" });
  expect(adult).not.toBeChecked();
  fireEvent.click(adult);
  expect(screen.getByRole("switch", { name: "Route Other" })).not.toBeChecked();
  // A threat is blocked, never routed.
  expect(
    screen.queryByRole("switch", { name: "Route Bad hosts" }),
  ).not.toBeInTheDocument();

  type("Or another resolver's address", "tls://192.0.2.7");
  press("Add another");
  type("Or another resolver's address", " https://192.0.2.8/dns-query ");
  press("Save");
  await waitFor(() =>
    expect(backend.sent("POST dns-routes")).toEqual([
      {
        name: "Sensitive sites",
        domains: [],
        lists: [1],
        upstreams: [
          { address: "tls://192.0.2.7" },
          // Typed and not added yet, so it counts too.
          { address: "https://192.0.2.8/dns-query" },
        ],
      },
    ]),
  );
  expect(await screen.findByText("Sensitive sites")).toBeInTheDocument();
  expect(screen.queryByLabelText("Route name")).not.toBeInTheDocument();
});

test("offers public resolvers, each once", async () => {
  const backend = stubBackend([
    route(1, {
      upstreams: [{ id: 10, address: "tls://9.9.9.9:853", usual: false }],
    }),
  ]);
  render(<DnsRoutes restored={0} />);
  fireEvent.click(
    await screen.findByRole("button", { name: "Edit route Route 1" }),
  );
  expect(screen.getByRole("button", { name: "Add Quad9" })).toBeDisabled();
  // It would see the routed names all the same.
  await waitFor(() =>
    expect(screen.getByRole("button", { name: "Add Google" })).toBeDisabled(),
  );
  type("Or another resolver's address", "tls://192.0.2.7");
  press("Add Cloudflare");
  expect(screen.getByRole("button", { name: "Add Cloudflare" })).toBeDisabled();
  press("Save");
  await waitFor(() =>
    expect(backend.sent("PUT dns-routes/1")).toMatchObject([
      {
        upstreams: [
          { id: 10 },
          { address: "tls://192.0.2.7" },
          { address: "tls://1.1.1.1" },
        ],
      },
    ]),
  );
});

test("a public resolver that is typed and clicked counts once", async () => {
  const backend = stubBackend([]);
  render(<DnsRoutes restored={0} />);
  fireEvent.click(await screen.findByRole("button", { name: "Add route" }));
  type("Route name", "Clinic");
  type(/^Domains/, "a.example");
  type("Or another resolver's address", "tls://9.9.9.9");
  press("Add Quad9");
  press("Save");
  await waitFor(() =>
    expect(backend.sent("POST dns-routes")).toMatchObject([
      { upstreams: [{ address: "tls://9.9.9.9" }] },
    ]),
  );
});

test("says what is missing, and why the server refused", async () => {
  const backend = stubBackend([]);
  render(<DnsRoutes restored={0} />);
  fireEvent.click(await screen.findByRole("button", { name: "Add route" }));
  await screen.findByRole("switch", { name: "Route Other" });
  const says = (problem: string) => {
    press("Save");
    expect(screen.getByRole("alert")).toHaveTextContent(problem);
  };
  type(/^Domains/, " ");
  says("Enter a name.");
  type("Route name", "Clinic");
  says("Choose a list or enter a domain.");
  type(/^Domains/, "a.example, b.example\nc.example");
  says("Enter a resolver.");
  expect(backend.sent("POST dns-routes")).toEqual([]);

  backend.refusal = "The upstream did not answer.";
  type("Or another resolver's address", "tls://192.0.2.7");
  press("Save");
  await waitFor(() =>
    expect(screen.getByRole("alert")).toHaveTextContent(backend.refusal),
  );
  expect(screen.getByLabelText("Route name")).toHaveValue("Clinic");
  expect(backend.sent("POST dns-routes")).toEqual([
    {
      name: "Clinic",
      domains: ["a.example", "b.example", "c.example"],
      lists: [],
      upstreams: [{ address: "tls://192.0.2.7" }],
    },
  ]);
});

test("a change keeps the resolvers it has by their id", async () => {
  const backend = stubBackend([
    route(1, {
      upstreams: [
        { id: 10, address: "https://192.0.2.1", usual: false },
        { id: 11, address: "https://192.0.2.1", usual: false },
        { id: 12, address: "tls://192.0.2.3:853", usual: false },
      ],
    }),
  ]);
  render(<DnsRoutes restored={0} />);
  fireEvent.click(
    await screen.findByRole("button", { name: "Edit route Route 1" }),
  );
  expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  press("Move up resolver 3, tls://192.0.2.3:853");
  press("Take out resolver 1, https://192.0.2.1");
  press("Save");
  await waitFor(() =>
    expect(backend.sent("PUT dns-routes/1")).toEqual([
      {
        name: "Route 1",
        domains: ["site1.example"],
        lists: [],
        upstreams: [{ id: 12 }, { id: 11 }],
      },
    ]),
  );
  await waitFor(() =>
    expect(
      screen.getByRole("button", { name: "Edit route Route 1" }),
    ).toHaveFocus(),
  );
});

test("moves and removes routes", async () => {
  const backend = stubBackend([route(1), route(2)]);
  render(<DnsRoutes restored={0} />);
  await screen.findByText("Route 1");
  press("Move down route Route 1");
  await waitFor(() => expect(names()).toEqual(["Route 2", "Route 1"]));
  expect(backend.sent("PUT dns-routes/order")).toEqual([{ ids: [2, 1] }]);
  await waitFor(() =>
    expect(
      screen.getByRole("button", { name: "Remove route Route 2" }),
    ).toBeEnabled(),
  );
  press("Remove route Route 2");
  press("Yes");
  await waitFor(() => expect(names()).toEqual(["Route 1"]));
});

test("a refused move goes back", async () => {
  const backend = stubBackend([route(1), route(2)]);
  render(<DnsRoutes restored={0} />);
  await screen.findByText("Route 1");
  backend.refusal = "No.";
  press("Move down route Route 1");
  expect(await screen.findByRole("alert")).toHaveTextContent("No.");
  expect(names()).toEqual(["Route 1", "Route 2"]);
});

const list: DnsRoute["lists"][number] = {
  id: 1,
  name: "Adult",
  loaded: true,
  error: "",
  blockedIn: [],
  unfit: false,
};

test("a list that is no longer one for a route can be taken out", async () => {
  const backend = stubBackend([
    route(1, { lists: [{ ...list, id: 3, name: "Bad hosts", unfit: true }] }),
    route(2, { domains: [] }),
  ]);
  render(<DnsRoutes restored={0} />);
  expect(
    await screen.findByText(/^Bad hosts is no longer an ads & tracking list/),
  ).toBeInTheDocument();
  expect(screen.getByText(/^Its lists are gone/)).toBeInTheDocument();
  press("Edit route Route 1");
  fireEvent.click(
    await screen.findByRole("switch", { name: "Route Bad hosts" }),
  );
  press("Save");
  await waitFor(() =>
    expect(backend.sent("PUT dns-routes/1")).toEqual([
      {
        name: "Route 1",
        domains: ["site1.example"],
        lists: [],
        upstreams: [{ id: 10 }],
      },
    ]),
  );
});

test("says what keeps a route from doing its work", async () => {
  stubBackend([
    route(1, {
      failedSince: new Date().toISOString(),
      lists: [{ ...list, loaded: false, error: "not found" }],
      upstreams: [{ id: 1, address: "tls://192.0.2.1:853", usual: true }],
    }),
    route(2, { lists: [{ ...list, blockedIn: ["Kids", "Guests"] }] }),
    route(3, {
      lists: [{ ...list, blockedIn: ["Default"] }],
      noEffect: true,
    }),
    route(4),
  ]);
  render(<DnsRoutes restored={0} />);
  const row = (name: string) => within(screen.getByText(name).closest("li")!);
  await screen.findByText("Route 1");
  const first = row("Route 1");
  expect(first.getByText("Not answering")).toBeInTheDocument();
  expect(first.getByText(/its names do not resolve/)).toBeInTheDocument();
  expect(
    first.getByText(/^Adult is not loaded yet \(not found\)/),
  ).toBeInTheDocument();
  expect(first.getByText(/keeps nothing from it/)).toBeInTheDocument();
  expect(
    row("Route 2").getByText("Adult is blocked in: Kids, Guests"),
  ).toBeInTheDocument();
  expect(
    row("Route 3").getByText(
      "Blocked in every profile, this route has no effect.",
    ),
  ).toBeInTheDocument();
  expect(row("Route 3").queryByText(/is blocked in:/)).not.toBeInTheDocument();
  expect(row("Route 4").queryByText(/Not answering|blocked/)).toBeNull();
});
