import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

import type { Query, QueryPage } from "./api";
import { Queries } from "./Queries";

const query = (change: Partial<Query> = {}): Query => ({
  id: 1,
  ts: new Date(2020, 11, 26, 21, 55, 48).toISOString(),
  deviceId: 4,
  deviceName: "laptop",
  clientIp: "192.168.1.34",
  name: "mail.example",
  qtype: "A",
  result: "allowed",
  cached: false,
  rcode: "NOERROR",
  list: "",
  rule: "",
  answerIp: "192.0.2.14",
  durationMs: 18,
  note: "",
  ...change,
});

/** page answers a request for queries by its query string. */
function stubBackend(page: (search: string) => QueryPage | Response) {
  const asked: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (path: string) => {
      if (path === "/api/v1/devices")
        return Response.json({
          devices: [
            { id: 4, name: "laptop", addresses: ["192.168.1.34"] },
            { id: 5, name: "", addresses: ["192.168.1.99"] },
          ],
        });
      const search = path.replace("/api/v1/queries", "");
      asked.push(search);
      const answer = page(search);
      return answer instanceof Response ? answer : Response.json(answer);
    }),
  );
  return asked;
}

const one = () => ({ queries: [query()], next: null });

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

const press = (name: string) =>
  fireEvent.click(screen.getByRole("button", { name }));

test("shows result, reason and answer of a query", async () => {
  stubBackend(() => ({
    queries: [
      query({ cached: true }),
      query({
        id: 2,
        name: "ads.example",
        result: "ad_blocked",
        list: "Ad networks",
        rule: "||ads.example^",
        answerIp: "0.0.0.0",
        durationMs: 0.2,
      }),
      query({
        id: 3,
        ts: new Date().toISOString(),
        deviceName: "",
        name: "node7.invalid",
        result: "threat_blocked",
        list: "Botnet",
      }),
      query({ id: 4, name: "gone.example", rcode: "NXDOMAIN", answerIp: "" }),
    ],
    next: null,
  }));
  render(<Queries />);
  expect(screen.getByText("Loading …")).toBeInTheDocument();
  const row = async (name: RegExp) =>
    within(await screen.findByRole("row", { name }));
  const mail = await row(/mail\.example/);
  expect(mail.getByText("21:55:48")).toBeInTheDocument();
  expect(mail.getByText("26 Dec 2020")).toBeInTheDocument();
  expect(mail.getByText("cached")).toBeInTheDocument();
  expect(mail.getByText("18 ms")).toBeInTheDocument();
  const ad = await row(/ads\.example/);
  expect(ad.getByText("ad blocked")).toHaveClass("muted");
  expect(ad.getByText("Ad networks: ||ads.example^")).toBeInTheDocument();
  const threat = await row(/node7\.invalid/);
  expect(threat.getByText("threat blocked")).toHaveClass("bad");
  expect(threat.getAllByText("192.168.1.34")).toHaveLength(1);
  expect(
    (await row(/gone\.example/)).getByText("NXDOMAIN"),
  ).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "settings" })).toHaveAttribute(
    "href",
    "/settings?tab=system",
  );
  expect(
    screen.queryByRole("button", { name: "Load more" }),
  ).not.toBeInTheDocument();
});

test("says which queries were let through or rewritten", async () => {
  stubBackend(() => ({
    queries: [
      query({
        name: "ads.example",
        note: "paused",
        list: "Ad networks",
        rule: "ads.example",
      }),
      query({ id: 2, name: "nas.home.example", note: "rewritten" }),
    ],
    next: null,
  }));
  render(<Queries />);
  const row = async (name: RegExp) =>
    within(await screen.findByRole("row", { name }));
  const passed = await row(/ads\.example/);
  expect(
    within(
      passed.getByTitle("A list would have blocked this; blocking was paused."),
    ).getByText("allowed, paused"),
  ).toBeInTheDocument();
  expect(passed.getByText("Ad networks: ads.example")).toBeInTheDocument();
  const rewritten = await row(/nas\.home\.example/);
  expect(rewritten.getByText("rewritten")).toBeInTheDocument();
  expect(rewritten.queryByText("allowed")).not.toBeInTheDocument();
});

test("result, device and Enter in the search add to the request", async () => {
  const asked = stubBackend(one);
  render(<Queries />);
  await screen.findByRole("option", { name: "192.168.1.99" });
  press("Ads blocked");
  fireEvent.change(screen.getByLabelText("Device"), { target: { value: "5" } });
  const search = screen.getByLabelText("Search name");
  fireEvent.change(search, { target: { value: " mail & more " } });
  fireEvent.keyDown(search, { key: "Enter" });
  const all = "?result=ad_blocked&device=5&q=mail+%26+more";
  await waitFor(() => expect(asked).toHaveLength(4));
  expect(asked).toEqual([
    "",
    "?result=ad_blocked",
    "?result=ad_blocked&device=5",
    all,
  ]);
  press("Refresh");
  await waitFor(() => expect(asked).toHaveLength(5));
  expect(asked[4]).toBe(all);
  press("All");
  fireEvent.change(screen.getByLabelText("Device"), { target: { value: "" } });
  await waitFor(() => expect(asked).toHaveLength(7));
  expect(asked[6]).toBe("?q=mail+%26+more");
});

test("the search waits for a pause in typing", async () => {
  vi.useFakeTimers();
  const asked = stubBackend(one);
  const { unmount } = render(<Queries />);
  const pass = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));
  const type = (value: string) =>
    fireEvent.change(screen.getByLabelText("Search name"), {
      target: { value },
    });
  await pass(0);
  type("m");
  await pass(299);
  type("ma");
  await pass(299);
  expect(asked).toEqual([""]);
  await pass(1);
  expect(asked).toEqual(["", "?q=ma"]);
  type("mail");
  unmount();
  await pass(1_000);
  expect(asked).toHaveLength(2);
});

test("loads more until there is none", async () => {
  const asked = stubBackend((search) =>
    search
      ? { queries: [query({ id: 1, name: "older.example" })], next: null }
      : { queries: [query({ id: 2, name: "newer.example" })], next: "c1" },
  );
  render(<Queries />);
  fireEvent.click(await screen.findByRole("button", { name: "Load more" }));
  expect(await screen.findByText("older.example")).toBeInTheDocument();
  expect(screen.getByText("newer.example")).toBeInTheDocument();
  expect(
    screen.queryByRole("button", { name: "Load more" }),
  ).not.toBeInTheDocument();
  expect(asked).toEqual(["", "?before=c1"]);
});

test("a failed page keeps the rows and says why", async () => {
  let failing = true;
  stubBackend((search) =>
    search && failing
      ? Response.json({ error: "database is locked" }, { status: 500 })
      : {
          queries: [query({ id: search ? 1 : 2 })],
          next: search ? null : "c1",
        },
  );
  render(<Queries />);
  fireEvent.click(await screen.findByRole("button", { name: "Load more" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "database is locked",
  );
  expect(screen.getByText("mail.example")).toBeInTheDocument();
  failing = false;
  press("Load more");
  await waitFor(() =>
    expect(screen.queryByRole("alert")).not.toBeInTheDocument(),
  );
  expect(screen.getAllByText("mail.example")).toHaveLength(2);
});

test("a failed refresh keeps the rows, a failed filter does not", async () => {
  let failing = false;
  stubBackend(() =>
    failing ? Response.json({ error: "no" }, { status: 500 }) : one(),
  );
  render(<Queries />);
  await screen.findByText("mail.example");
  failing = true;
  press("Refresh");
  expect(await screen.findByRole("alert")).toBeInTheDocument();
  expect(screen.getByText("mail.example")).toBeInTheDocument();
  press("Threat blocked");
  await waitFor(() =>
    expect(screen.queryByText("mail.example")).not.toBeInTheDocument(),
  );
  expect(screen.getByRole("alert")).toHaveTextContent("no");
});

test("an empty log and an empty answer read differently", async () => {
  stubBackend(() => ({ queries: [], next: null }));
  render(<Queries />);
  expect(await screen.findByText("No queries yet.")).toBeInTheDocument();
  press("Allowed");
  expect(await screen.findByText("No queries match.")).toBeInTheDocument();
});
