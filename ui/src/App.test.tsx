import { act, fireEvent, render, screen } from "@testing-library/react";

import { App } from "./App";
import type { Status } from "./api/status";

const status: Status = {
  version: "1.2.3",
  startedAt: "2026-01-02T03:04:05Z",
  queries: 200,
  blocked: 50,
  cached: 80,
  failed: 7,
  lists: [
    {
      url: "https://lists.example/a.txt",
      rules: 12,
      skipped: 0,
      updatedAt: "2026-01-02T03:04:05Z",
      error: "",
    },
    {
      url: "https://lists.example/b.txt",
      rules: 0,
      skipped: 0,
      updatedAt: null,
      error: "HTTP 502",
    },
  ],
};

type Answer = () => Response;

function stubFetch(answers: { status?: Answer; lookup?: Answer }) {
  const stub = vi.fn(async (path: string) =>
    path.startsWith("/api/v1/lookup")
      ? answers.lookup!()
      : (answers.status ?? (() => Response.json(status)))(),
  );
  vi.stubGlobal("fetch", stub);
  return stub;
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

test("shows counters and list state", async () => {
  stubFetch({});
  render(<App />);
  expect(await screen.findByText("Version 1.2.3")).toBeInTheDocument();
  expect(screen.getByText(/^50 \(25\s?%\)$/)).toBeInTheDocument();
  expect(screen.getByText(/^12 Regeln/)).toBeInTheDocument();
  expect(screen.getByText("Noch nicht geladen")).toBeInTheDocument();
  expect(screen.getByText(/HTTP 502/)).toBeInTheDocument();
});

test("says so when no list is configured", async () => {
  stubFetch({
    status: () => Response.json({ ...status, queries: 0, lists: [] }),
  });
  render(<App />);
  expect(
    await screen.findByText(/Keine Blockliste eingerichtet/),
  ).toBeInTheDocument();
});

test("keeps polling after a failure and recovers", async () => {
  vi.useFakeTimers();
  let up = false;
  const stub = stubFetch({
    status: () =>
      up ? Response.json(status) : new Response(null, { status: 502 }),
  });
  render(<App />);
  await act(() => vi.advanceTimersByTimeAsync(0));
  expect(screen.getByRole("alert")).toHaveTextContent(
    "Backend nicht erreichbar.",
  );
  up = true;
  await act(() => vi.advanceTimersByTimeAsync(5_000));
  expect(stub).toHaveBeenCalledTimes(2);
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  expect(screen.getByText("Version 1.2.3")).toBeInTheDocument();
});

async function check(domain: string) {
  render(<App />);
  fireEvent.change(await screen.findByLabelText("Domain"), {
    target: { value: domain },
  });
  fireEvent.click(screen.getByRole("button", { name: "Prüfen" }));
}

test("explains why a domain is blocked", async () => {
  const stub = stubFetch({
    lookup: () =>
      Response.json({
        domain: "x.ads.example",
        blocked: true,
        rule: "ads.example",
        source: "block",
      }),
  });
  await check(" x.ads.example ");
  expect(
    await screen.findByText(
      /ist blockiert\. Regel ads\.example, eigene Sperre\./,
    ),
  ).toBeInTheDocument();
  expect(stub).toHaveBeenCalledWith(
    "/api/v1/lookup?domain=x.ads.example",
    expect.anything(),
  );
});

test("reports a lookup that failed", async () => {
  stubFetch({ lookup: () => new Response(null, { status: 400 }) });
  await check("no domain");
  expect(await screen.findByText(/keine gültige Domain/)).toBeInTheDocument();
});
