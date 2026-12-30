import { act, fireEvent, render, screen, within } from "@testing-library/react";

import type { RedirectCheck as Check } from "./api";
import { RedirectCheck } from "./RedirectCheck";

const check = (more: Partial<Check> = {}): Check => ({
  id: "a1",
  names: { ipv4: "v4.example", ipv6: "v6.example", direct: "direct.example" },
  ipv4: "missing",
  ipv6: "missing",
  finished: false,
  ...more,
});

function stubBackend(state: Check) {
  const backend = { state, failing: false, starts: 0, polls: 0 };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (path: string, { method }: RequestInit) => {
      if (backend.failing)
        return Response.json({ error: "not found" }, { status: 404 });
      if (method === "POST" && path === "/api/v1/redirect-check") {
        backend.starts++;
        return Response.json(
          { ...check(), id: `a${backend.starts}` },
          { status: 201 },
        );
      }
      expect(path).toBe(`/api/v1/redirect-check/a${backend.starts}`);
      backend.polls++;
      return Response.json({ ...backend.state, id: `a${backend.starts}` });
    }),
  );
  return backend;
}

beforeEach(() => {
  vi.useFakeTimers();
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

const pass = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));

async function start(name = "Start check") {
  fireEvent.click(screen.getByRole("button", { name }));
  await pass(0);
}

const result = (version: string) =>
  within(screen.getByText(version, { selector: "p" }).closest("li")!);

test("shows the command, then how to redirect what did not arrive", async () => {
  const backend = stubBackend(check());
  render(<RedirectCheck />);
  await pass(10_000);
  expect(fetch).not.toHaveBeenCalled();

  await start();
  expect(
    screen.getByText(
      "nslookup -retry=3 -timeout=2 v4.example. 1.1.1.1; nslookup -retry=3 -timeout=2 v6.example. 2606:4700:4700::1111; nslookup -retry=3 -timeout=2 direct.example.",
    ),
  ).toBeInTheDocument();
  expect(screen.queryByText("Not redirected")).not.toBeInTheDocument();

  backend.state = check({ finished: true });
  await pass(2_000);
  expect(result("IPv4").getByText("Not redirected")).toBeInTheDocument();
  // The device may have none.
  expect(result("IPv6").getByText("Did not arrive")).toBeInTheDocument();
  expect(screen.queryByText(/^nslookup/)).not.toBeInTheDocument();
  expect(screen.getByText("Invert Destination")).toBeInTheDocument();
  expect(
    screen.getByText("IPv4, and a second rule for IPv6"),
  ).toBeInTheDocument();

  const { polls } = backend;
  await pass(20_000);
  expect(backend.polls).toBe(polls);

  backend.state = check({
    ipv4: "redirected",
    ipv6: "redirected",
    finished: true,
  });
  await start("Start again");
  expect(screen.getAllByText("Redirected")).toHaveLength(2);
  expect(screen.queryByText("Invert Destination")).not.toBeInTheDocument();
  expect(backend.starts).toBe(2);
});

test("copies the command, or leaves it selected", async () => {
  stubBackend(check());
  let allowed = true;
  const copied: string[] = [];
  // jsdom has none.
  document.execCommand = vi.fn(() => {
    if (allowed) copied.push(String(getSelection()));
    return allowed;
  });
  render(<RedirectCheck />);
  await start();
  const command = screen.getByText(/^nslookup/).textContent;
  const button = screen.getByRole("button", { name: "Copy command" });
  fireEvent.click(button);
  expect(document.execCommand).toHaveBeenCalledWith("copy");
  expect(copied).toEqual([command]);
  expect(screen.getByText("Copied.")).toBeInTheDocument();
  await pass(2_000);
  expect(screen.queryByText("Copied.")).not.toBeInTheDocument();

  allowed = false;
  getSelection()?.removeAllRanges();
  fireEvent.click(button);
  expect(screen.getByText(/The browser did not copy it/)).toBeVisible();
  expect(String(getSelection())).toBe(command);
});

test("shows what arrives while the command runs", async () => {
  const backend = stubBackend(check({ ipv4: "redirected" }));
  render(<RedirectCheck />);
  await start();
  expect(result("IPv4").getByText("Redirected")).toBeInTheDocument();
  expect(screen.getByText(/^nslookup/)).toBeInTheDocument();
  expect(screen.queryByText("IPv6", { selector: "p" })).not.toBeInTheDocument();

  backend.state = check({ ipv4: "unanswered", finished: true });
  await pass(2_000);
  expect(result("IPv4").getByText("No answer gets back")).toBeInTheDocument();
  expect(result("IPv4").getByRole("link", { name: "Guide" })).toHaveAttribute(
    "href",
    expect.stringContaining("docs/opnsense.md#"),
  );
  // Of the rule for what is missing only.
  expect(screen.getByText("IPv6", { selector: "dd" })).toBeInTheDocument();
});

test("a refused address is no missing redirect", async () => {
  stubBackend(check({ ipv4: "redirected", ipv6: "refused", finished: true }));
  render(<RedirectCheck />);
  await start();
  expect(result("IPv6").getByText("Refused")).toBeInTheDocument();
  expect(result("IPv6").getByText(/BACKEND_CLIENTS/)).toBeInTheDocument();
  expect(screen.queryByText("Invert Destination")).not.toBeInTheDocument();
});

test("says why a check does not start, or is over", async () => {
  const backend = stubBackend(check());
  backend.failing = true;
  render(<RedirectCheck />);
  await start();
  expect(screen.getByRole("alert")).toHaveTextContent("not found");

  backend.failing = false;
  await start();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  backend.failing = true;
  await pass(2_000);
  expect(screen.getByRole("alert")).toHaveTextContent(
    "A check ends after 15 minutes",
  );
});
