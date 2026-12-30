import { act, fireEvent, render, screen, within } from "@testing-library/react";

import type { DetectionTest as Test } from "./api";
import { DetectionTest } from "./DetectionTest";

const waiting = (more: Partial<Test> = {}): Test => ({
  id: "a1",
  name: "a1.example",
  state: "waiting",
  reported: false,
  lost: false,
  device: "",
  muted: false,
  channels: [],
  ...more,
});

function stubBackend(state = waiting()) {
  const backend = { state, failing: false, polls: 0 };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (path: string, { method }: RequestInit) => {
      if (backend.failing)
        return Response.json({ error: "not found" }, { status: 404 });
      if (method === "POST" && path === "/api/v1/detection-test")
        return Response.json(waiting(), { status: 201 });
      expect(path).toBe("/api/v1/detection-test/a1");
      backend.polls++;
      return Response.json(backend.state);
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

async function start() {
  render(<DetectionTest />);
  fireEvent.click(screen.getByRole("button", { name: "Start test" }));
  await pass(0);
}

const step = (title: string) =>
  within(screen.getByText(title, { selector: "p" }).closest("li")!);

test("follows the query from the device to every channel", async () => {
  const backend = stubBackend();
  await start();
  expect(screen.getByText("nslookup a1.example.")).toBeInTheDocument();
  expect(screen.queryByText("Query")).not.toBeInTheDocument();

  backend.state = waiting({ state: "blocked" });
  await pass(2_000);
  expect(screen.queryByText(/^nslookup/)).not.toBeInTheDocument();
  expect(step("Query").getByText("Arrived")).toBeInTheDocument();
  expect(step("Detection").getByText("Blocked")).toBeInTheDocument();
  expect(step("Message").getByText("Pending")).toBeInTheDocument();

  const reported = {
    state: "blocked",
    reported: true,
    device: "laptop",
  } as const;
  backend.state = waiting({
    ...reported,
    channels: [
      { name: "Phone", state: "pending", error: "" },
      { name: "Mail", state: "failed", error: "no route" },
    ],
  });
  await pass(2_000);
  expect(step("Query").getByText("It arrived from laptop.")).toBeVisible();
  expect(step("Message to Phone").getByText("Pending")).toBeInTheDocument();
  expect(step("Message to Mail").getByText("Failed")).toBeInTheDocument();
  expect(step("Message to Mail").getByText("no route")).toBeInTheDocument();

  backend.state = waiting({
    ...reported,
    channels: [{ name: "Phone", state: "sent", error: "" }],
  });
  await pass(2_000);
  expect(step("Message to Phone").getByText("Sent")).toBeInTheDocument();
  const { polls } = backend;
  await pass(20_000);
  expect(backend.polls).toBe(polls);
});

test("says what a real threat would meet", async () => {
  stubBackend(
    waiting({ state: "passed", reported: true, device: "tv", muted: true }),
  );
  await start();
  expect(step("Detection").getByText("Not blocked")).toBeInTheDocument();
  expect(step("Message").getByText("Not sent")).toBeInTheDocument();
  expect(step("This device is muted").getByText("Muted")).toBeInTheDocument();
});

test.each([
  ["refused", "Query", "Refused"],
  ["arrived", "Query", "No answer yet"],
  ["missed", "Detection", "Missed"],
] as const)("explains a query that was %s", async (state, title, label) => {
  stubBackend(waiting({ state }));
  await start();
  expect(step(title).getByText(label)).toBeInTheDocument();
  expect(screen.queryAllByText(/^nslookup/)).toHaveLength(
    state === "missed" ? 0 : 1,
  );
});

test("a lost test can be tried again", async () => {
  const backend = stubBackend(waiting({ state: "blocked", lost: true }));
  await start();
  expect(step("Message").getByText("Lost")).toBeInTheDocument();
  expect(screen.queryByText("Pending")).not.toBeInTheDocument();
  expect(screen.getByText(/^nslookup/)).toBeInTheDocument();
  backend.state = waiting({ state: "blocked" });
  await pass(2_000);
  expect(step("Message").getByText("Pending")).toBeInTheDocument();
});

test("says that a test is over", async () => {
  const backend = stubBackend();
  await start();
  backend.failing = true;
  await pass(2_000);
  expect(screen.getByRole("alert")).toHaveTextContent(
    "A test ends after 15 minutes",
  );
});
