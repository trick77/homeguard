import { act, fireEvent, render, screen } from "@testing-library/react";

import {
  announceIncidentsChanged,
  announceSignalsChanged,
  Button,
  deviceKindLabel,
  Empty,
  OpenBadge,
  PageHead,
  Panel,
  Pill,
  Remove,
  Section,
  Seg,
  Switch,
  useIncidentsChanged,
  usePoll,
  useSignalsChanged,
  VerdictPill,
} from "./ui";

test("head, section and panel name their content", () => {
  render(
    <>
      <PageHead title="Overview" lead="2 lists on." sub="Checked just now" />
      <Section title="Lists" lead="All of them" more={<a href="/lists">All</a>}>
        <Panel title="Threats" note="last 24 hours" padded>
          <Pill variant="bad" dot>
            Threat
          </Pill>
        </Panel>
        <Panel>
          <Empty>None.</Empty>
        </Panel>
      </Section>
    </>,
  );
  const head = screen.getByRole("heading", { level: 1, name: "Overview" });
  expect(head).toHaveClass("sr-only");
  expect(head.nextSibling).toHaveTextContent("2 lists on. Checked just now");
  expect(screen.getByRole("region", { name: "Lists" })).toHaveTextContent(
    "None.",
  );
  expect(screen.getByRole("heading", { level: 3 })).toHaveTextContent(
    "Threats",
  );
  expect(screen.getByText("Threat")).toHaveClass("pill", "bad", "with-dot");
});

test("controls report the new value", () => {
  const chosen = vi.fn();
  const switched = vi.fn();
  render(
    <>
      <Seg
        label="State"
        options={[
          { value: "open", label: "Open" },
          { value: "all", label: "All" },
        ]}
        value="open"
        onChange={chosen}
      />
      <Switch label="Ad networks" checked onChange={switched} />
      <Button variant="plain">Remove</Button>
    </>,
  );
  expect(screen.getByRole("button", { name: "Open", pressed: true })).toBe(
    screen.getByText("Open"),
  );
  fireEvent.click(screen.getByRole("button", { name: "All" }));
  expect(chosen).toHaveBeenCalledWith("all");
  fireEvent.click(screen.getByRole("switch", { checked: true }));
  expect(switched).toHaveBeenCalledWith(false);
  expect(screen.getByRole("button", { name: "Remove" })).toHaveAttribute(
    "type",
    "button",
  );
});

test("Remove is named after what goes, by its label if it has one", () => {
  const props = {
    name: "all 3 matches",
    question: "Remove all 3 matches?",
    busy: false,
    onRemove: vi.fn(async () => true),
  };
  const { rerender } = render(<Remove {...props} />);
  expect(
    screen.getByRole("button", { name: "Remove all 3 matches" }),
  ).toHaveTextContent(/^Remove$/);

  rerender(<Remove {...props} label="Remove every match" />);
  const button = screen.getByRole("button", { name: "Remove every match" });
  expect(button).toHaveTextContent(/^Remove every match$/);
  expect(button).not.toHaveAttribute("aria-label");
  fireEvent.click(button);
  expect(screen.getByText("Remove all 3 matches?")).toBeInTheDocument();
  expect(props.onRemove).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "No" }));
  expect(
    screen.getByRole("button", { name: "Remove every match" }),
  ).toHaveFocus();
});

test("a signal change reaches its listeners alone, until they unmount", () => {
  const signals = vi.fn();
  const incidents = vi.fn();
  function Probe() {
    useSignalsChanged(signals);
    useIncidentsChanged(incidents);
    return null;
  }
  const { unmount } = render(<Probe />);
  announceSignalsChanged();
  expect(signals).toHaveBeenCalledTimes(1);
  expect(incidents).not.toHaveBeenCalled();
  announceIncidentsChanged();
  expect(incidents).toHaveBeenCalledTimes(1);
  expect(signals).toHaveBeenCalledTimes(1);
  unmount();
  announceSignalsChanged();
  expect(signals).toHaveBeenCalledTimes(1);
});

test("the open badge shows a count and nothing for none", () => {
  const { container, rerender } = render(
    <OpenBadge count={1_200} variant="warn" />,
  );
  expect(container.firstChild).toHaveClass("badge", "warn");
  expect(container).toHaveTextContent(/^1.?200 open$/);
  rerender(<OpenBadge count={0} />);
  expect(container).toBeEmptyDOMElement();
  rerender(<OpenBadge count={undefined} />);
  expect(container).toBeEmptyDOMElement();
});

test.each([undefined, 0, 3])(
  "the open badge shows ? while the count %s is unknown",
  (count) => {
    const { container } = render(<OpenBadge count={count} unknown />);
    expect(container.firstChild).toHaveClass("badge");
    expect(container).toHaveTextContent(/^\? unknown$/);
    expect(screen.getByText("unknown")).toHaveClass("sr-only");
  },
);

test.each([
  ["likely_harmless", "Likely harmless", "muted"],
  ["unclear", "Unclear", "warn"],
  ["likely_malicious", "Likely malicious", "warn"],
] as const)(
  "the verdict %s is a pill, never red",
  (verdict, label, variant) => {
    render(<VerdictPill verdict={verdict} />);
    expect(screen.getByText(label)).toHaveClass(`pill ${variant}`, {
      exact: true,
    });
  },
);

test("no verdict, no pill", () => {
  const { container } = render(<VerdictPill verdict={null} />);
  expect(container).toBeEmptyDOMElement();
});

test.each([
  ["phone", "probably a phone"],
  ["tablet", "probably a tablet"],
  ["computer", "probably a computer"],
  ["tv", "probably a TV"],
  ["speaker", "probably a speaker"],
  ["camera", "probably a camera"],
  ["console", "probably a games console"],
  ["printer", "probably a printer"],
  ["appliance", "probably an appliance"],
  ["network", "probably network equipment"],
  ["wearable", "probably a wearable"],
  ["server", "probably a server"],
  ["other", ""],
  ["", ""],
])("the device kind %j reads %j", (kind, label) => {
  expect(deviceKindLabel(kind)).toBe(label);
});

describe("usePoll", () => {
  type Round = {
    signal: AbortSignal;
    answer: (value: string) => void;
    fail: (error: Error) => void;
  };
  let rounds: Round[];
  const fetcher = (signal: AbortSignal) =>
    new Promise<string>((answer, fail) => {
      rounds.push({ signal, answer, fail });
    });

  function Probe({ filter = "", keep }: { filter?: string; keep?: string }) {
    const { data, at, error, reload } = usePoll(
      (signal) => fetcher(signal),
      5_000,
      filter,
      keep,
    );
    return (
      <>
        <output>{`${data ?? "none"}, ${error?.message ?? "fine"}`}</output>
        <time>{at?.getTime() ?? "never"}</time>
        <button onClick={reload}>Reload</button>
      </>
    );
  }
  const shows = (text: string) =>
    expect(screen.getByRole("status")).toHaveTextContent(text);
  const wait = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));

  beforeEach(() => {
    rounds = [];
    vi.useFakeTimers();
  });
  afterEach(() => vi.useRealTimers());

  test("starts a round only after the last ended, and survives an error", async () => {
    render(<Probe />);
    await wait(20_000);
    expect(rounds).toHaveLength(1);
    await act(async () => rounds[0].answer("one"));
    shows("one, fine");
    await wait(5_000);
    expect(rounds).toHaveLength(2);
    await act(async () => rounds[1].fail(new Error("down")));
    shows("one, down");
    await wait(5_000);
    expect(rounds).toHaveLength(3);
    await act(async () => rounds[2].answer("two"));
    shows("two, fine");
  });

  test("knows when the last good answer came, over a failed round too", async () => {
    const { rerender } = render(<Probe filter="a" />);
    const at = (expected: number | "never") =>
      expect(screen.getByRole("time")).toHaveTextContent(String(expected));
    at("never");
    const first = Date.now();
    await act(async () => rounds[0].answer("one"));
    at(first);
    await wait(5_000);
    await act(async () => rounds[1].fail(new Error("down")));
    shows("one, down");
    at(first);
    await wait(5_000);
    await act(async () => rounds[2].answer("two"));
    at(first + 10_000);
    rerender(<Probe filter="b" />);
    at("never");
    await act(async () => rounds[3].fail(new Error("down")));
    at("never");
  });

  test("reload drops the round under way", async () => {
    render(<Probe />);
    fireEvent.click(screen.getByRole("button"));
    expect(rounds).toHaveLength(2);
    expect(rounds[0].signal.aborted).toBe(true);
    await act(async () => rounds[1].answer("new"));
    await act(async () => rounds[0].answer("old"));
    shows("new, fine");
  });

  test("a new key drops the old data", async () => {
    const { rerender } = render(<Probe filter="a" />);
    await act(async () => rounds[0].answer("of a"));
    rerender(<Probe filter="b" />);
    shows("none, fine");
    expect(rounds).toHaveLength(2);
    await act(async () => rounds[1].fail(new Error("down")));
    shows("none, down");
  });

  test("the same keep holds the data over a new key until its answer", async () => {
    const { rerender } = render(<Probe filter="open last" keep="open" />);
    const at = Date.now();
    await act(async () => rounds[0].answer("by last"));
    await wait(5_000);
    expect(rounds).toHaveLength(2);

    rerender(<Probe filter="open count" keep="open" />);
    expect(rounds).toHaveLength(3);
    expect(rounds[1].signal.aborted).toBe(true);
    shows("by last, fine");
    expect(screen.getByRole("time")).toHaveTextContent(String(at));
    // Late, of the old key.
    await act(async () => rounds[1].answer("late"));
    shows("by last, fine");

    await act(async () => rounds[2].answer("by count"));
    shows("by count, fine");
    expect(screen.getByRole("time")).toHaveTextContent(String(at + 5_000));
  });

  test("an error under the new key shows with the kept data", async () => {
    const { rerender } = render(<Probe filter="open last" keep="open" />);
    await act(async () => rounds[0].answer("by last"));
    rerender(<Probe filter="open count" keep="open" />);
    await act(async () => rounds[1].fail(new Error("down")));
    shows("by last, down");
    // Nothing answered since, so it is still out of date.
    rerender(<Probe filter="open name" keep="open" />);
    shows("by last, down");
    await act(async () => rounds[2].answer("by name"));
    shows("by name, fine");
  });

  test("another keep drops the data", async () => {
    const { rerender } = render(<Probe filter="open last" keep="open" />);
    await act(async () => rounds[0].answer("open"));
    rerender(<Probe filter="all last" keep="all" />);
    shows("none, fine");
    await act(async () => rounds[1].fail(new Error("down")));
    shows("none, down");
  });

  test("ends with its component", async () => {
    const { unmount } = render(<Probe />);
    await act(async () => rounds[0].answer("one"));
    await wait(5_000);
    expect(rounds).toHaveLength(2);
    unmount();
    expect(rounds[1].signal.aborted).toBe(true);
    await wait(20_000);
    expect(rounds).toHaveLength(2);
  });
});
