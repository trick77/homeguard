import { act, render, screen } from "@testing-library/react";

import { App } from "./App";
import { Cover } from "./Cover";

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

test("shows once the picture is there, not before", async () => {
  let arrive = () => {};
  const decode = vi
    .spyOn(HTMLImageElement.prototype, "decode")
    .mockReturnValue(new Promise((resolve) => (arrive = resolve)));
  vi.useFakeTimers();
  render(<Cover>card</Cover>);
  await act(() => vi.advanceTimersByTimeAsync(100));
  expect(decode).toHaveBeenCalled();
  expect(screen.queryByText("card")).not.toBeInTheDocument();
  arrive();
  await act(() => vi.advanceTimersByTimeAsync(0));
  expect(screen.getByText("card")).toBeInTheDocument();
});

test("shows without a picture that fails or never comes", async () => {
  vi.useFakeTimers();
  const decode = vi.spyOn(HTMLImageElement.prototype, "decode");
  decode.mockRejectedValue(new Error("broken"));
  const { unmount } = render(<Cover>card</Cover>);
  await act(() => vi.advanceTimersByTimeAsync(0));
  expect(screen.getByText("card")).toBeInTheDocument();
  unmount();

  decode.mockReturnValue(new Promise(() => {}));
  render(<Cover>card</Cover>);
  await act(() => vi.advanceTimersByTimeAsync(0));
  expect(screen.queryByText("card")).not.toBeInTheDocument();
  await act(() => vi.advanceTimersByTimeAsync(2_000));
  expect(screen.getByText("card")).toBeInTheDocument();
});

test("the wait for the server and for the picture is one", async () => {
  let arrive = () => {};
  const decode = vi
    .spyOn(HTMLImageElement.prototype, "decode")
    .mockReturnValue(new Promise((resolve) => (arrive = resolve)));
  vi.useFakeTimers();
  const { rerender } = render(<Cover waiting>card</Cover>);
  expect(decode).toHaveBeenCalled();
  const wait = screen.getByText("Loading");
  rerender(<Cover>card</Cover>);
  expect(screen.getByText("Loading")).toBe(wait);
  arrive();
  await act(() => vi.advanceTimersByTimeAsync(0));
  expect(screen.getByText("card")).toBeInTheDocument();
  expect(screen.queryByText("Loading")).not.toBeInTheDocument();
});

test("no login picture before it is known who is logged in", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn(() => new Promise(() => {})),
  );
  vi.useFakeTimers();
  const { container } = render(<App />);
  await act(() => vi.advanceTimersByTimeAsync(3_000));
  expect(fetch).toHaveBeenCalled();
  expect(container.querySelector(".gate")).toBeNull();
});
