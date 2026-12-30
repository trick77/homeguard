import { fireEvent, render, screen } from "@testing-library/react";

import type { OwnAddress, PublicAddressState } from "./api";
import { PublicAddress } from "./PublicAddress";

const v4: OwnAddress = {
  address: "203.0.113.24",
  threat: "clean",
  feedCount: 0,
};
/** As the gateway rates it: hardly any list has IPv6. */
const v6: OwnAddress = {
  ...v4,
  address: "2001:db8:4a1:1::53",
  threat: "unknown",
};

const show = (change: Partial<PublicAddressState>) =>
  render(
    <PublicAddress
      state={{
        keySet: true,
        failing: false,
        addresses: [],
        checkedAt: new Date(Date.now() - 3 * 3_600_000 - 10_000).toISOString(),
        ...change,
      }}
    />,
  );

test.each<[string, OwnAddress[], string, string]>([
  [
    "IPv4 fine, IPv6 unknown",
    [v4, v6],
    "ok",
    "Your public IPv4 address is on no threat list 203.0.113.24checked 3 hours ago. Nothing is known about Homeguard's IPv6 address",
  ],
  [
    "both fine",
    [v4, { ...v6, threat: "clean" }],
    "ok",
    "Your public addresses are on no threat list 203.0.113.242001:db8:4a1:1::53checked 3 hours ago",
  ],
  [
    "one listed: the other does not show",
    [{ ...v4, threat: "malicious", feedCount: 4 }, v6],
    "warn",
    "Your public IPv4 address is on 4 threat lists 203.0.113.24checked 3 hours ago",
  ],
  [
    "rated, on no list",
    [v4, { ...v6, threat: "suspicious" }],
    "warn",
    "Homeguard's IPv6 address is rated suspicious 2001:db8:4a1:1::53checked 3 hours ago",
  ],
  [
    "both listed",
    [
      { ...v4, feedCount: 1 },
      { ...v6, feedCount: 2 },
    ],
    "warn",
    "Your public addresses have a bad reputation 203.0.113.242001:db8:4a1:1::53checked 3 hours ago",
  ],
])("%s", (_, addresses, state, text) => {
  const { container } = show({ addresses });
  expect(container.querySelector(".dot")).toHaveClass(state);
  expect(container.querySelector(".status-line p")).toHaveTextContent(text);
});

test("says on demand what a listed address means", () => {
  show({ addresses: [{ ...v4, feedCount: 1 }] });
  expect(screen.queryByText(/^Somebody reported/)).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "What this means" }));
  expect(screen.getByText(/^Somebody reported/)).toHaveTextContent(
    "a device in your home",
  );
  expect(screen.getByRole("link", { name: "signals" })).toHaveAttribute(
    "href",
    "/signals",
  );
  fireEvent.click(screen.getByRole("button", { name: "Hide" }));
  expect(screen.queryByText(/^Somebody reported/)).not.toBeInTheDocument();
});

test("a listed IPv6 address is about Homeguard's machine", () => {
  show({ addresses: [v4, { ...v6, feedCount: 1 }] });
  fireEvent.click(screen.getByRole("button", { name: "What this means" }));
  expect(screen.getByText(/^Somebody reported/)).toHaveTextContent(
    "the machine Homeguard runs on",
  );
});

test("unknown is not safe", () => {
  const { container } = show({ addresses: [{ ...v4, threat: "unknown" }, v6] });
  expect(container).toHaveTextContent(
    "Nothing is known about your public IPv4 address and Homeguard's IPv6 address",
  );
  expect(container.querySelector(".dot")).toBeNull();
});

test("one address must not look like all of them", () => {
  const { container, unmount } = show({ failing: true, addresses: [v4] });
  expect(container).toHaveTextContent("One of your public addresses could not");
  expect(container.querySelector(".dot")).toBeNull();
  unmount();
  // A finding shows all the same.
  show({ failing: true, addresses: [{ ...v4, feedCount: 2 }] });
  expect(screen.getByText(/is on 2 threat lists/)).toBeInTheDocument();
});

test("never green while nothing is checked", () => {
  const { container, unmount } = show({ keySet: false, checkedAt: null });
  expect(container).toHaveTextContent("is not checked against threat lists");
  expect(screen.getByRole("link", { name: "Add an API key" })).toHaveAttribute(
    "href",
    "/settings?tab=detection",
  );
  expect(container.querySelector(".dot")).toBeNull();
  unmount();

  const failing = show({ failing: true, checkedAt: null });
  expect(failing.container).toHaveTextContent("could not be checked");
  expect(failing.container.querySelector(".dot")).toBeNull();
  failing.unmount();

  // Before the first check there is nothing to say.
  expect(show({ checkedAt: null }).container).toBeEmptyDOMElement();
});
