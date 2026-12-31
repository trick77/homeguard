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
        network: null,
        networkFailing: false,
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
    "Your public IPv4 is on no threat list checked 3 hours ago",
  ],
  [
    "both fine",
    [v4, { ...v6, threat: "clean" }],
    "ok",
    "Your public IPv4 and IPv6 are on no threat list checked 3 hours ago",
  ],
  [
    "one listed: the other does not show",
    [{ ...v4, threat: "malicious", feedCount: 4 }, v6],
    "warn",
    "Your public IPv4 address is on 4 threat lists checked 3 hours ago",
  ],
  [
    "rated, on no list",
    [v4, { ...v6, threat: "suspicious" }],
    "warn",
    "Homeguard's IPv6 address is rated suspicious checked 3 hours ago",
  ],
  [
    "both listed",
    [
      { ...v4, feedCount: 1 },
      { ...v6, feedCount: 2 },
    ],
    "warn",
    "Your public addresses have a bad reputation checked 3 hours ago",
  ],
])("%s", (_, addresses, state, text) => {
  const { container } = show({ addresses });
  expect(container.querySelector(".dot")).toHaveClass(state);
  const line = container.querySelector(".status-line p");
  expect(line).toHaveTextContent(text);
  // Nothing after it: a text alone may be a part of the line.
  expect(line).toHaveTextContent(/checked 3 hours ago$/);
});

const prefix = "2001:db8:4a1::/56";
const camera = {
  address: "2001:db8:4a1:3::4f2a",
  threat: "malicious",
  feedCount: 1,
  device: "camera",
} as const;
const nameless = { ...camera, address: "2001:db8:4a1:4::1", device: "" };

test.each<[string, Partial<PublicAddressState>, string, string]>([
  [
    "nothing listed: no word on Homeguard's own",
    { addresses: [v4, v6], network: { prefix, count: 0, listed: [] } },
    "ok",
    "Your public IPv4 and IPv6 are on no threat list checked 3 hours ago",
  ],
  [
    "not checked: no word on Homeguard's own",
    { addresses: [v4, v6], networkFailing: true },
    "ok",
    "Your public IPv4 is on no threat list checked 3 hours ago. IPv6 not checked",
  ],
  [
    "not checked: Homeguard's own does not stand for the network",
    { addresses: [v4, { ...v6, threat: "clean" }], networkFailing: true },
    "ok",
    "Your public IPv4 is on no threat list checked 3 hours ago. IPv6 not checked",
  ],
  [
    "one device",
    { addresses: [v4, v6], network: { prefix, count: 1, listed: [camera] } },
    "warn",
    "A device in your IPv6 network is on 1 threat list camerachecked 3 hours ago",
  ],
  [
    "one device while something else could not be checked",
    { failing: true, network: { prefix, count: 1, listed: [nameless] } },
    "warn",
    "A device in your IPv6 network is on 1 threat list checked 3 hours ago",
  ],
  [
    "many",
    {
      addresses: [v4, v6],
      network: { prefix, count: 60, listed: [camera, nameless] },
    },
    "warn",
    "60 addresses in your IPv6 network are on threat lists camerachecked 3 hours ago",
  ],
  [
    "IPv4 as well",
    {
      addresses: [{ ...v4, feedCount: 2 }, v6],
      network: { prefix, count: 1, listed: [camera] },
    },
    "warn",
    "Your public addresses have a bad reputation camerachecked 3 hours ago",
  ],
])("IPv6 network: %s", (_, change, state, text) => {
  const { container } = show(change);
  expect(container.querySelector(".dot")).toHaveClass(state);
  expect(container.querySelector(".status-line p")).toHaveTextContent(text);
});

test("a listed device in the IPv6 network is not Homeguard's machine", () => {
  show({
    addresses: [v4, v6],
    network: { prefix, count: 1, listed: [camera] },
  });
  fireEvent.click(screen.getByRole("button", { name: "What this means" }));
  expect(screen.getByText(/^Somebody reported/)).toHaveTextContent(
    "Either the device with this address did that",
  );
});

test("names the listed addresses only on demand", () => {
  const { container } = show({
    addresses: [{ ...v4, feedCount: 2 }, v6],
    network: { prefix, count: 60, listed: [camera, nameless] },
  });
  expect(container).not.toHaveTextContent(/203\.0\.113\.24|2001:db8/);
  fireEvent.click(screen.getByRole("button", { name: "What this means" }));
  expect(container).toHaveTextContent(
    "203.0.113.24, camera 2001:db8:4a1:3::4f2a, 2001:db8:4a1:4::1, and 58 more",
  );
});

test("a look into the network does not make an unknown IPv4 address safe", () => {
  const { container } = show({
    addresses: [{ ...v4, threat: "unknown" }, v6],
    network: { prefix, count: 0, listed: [] },
  });
  expect(container).toHaveTextContent(
    "Nothing is known about your public IPv4 checked 3 hours ago. Your IPv6 is on no threat list",
  );
  expect(container.querySelector(".dot")).toBeNull();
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
    "Nothing is known about your public IPv4",
  );
  expect(container).not.toHaveTextContent("Homeguard's");
  expect(container.querySelector(".dot")).toBeNull();
});

test("never says that nothing is known about Homeguard's IPv6 address", () => {
  for (const addresses of [[v4, v6], [{ ...v4, threat: "unknown" }, v6], [v6]])
    for (const network of [null, { prefix, count: 0, listed: [] }])
      for (const networkFailing of [false, true]) {
        const { container, unmount } = show({
          addresses: addresses as OwnAddress[],
          network,
          networkFailing,
        });
        expect(container).not.toHaveTextContent(
          /Nothing is known about.*Homeguard's IPv6 address/,
        );
        unmount();
      }
});

test("nothing to say about an unknown IPv6 address alone", () => {
  expect(show({ addresses: [v6] }).container).toBeEmptyDOMElement();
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
