import { useId, useState } from "react";

import {
  getOverview,
  type OwnAddress,
  type OwnNetwork,
  type PublicAddressState,
} from "./api";
import { StatusLine } from "./figures";
import { counted, formatDateTime, formatRelative } from "./format";
import { Link } from "./router";
import { Button, usePoll } from "./ui";

/** So many listed addresses of the network are named, the others counted. */
const maxNamed = 3;

const isV6 = ({ address }: OwnAddress) => address.includes(":");

/** Every device has an IPv6 address of its own, this one is only Homeguard's. */
const whose = (own: OwnAddress) =>
  isV6(own) ? "Homeguard's IPv6 address" : "your public IPv4 address";

const capital = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);

const isListed = ({ threat, feedCount }: OwnAddress) =>
  feedCount > 0 || threat === "suspicious" || threat === "malicious";

function finding(own: OwnAddress[], network: OwnNetwork | null): string {
  const [first, second] = own;
  const inside = network?.count ?? 0;
  if (!first && inside > 0) {
    const [only] = network?.listed ?? [];
    return inside === 1 && only
      ? `A device in your IPv6 network is on ${counted(only.feedCount, "threat list")}`
      : `${counted(inside, "address", "addresses")} in your IPv6 network are on threat lists`;
  }
  if (!first || second || inside > 0)
    return "Your public addresses have a bad reputation";
  // Rated without being on a list, as an open proxy is.
  return first.feedCount > 0
    ? `${capital(whose(first))} is on ${counted(first.feedCount, "threat list")}`
    : `${capital(whose(first))} is rated ${first.threat}`;
}

/** Who may have done what a listed address was reported for. */
function suspect(own: OwnAddress[], inside: number): string {
  if (inside > 0)
    return own.length === 0 && inside === 1
      ? "the device with this address"
      : "a device in your home";
  return own.every(isV6)
    ? "the machine Homeguard runs on"
    : "a device in your home";
}

/** Why there is no result. */
function unchecked({ keySet, addresses }: PublicAddressState): string {
  if (!keySet)
    return "Your public address is not checked against threat lists.";
  return addresses.length > 0
    ? "One of your public addresses could not be checked against threat lists lately."
    : "Your public address could not be checked against threat lists lately.";
}

/** Which addresses that is about, for the settings: the overview does not name them. */
export function CheckedAddresses() {
  const { data } = usePoll(getOverview, 60_000);
  if (!data) return null;
  const { addresses, network } = data.publicAddress;
  const checked = [
    ...addresses
      .filter((own) => !network || !isV6(own))
      .map(({ address }) => address),
    ...(network ? [network.prefix] : []),
  ];
  if (checked.length === 0) return null;
  return (
    <li>
      <div className="min-w-0">
        <p>Your public addresses</p>
        <p className="mono name text-[13px]">{checked.join(", ")}</p>
      </div>
    </li>
  );
}

/** What the internet's threat lists say about the home itself. */
export function PublicAddress({ state }: { state: PublicAddressState }) {
  const { keySet, failing, addresses, network, networkFailing, checkedAt } =
    state;
  const id = useId();
  const [open, setOpen] = useState(false);
  const listed = addresses.filter(isListed);
  const inside = network?.count ?? 0;
  const found = listed.length > 0 || inside > 0;
  // What was found counts, also while another address could not be checked.
  if (!found && (!keySet || failing))
    return (
      <p className="own-address-off">
        {unchecked(state)}{" "}
        <Link to="/settings?tab=detection">
          {keySet ? "Check the API key" : "Add an API key"}
        </Link>
      </p>
    );
  // The first check is still running.
  if (!checkedAt || (addresses.length === 0 && !found)) return null;

  const checked = (
    <span className="whitespace-nowrap" title={formatDateTime(checkedAt)}>
      checked {formatRelative(checkedAt)}
    </span>
  );
  if (!found) {
    const clean = addresses.filter(({ threat }) => threat === "clean");
    // No evidence is not safe. Only for IPv4: hardly any list has a single IPv6 address, there only the look into the
    // network says something, or that there was none.
    const unknown = addresses.filter(
      (own) => own.threat !== "clean" && !isV6(own),
    );
    const nothing =
      unknown.length > 0 && "Nothing is known about your public IPv4";
    const none = network
      ? "Your IPv6 is on no threat list"
      : networkFailing && "IPv6 not checked";
    const [first, second] = clean;
    if (!first && !nothing && !none) return null;
    if (!first)
      return (
        <p className="own-address-off">
          {nothing || none} {checked}
          {nothing && none && <>. {none}</>}
        </p>
      );
    // The network stands for every IPv6 address of the home.
    const both = !nothing && (network || (second && !networkFailing));
    return (
      <StatusLine
        state="ok"
        title={
          both
            ? "Your public IPv4 and IPv6 are on no threat list"
            : `${isV6(first) ? "Homeguard's IPv6" : "Your public IPv4"} is on no threat list`
        }
      >
        {checked}
        {nothing && <>. {nothing}</>}
        {!both && none && <>. {none}</>}
      </StatusLine>
    );
  }
  const shown = network?.listed.slice(0, maxNamed) ?? [];
  const devices = [
    ...new Set(shown.map(({ device }) => device).filter(Boolean)),
  ];
  return (
    <div>
      <StatusLine
        state="warn"
        title={finding(listed, network)}
        right={
          <Button
            variant="plain"
            aria-expanded={open}
            aria-controls={open ? id : undefined}
            onClick={() => setOpen(!open)}
          >
            {open ? "Hide" : "What this means"}
          </Button>
        }
      >
        {devices.length > 0 && (
          <span className="own-address">{devices.join(", ")}</span>
        )}
        {checked}
      </StatusLine>
      {open && (
        <div id={id} className="own-address-help">
          <p>
            {[
              ...listed.map(({ address }) => address),
              ...shown.map(({ address, device }) =>
                [device, address].filter(Boolean).join(" "),
              ),
              inside > shown.length && `and ${inside - shown.length} more`,
            ]
              .filter(Boolean)
              .join(", ")}
          </p>
          <p>
            Somebody reported{" "}
            {listed.length + inside > 1 ? "these addresses" : "this address"},
            for spam or attacks for example. Either {suspect(listed, inside)}{" "}
            did that, or somebody who had the address before you or shares it
            with you.
          </p>
          <p>
            Look at the <Link to="/signals">signals</Link> and at{" "}
            <Link to="/devices">devices</Link> you do not know. If nothing turns
            up, a new address from your provider usually ends it.
          </p>
        </div>
      )}
    </div>
  );
}
