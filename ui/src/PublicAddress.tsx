import { useId, useState } from "react";

import type { OwnAddress, PublicAddressState } from "./api";
import { StatusLine } from "./figures";
import { counted, formatDateTime, formatRelative } from "./format";
import { Link } from "./router";
import { Button } from "./ui";

const isV6 = ({ address }: OwnAddress) => address.includes(":");

/** Every device has an IPv6 address of its own, only Homeguard's is checked. */
const whose = (own: OwnAddress) =>
  isV6(own) ? "Homeguard's IPv6 address" : "your public IPv4 address";

const capital = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);

const isListed = ({ threat, feedCount }: OwnAddress) =>
  feedCount > 0 || threat === "suspicious" || threat === "malicious";

function finding(listed: OwnAddress[]): string {
  const [first, second] = listed;
  if (!first || second) return "Your public addresses have a bad reputation";
  // Rated without being on a list, as an open proxy is.
  return first.feedCount > 0
    ? `${capital(whose(first))} is on ${counted(first.feedCount, "threat list")}`
    : `${capital(whose(first))} is rated ${first.threat}`;
}

/** Why there is no result. */
function unchecked({ keySet, addresses }: PublicAddressState): string {
  if (!keySet)
    return "Your public address is not checked against threat lists.";
  return addresses.length > 0
    ? "One of your public addresses could not be checked against threat lists lately."
    : "Your public address could not be checked against threat lists lately.";
}

/** What the internet's threat lists say about the home itself. */
export function PublicAddress({ state }: { state: PublicAddressState }) {
  const { keySet, failing, addresses, checkedAt } = state;
  const id = useId();
  const [open, setOpen] = useState(false);
  const listed = addresses.filter(isListed);
  // What was found counts, also while another address could not be checked.
  if (listed.length === 0 && (!keySet || failing))
    return (
      <p className="own-address-off">
        {unchecked(state)}{" "}
        <Link to="/settings?tab=detection">
          {keySet ? "Check the API key" : "Add an API key"}
        </Link>
      </p>
    );
  // The first check is still running.
  if (addresses.length === 0 || !checkedAt) return null;

  const detail = (shown: OwnAddress[]) => (
    <>
      {shown.map(({ address }) => (
        <span key={address} className="own-address">
          {address}
        </span>
      ))}
      <span className="whitespace-nowrap" title={formatDateTime(checkedAt)}>
        checked {formatRelative(checkedAt)}
      </span>
    </>
  );
  if (listed.length === 0) {
    const clean = addresses.filter(({ threat }) => threat === "clean");
    // No evidence is not safe. The rule for IPv6: hardly any list has it.
    const unknown = addresses.filter(({ threat }) => threat !== "clean");
    const nothing = unknown.length > 0 && (
      <>Nothing is known about {unknown.map(whose).join(" and ")}</>
    );
    const [first, second] = clean;
    if (!first)
      return (
        <p className="own-address-off">
          {nothing} {detail(unknown)}
        </p>
      );
    return (
      <StatusLine
        state="ok"
        title={
          second
            ? "Your public addresses are on no threat list"
            : `${capital(whose(first))} is on no threat list`
        }
      >
        {detail(clean)}
        {nothing && <>. {nothing}</>}
      </StatusLine>
    );
  }
  return (
    <div>
      <StatusLine
        state="warn"
        title={finding(listed)}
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
        {detail(listed)}
      </StatusLine>
      {open && (
        <div id={id} className="own-address-help">
          <p>
            Somebody reported this address, for spam or attacks for example.
            Either{" "}
            {listed.every(isV6)
              ? "the machine Homeguard runs on"
              : "a device in your home"}{" "}
            did that, or somebody who had the address before you or shares it
            with you.
          </p>
          <p>
            Look at the <Link to="/signals">signals</Link> and at devices you do
            not know. If nothing turns up, a new address from your provider
            usually ends it.
          </p>
        </div>
      )}
    </div>
  );
}
