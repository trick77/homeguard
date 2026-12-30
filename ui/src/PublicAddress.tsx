import { useId, useState } from "react";

import type { OwnAddress, PublicAddressState } from "./api";
import { StatusLine } from "./figures";
import { counted, formatDateTime, formatRelative } from "./format";
import { Link } from "./router";
import { Button } from "./ui";

const isV6 = ({ address }: OwnAddress) => address.includes(":");

/** Every device has an IPv6 address of its own, only Homeguard's is checked. */
const whose = (own: OwnAddress) =>
  isV6(own) ? "Homeguard's IPv6 address" : "Your public IPv4 address";

const isListed = ({ threat, feedCount }: OwnAddress) =>
  feedCount > 0 || threat === "suspicious" || threat === "malicious";

function finding(listed: OwnAddress[]): string {
  const [first, second] = listed;
  if (!first || second) return "Your public addresses have a bad reputation";
  // Rated without being on a list, as an open proxy is.
  return first.feedCount > 0
    ? `${whose(first)} is on ${counted(first.feedCount, "threat list")}`
    : `${whose(first)} is rated ${first.threat}`;
}

/** What the internet's threat lists say about the home itself. */
export function PublicAddress({
  state: { keySet, failing, addresses, checkedAt },
}: {
  state: PublicAddressState;
}) {
  const id = useId();
  const [open, setOpen] = useState(false);
  if (!keySet || failing)
    return (
      <p className="own-address-off">
        {keySet
          ? "Your public address could not be checked against threat lists lately."
          : "Your public address is not checked against threat lists."}{" "}
        <Link to="/settings?tab=detection">
          {keySet ? "Check the API key" : "Add an API key"}
        </Link>
      </p>
    );
  const [first] = addresses;
  // The first check is still running.
  if (!first || !checkedAt) return null;

  const listed = addresses.filter(isListed);
  const fine = listed.length === 0;
  const detail = (
    <>
      {(fine ? addresses : listed).map((own) => (
        <span key={own.address} className="own-address">
          {own.address}
          {fine && addresses.length > 1 && isV6(own) && " (Homeguard's)"}
        </span>
      ))}
      <span className="whitespace-nowrap" title={formatDateTime(checkedAt)}>
        checked {formatRelative(checkedAt)}
      </span>
    </>
  );
  if (fine)
    return (
      <StatusLine
        state="ok"
        title={
          addresses.length > 1
            ? "Your public addresses are on no threat list"
            : `${whose(first)} is on no threat list`
        }
      >
        {detail}
      </StatusLine>
    );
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
        {detail}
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
