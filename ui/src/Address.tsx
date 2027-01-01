import { Fragment } from "react";

import type { Network } from "./api";
import { ShortAddress } from "./ui";

interface Answered {
  answerIp: string;
  answerNetwork: Network | null;
}

/**
 * The addresses and whose they are, or why there is none. rows: what one row of
 * the table shows, which is two queries for a pair.
 */
export function Answer({
  rows,
  rcode = "",
}: {
  rows: Answered[];
  rcode?: string;
}) {
  const groups = byNetwork(rows);
  if (groups.length === 0)
    return (
      <span className="text-muted">
        {rcode && rcode !== "NOERROR" ? rcode : "–"}
      </span>
    );
  return groups.map(({ network, ips }, index) => (
    <div key={ips[0]} className={index > 0 ? "mt-1.5" : undefined}>
      <div className="addresses mono whitespace-nowrap">
        {ips.map((ip, at) => (
          <Fragment key={ip}>
            {at > 0 && (
              <>
                <span className="comma">, </span>
                <br />
              </>
            )}
            <ShortAddress ip={ip} />
          </Fragment>
        ))}
      </div>
      {network && (
        <small>
          <a
            href={`https://lens.ipverse.net/AS${network.asn}`}
            target="_blank"
            rel="noreferrer"
            className="about name"
            title={`AS${network.asn} on lens.ipverse.net`}
          >
            {networkOf(network)}
          </a>
        </small>
      )}
    </div>
  ));
}

/**
 * The different addresses, those whose network reads the same together: a
 * company has several, and its name twice says nothing. The first one is linked.
 */
function byNetwork(rows: Answered[]) {
  const groups: { network: Network | null; ips: string[] }[] = [];
  for (const { answerIp: ip, answerNetwork: network } of rows) {
    if (!ip) continue;
    const name = network && networkOf(network);
    const group = groups.find(
      (other) => (other.network && networkOf(other.network)) === name,
    );
    if (!group) groups.push({ network, ips: [ip] });
    else if (!group.ips.includes(ip)) group.ips.push(ip);
  }
  return groups;
}

/** "Google LLC, US"; the number only for a network without a name */
function networkOf({ asn, name, country, shared }: Network) {
  return (
    [name || `AS${asn}`, country].filter(Boolean).join(", ") +
    (shared ? " and others" : "")
  );
}
