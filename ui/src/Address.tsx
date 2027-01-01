import {
  type ReactNode,
  useEffect,
  useEffectEvent,
  useId,
  useRef,
  useState,
} from "react";

import {
  type AddressInfo,
  type AddrInfoStatus,
  ApiError,
  errorMessage,
  getAddrInfo,
  getNetwork,
  lookUpAddresses,
  type Network,
  type NetworkDetails,
} from "./api";
import {
  counted,
  formatCompact,
  formatInteger,
  formatMonth,
  formatPercent,
} from "./format";
import { Link } from "./router";
import { Button, Pill, ShortAddress, usePoll } from "./ui";

/** An address on this page: what a lookup brought and how the last one went. */
interface Looked {
  info?: AddressInfo;
  busy?: boolean;
  problem?: string;
}

export interface AddressDetails {
  /** Without a key nothing can be looked up. undefined: not known yet. */
  keySet: boolean | undefined;
  /** Why it is not known whether there is one. */
  keyProblem: string | undefined;
  /** By address. */
  looked: Record<string, Looked>;
  /** At most maxLookupAddresses; quiet: a failure shows nowhere. */
  lookUp: (addresses: string[], quiet?: boolean) => Promise<void>;
}

const lookupProblems: Record<AddrInfoStatus, string> = {
  off: "No key is set.",
  // Also while the gateway wants fewer calls.
  ready: "No details now, try again later.",
  key_refused: "The gateway refused the key.",
  quota: "This month's lookups are used up.",
  failing: "The gateway is not answering.",
};

/** One per page: the rows share what was looked up, and polls keep it. */
export function useAddressDetails(): AddressDetails {
  const { data, error } = usePoll(getAddrInfo, 60_000);
  const [looked, setLooked] = useState<Record<string, Looked>>({});
  return {
    keySet: data?.keySet,
    keyProblem: !data && error ? errorMessage(error) : undefined,
    looked,
    lookUp: async (addresses, quiet = false) => {
      const update = (change: (address: string, before: Looked) => Looked) =>
        setLooked((now) => ({
          ...now,
          ...Object.fromEntries(
            addresses.map((address) => [
              address,
              change(address, now[address] ?? {}),
            ]),
          ),
        }));
      update((_, { info }) => ({ info, busy: true }));
      try {
        // A click asks the gateway; what nobody clicked may be known already.
        const { details, status } = await lookUpAddresses(addresses, !quiet);
        const found = new Map(details.map((info) => [info.address, info]));
        update((address, before) => {
          const info = found.get(address);
          // What comes with another status is from an earlier lookup.
          const failed = !quiet && (!info || status !== "ready");
          return {
            info: info ?? before.info,
            problem: failed ? lookupProblems[status] : undefined,
          };
        });
      } catch (error) {
        update((_, { info }) => ({
          info,
          problem: quiet ? undefined : errorMessage(error),
        }));
      }
    },
  };
}

/** Of the row's and the looked up one the later. */
function latest(stored: AddressInfo | null, looked: AddressInfo | undefined) {
  if (!stored || !looked) return stored ?? looked;
  return Date.parse(looked.checkedAt) > Date.parse(stored.checkedAt)
    ? looked
    : stored;
}

/** The address a row was answered with, and whether its details are open. */
export interface AnswerState {
  ip: string;
  isPublic: boolean;
  network: Network | null;
  details: AddressDetails;
  /** What was said about the address; nothing without a key. */
  info: AddressInfo | undefined;
  id: string;
  open: boolean;
  toggle: () => void;
}

export function useAnswer(
  row: {
    answerIp: string;
    answerPublic: boolean;
    answerInfo: AddressInfo | null;
    answerNetwork: Network | null;
  },
  details: AddressDetails,
): AnswerState {
  const id = useId();
  const [open, setOpen] = useState(false);
  const { keySet, looked, lookUp } = details;
  const ip = row.answerIp;
  const info = keySet ? latest(row.answerInfo, looked[ip]?.info) : undefined;
  const ask = () => {
    if (!looked[ip]?.busy) void lookUp([ip]);
  };
  /** Opened before it was known whether there is a key. */
  const waiting = useRef(false);
  const onKey = useEffectEvent(() => {
    if (waiting.current) ask();
    waiting.current = false;
  });
  useEffect(() => {
    if (keySet) onKey();
  }, [keySet]);
  return {
    ip,
    isPublic: row.answerPublic,
    network: row.answerNetwork,
    details,
    info,
    id,
    open,
    toggle: () => {
      setOpen(!open);
      // A click is what a lookup costs: each counts against the month's.
      if (!open && keySet) ask();
      waiting.current = !open && keySet === undefined;
    },
  };
}

/** The address, whose it is and on how many lists, or why there is none. */
export function Answer({
  answer: { ip, isPublic, network, info, id, open, toggle },
  rcode = "",
}: {
  answer: AnswerState;
  rcode?: string;
}) {
  if (!ip)
    return (
      <span className="text-muted">
        {rcode && rcode !== "NOERROR" ? rcode : "–"}
      </span>
    );
  const address = (
    <span className="mono whitespace-nowrap">
      <ShortAddress ip={ip} />
    </span>
  );
  if (!isPublic) return address;
  // Never empty: it is what opens the details.
  const name = network ? networkOf(network) : "Unknown network";
  return (
    <>
      <span>
        {address}{" "}
        {info && (
          <span
            className={`ml-1 inline-block text-[12.5px] leading-none ${toneOf(info)}`}
          >
            {ratingOf(info)}
          </span>
        )}
      </span>
      <small>
        <button
          type="button"
          className="about name"
          title="Threat lists and network"
          aria-label={`About ${ip}`}
          aria-description={name}
          aria-expanded={open}
          aria-controls={open ? id : undefined}
          onClick={toggle}
        >
          {name}
        </button>
      </small>
    </>
  );
}

/** "Google LLC, US"; the number only for a network without a name */
function networkOf({ asn, name, country, shared }: Network) {
  return (
    [name || `AS${asn}`, country].filter(Boolean).join(", ") +
    (shared ? " and others" : "")
  );
}

/**
 * Of the address alone. What its network is known for says nothing about it:
 * a hoster's other customers are not its own.
 */
function ratingOf({ threat, feedCount }: AddressInfo) {
  if (feedCount > 0) return `On ${counted(feedCount, "threat list")}`;
  // Rated without being on a list, as an open proxy is.
  if (threat === "suspicious" || threat === "malicious")
    return `Rated ${threat}`;
  // The gateway had nothing to say, which is not the same as no list.
  return threat === "unknown" ? "Not rated" : "On no threat list";
}

function toneOf({ threat, feedCount }: AddressInfo) {
  if (threat === "malicious") return "text-danger-ink";
  return threat === "suspicious" || feedCount > 0 ? "text-ochre" : "text-muted";
}

/** Below the row, over its whole width: what is known about its address. */
export function AnswerDetail({
  answer,
  columns,
}: {
  answer: AnswerState;
  columns: number;
}) {
  const { ip, details, info, id, open } = answer;
  // Also where the row has none: the networks may have come since.
  const { data, none, problem } = useNetwork(open ? ip : "");
  if (!open) return null;
  return (
    <tr className="detail">
      <td colSpan={columns} id={id}>
        <div className="address">
          <Part title="This address">
            {/* In full, the row may have it shortened. */}
            <p className="mono name mb-2">{ip}</p>
            <AboutAddress ip={ip} info={info} details={details} />
          </Part>
          {data ? (
            <>
              <Part title="Network">
                <AboutNetwork network={data} info={info} />
              </Part>
              <Part title="Connections">
                <Connections network={data} />
              </Part>
            </>
          ) : (
            <Part title="Network">
              {problem ? (
                <p role="alert" className="text-ochre">
                  {problem}
                </p>
              ) : (
                <p className="text-muted">
                  {none ? "No network is known for this address." : "Loading …"}
                </p>
              )}
            </Part>
          )}
        </div>
      </td>
    </tr>
  );
}

/** All about the network of an address, "" for none. */
function useNetwork(ip: string) {
  const [loaded, setLoaded] = useState<{
    ip: string;
    data?: NetworkDetails;
    none?: boolean;
    problem?: string;
  }>();
  useEffect(() => {
    if (!ip) return;
    const controller = new AbortController();
    const { signal } = controller;
    getNetwork(ip, signal).then(
      (data) => {
        if (!signal.aborted) setLoaded({ ip, data });
      },
      (error: unknown) => {
        if (signal.aborted) return;
        const none = error instanceof ApiError && error.status === 404;
        setLoaded({
          ip,
          none,
          problem: none ? undefined : errorMessage(error),
        });
      },
    );
    return () => controller.abort();
  }, [ip]);
  return loaded?.ip === ip
    ? loaded
    : { data: undefined, none: false, problem: undefined };
}

function Part({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section>
      <h4>{title}</h4>
      {children}
    </section>
  );
}

function Fields({ of }: { of: [label: string, value: ReactNode][] }) {
  return (
    <dl>
      {of
        .filter(([, value]) => value)
        .map(([label, value]) => (
          <div key={label}>
            <dt>{label}</dt>
            <dd className="name">{value}</dd>
          </div>
        ))}
    </dl>
  );
}

function AboutAddress({
  ip,
  info,
  details: { keySet, keyProblem, looked, lookUp },
}: {
  ip: string;
  info: AddressInfo | undefined;
  details: AddressDetails;
}) {
  const { busy = false, problem } = looked[ip] ?? {};
  if (keyProblem)
    return (
      <p role="alert" className="text-ochre">
        {keyProblem}
      </p>
    );
  if (keySet === undefined) return <p className="text-muted">Loading …</p>;
  if (!keySet)
    return (
      <p className="text-muted">
        Not checked against threat lists.{" "}
        <Link to="/settings?tab=detection">Add an API key</Link>
      </p>
    );
  return (
    <>
      {info ? (
        <>
          <p className={`text-xl leading-snug ${toneOf(info)}`}>
            {ratingOf(info)}
          </p>
          <p className="mb-3 text-muted">
            {toneOf(info) === "text-muted"
              ? "No proof that it is harmless"
              : "Somebody reported it, for attacks or spam for example"}
          </p>
          <Fields of={[["Hostname", info.hostname]]} />
        </>
      ) : (
        busy && <p className="text-muted">Asking ipverse …</p>
      )}
      {problem && (
        <p role="alert" className="mt-2 text-ochre">
          {problem}
        </p>
      )}
      {!info && !busy && (
        <Button className="mt-3" onClick={() => void lookUp([ip])}>
          Look up
        </Button>
      )}
    </>
  );
}

const categories: Record<string, string> = {
  business: "Business",
  education_research: "Education and research",
  government_admin: "Government",
  hosting: "Hosting",
  isp: "Internet provider",
};

const roles: Record<string, string> = {
  access_provider: "Access provider",
  content_network: "Content network",
  major_transit: "Major transit network",
  midsize_transit: "Mid-size transit network",
  stub: "Edge network",
  tier1_transit: "Tier 1 transit network",
};

function AboutNetwork({
  network,
  info,
}: {
  network: NetworkDetails;
  info: AddressInfo | undefined;
}) {
  const { asn, ipv4, ipv4Blocks, ipv6Blocks } = network;
  const blocks = [
    ipv4Blocks > 0 && `${formatInteger(ipv4Blocks)} IPv4`,
    ipv6Blocks > 0 && `${formatInteger(ipv6Blocks)} IPv6`,
  ];
  return (
    <>
      <Fields
        of={[
          ["Owner", network.name],
          [
            "AS",
            <>
              AS{asn} <span className="text-muted">{network.handle}</span>
            </>,
          ],
          ["Country", network.countryName || network.country],
          ["Kind", categories[network.category] ?? network.category],
          ["Registered", formatMonth(network.registered)],
          ["Size", ipv4 > 0 && `${formatCompact(ipv4)} IPv4 addresses`],
          ["Blocks", blocks.filter(Boolean).join(", ")],
          ["This block", network.prefix],
          [
            "Flagged",
            // The gateway may see the address in another network.
            info?.reputation && info.asn === asn && (
              <>
                {formatPercent(info.flaggedPercent, 100)}{" "}
                <span className="text-muted">
                  of the whole network, not this address
                </span>
              </>
            ),
          ],
        ]}
      />
      {network.shared && (
        <p className="mt-3 text-muted">
          Other networks announce this block too. Which one answers is not
          known.
        </p>
      )}
    </>
  );
}

function Connections({ network }: { network: NetworkDetails }) {
  if (!network.connected)
    return <p className="text-muted">Nothing is known.</p>;
  const { providers, providerNum, customers, peers } = network;
  const more = providerNum - providers.length;
  return (
    <Fields
      of={[
        ["Role", roles[network.role] ?? network.role],
        [
          "Connected by",
          providers.length > 0 && (
            <span className="flex flex-wrap items-center gap-1.5">
              {providers.map(({ asn, name }) => (
                <span key={asn} title={`AS${asn}`}>
                  <Pill>{name || `AS${asn}`}</Pill>
                </span>
              ))}
              {more > 0 && (
                <span className="text-muted">
                  and {formatInteger(more)} more
                </span>
              )}
            </span>
          ),
        ],
        [
          "Carries",
          customers > 0
            ? counted(customers, "other network")
            : "No other network",
        ],
        ["Peers with", peers > 0 ? counted(peers, "network") : "None"],
      ]}
    />
  );
}
