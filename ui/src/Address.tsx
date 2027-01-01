import {
  Fragment,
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
  /**
   * The keys of the queries whose answer is unfolded. Not kept by the row: it
   * is another one once the other query of its pair is there.
   */
  opened: string[];
  unfold: (answers: { key: string; ip: string }[], open: boolean) => void;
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
  const [opened, setOpened] = useState<string[]>([]);
  const keySet = data?.keySet;

  async function lookUp(addresses: string[], quiet = false) {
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
  }

  const ask = (ips: string[]) => {
    const idle = ips.filter((ip) => !looked[ip]?.busy);
    if (idle.length > 0) void lookUp(idle);
  };
  /** Opened before it was known whether there is a key. */
  const waiting = useRef<string[]>([]);
  const onKey = useEffectEvent(() => {
    ask(waiting.current);
    waiting.current = [];
  });
  useEffect(() => {
    if (keySet) onKey();
  }, [keySet]);

  return {
    keySet,
    keyProblem: !data && error ? errorMessage(error) : undefined,
    looked,
    lookUp,
    opened,
    unfold: (answers, open) => {
      const keys = answers.map(({ key }) => key);
      const ips = answers.map(({ ip }) => ip);
      const rest = (all: string[], of: string[]) =>
        all.filter((each) => !of.includes(each));
      setOpened((now) => [...rest(now, keys), ...(open ? keys : [])]);
      // A click is what a lookup costs: each counts against the month's.
      if (open && keySet) ask(ips);
      waiting.current = [
        ...rest(waiting.current, ips),
        ...(open && keySet === undefined ? ips : []),
      ];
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

interface AnswerAddress {
  ip: string;
  /** What was said about the address; nothing without a key. */
  info: AddressInfo | undefined;
}

/** Addresses of one network, and whether their details are open. */
interface AnswerGroup {
  addresses: AnswerAddress[];
  isPublic: boolean;
  network: Network | null;
  id: string;
  open: boolean;
  toggle: () => void;
}

/** The addresses a row was answered with. */
export interface AnswerState {
  /** None without an address. */
  groups: AnswerGroup[];
  details: AddressDetails;
}

interface AnswerRow {
  /** Stays with the query when the page loads anew. */
  key: string;
  answerIp: string;
  answerPublic: boolean;
  answerInfo: AddressInfo | null;
  answerNetwork: Network | null;
}

/** rows: what one row of the table shows, which is two queries for a pair. */
export function useAnswer(
  rows: AnswerRow[],
  details: AddressDetails,
): AnswerState {
  const id = useId();
  const { keySet, looked, opened, unfold } = details;
  return {
    groups: byNetwork(rows).map((group, index) => {
      // Any: the other one may have come since.
      const open = group.some(({ key }) => opened.includes(key));
      return {
        addresses: group.map(({ answerIp, answerInfo }) => ({
          ip: answerIp,
          info: keySet ? latest(answerInfo, looked[answerIp]?.info) : undefined,
        })),
        isPublic: group.every(({ answerPublic }) => answerPublic),
        network: group[0]?.answerNetwork ?? null,
        id: `${id}-${index}`,
        open,
        toggle: () =>
          unfold(
            group.map(({ key, answerIp }) => ({ key, ip: answerIp })),
            !open,
          ),
      };
    }),
    details,
  };
}

/** Those with an address; public ones of the same network together. */
function byNetwork(rows: AnswerRow[]): AnswerRow[][] {
  const groups: AnswerRow[][] = [];
  for (const row of rows) {
    if (!row.answerIp) continue;
    const group = groups.find(
      ([other]) =>
        other?.answerPublic &&
        row.answerPublic &&
        nameOf(other.answerNetwork) === nameOf(row.answerNetwork) &&
        other.answerNetwork?.asn === row.answerNetwork?.asn,
    );
    if (group) group.push(row);
    else groups.push([row]);
  }
  return groups;
}

/** The addresses, whose they are and on how many lists, or why there is none. */
export function Answer({
  answer: { groups },
  rcode = "",
}: {
  answer: AnswerState;
  rcode?: string;
}) {
  if (groups.length === 0)
    return (
      <span className="text-muted">
        {rcode && rcode !== "NOERROR" ? rcode : "–"}
      </span>
    );
  return groups.map(
    ({ addresses, isPublic, network, id, open, toggle }, index) => (
      <div key={id} className={index > 0 ? "mt-1.5" : undefined}>
        {addresses.map(({ ip, info }) => (
          <div key={ip}>
            {/* The margin is the address's: on a line of its own the rating starts at the edge. */}
            <span className="mono mr-1 whitespace-nowrap">
              <ShortAddress ip={ip} />
            </span>{" "}
            {info && (
              <span
                className={`inline-block text-[12.5px] leading-none ${toneOf(info)}`}
              >
                {ratingOf(info)}
              </span>
            )}
          </div>
        ))}
        {isPublic && (
          <small>
            <button
              type="button"
              className="about name"
              title="Threat lists and network"
              aria-label={`About ${addresses.map(({ ip }) => ip).join(" and ")}`}
              aria-description={nameOf(network)}
              aria-expanded={open}
              aria-controls={open ? id : undefined}
              onClick={toggle}
            >
              {nameOf(network)}
            </button>
          </small>
        )}
      </div>
    ),
  );
}

/** Never empty: it is what opens the details. */
const nameOf = (network: Network | null) =>
  network ? networkOf(network) : "Unknown network";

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

/** Below the row, over its whole width: what is known about its addresses. */
export function AnswerDetail({
  answer: { groups, details },
  columns,
}: {
  answer: AnswerState;
  columns: number;
}) {
  return groups
    .filter(({ open }) => open)
    .map(({ id, addresses }) => (
      <tr key={id} className="detail">
        <td colSpan={columns} id={id}>
          <div className="address">
            <AboutGroup addresses={addresses} details={details} />
          </div>
        </td>
      </tr>
    ));
}

function AboutGroup({
  addresses,
  details,
}: {
  addresses: AnswerAddress[];
  details: AddressDetails;
}) {
  // Also where the row has none: the networks may have come since.
  const { networks, problem } = useNetworks(addresses.map(({ ip }) => ip));
  const these = addresses.length > 1 ? "these addresses" : "this address";
  const unchecked = uncheckedFor(details);
  return (
    <>
      <Part title={addresses.length > 1 ? "These addresses" : "This address"}>
        {addresses.map(({ ip, info }) => (
          <div key={ip} className="[div+&]:mt-5">
            {/* In full, the row may have it shortened. */}
            <p className="mono name mb-2">{ip}</p>
            {!unchecked && (
              <AboutAddress ip={ip} info={info} details={details} />
            )}
          </div>
        ))}
        {unchecked}
      </Part>
      {!networks && (
        <Part title="Network">
          {problem ? (
            <p role="alert" className="text-ochre">
              {problem}
            </p>
          ) : (
            <p className="text-muted">Loading …</p>
          )}
        </Part>
      )}
      {networks?.map(({ ips, found }) => {
        // The row may have been from before the networks were there.
        const of = networks.length > 1 ? ` of ${ips.join(", ")}` : "";
        const [network] = found;
        if (!network)
          return (
            <Part key="" title={`Network${of}`}>
              <p className="text-muted">
                No network is known for{" "}
                {ips.length > 1 ? "these addresses" : "this address"}.
              </p>
            </Part>
          );
        return (
          <Fragment key={network.asn}>
            <Part title={`Network${of}`}>
              <AboutNetwork
                network={network}
                blocks={[...new Set(found.map(({ prefix }) => prefix))]}
                shared={found.some(({ shared }) => shared)}
                // The gateway may see an address in another network.
                info={addresses
                  .map(({ info }) => info)
                  .find((info) => info?.reputation && info.asn === network.asn)}
                these={these}
              />
            </Part>
            <Part title="Connections">
              <Connections network={network} />
            </Part>
          </Fragment>
        );
      })}
    </>
  );
}

interface FoundNetwork {
  ips: string[];
  /** The same network, by its block each address is in. Empty: none is known. */
  found: NetworkDetails[];
}

/** All about the networks of addresses, which mostly are one. */
function useNetworks(ips: string[]): {
  networks?: FoundNetwork[];
  problem?: string;
} {
  const key = ips.join(" ");
  const [loaded, setLoaded] = useState<{
    key: string;
    networks?: FoundNetwork[];
    problem?: string;
  }>();
  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    networksOf(key.split(" "), signal).then(
      (networks) => {
        if (!signal.aborted) setLoaded({ key, networks });
      },
      (error: unknown) => {
        if (!signal.aborted) setLoaded({ key, problem: errorMessage(error) });
      },
    );
    return () => controller.abort();
  }, [key]);
  return loaded?.key === key ? loaded : {};
}

async function networksOf(ips: string[], signal: AbortSignal) {
  const details = await Promise.all(
    ips.map((ip) =>
      getNetwork(ip, signal).catch((error: unknown) => {
        if (error instanceof ApiError && error.status === 404) return undefined;
        throw error;
      }),
    ),
  );
  const networks = new Map<number | undefined, FoundNetwork>();
  ips.forEach((ip, index) => {
    const network = details[index];
    const same = networks.get(network?.asn) ?? { ips: [], found: [] };
    same.ips.push(ip);
    if (network) same.found.push(network);
    networks.set(network?.asn, same);
  });
  return [...networks.values()];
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

/** Why no address can be looked up, undefined when they can. */
function uncheckedFor({ keySet, keyProblem }: AddressDetails): ReactNode {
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
  return undefined;
}

function AboutAddress({
  ip,
  info,
  details: { looked, lookUp },
}: AnswerAddress & { details: AddressDetails }) {
  const { busy = false, problem } = looked[ip] ?? {};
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
  blocks,
  shared,
  info,
  these,
}: {
  network: NetworkDetails;
  /** Those the addresses are in. */
  blocks: string[];
  shared: boolean;
  /** Of an address in it, for what the whole network is known for. */
  info: AddressInfo | undefined;
  /** "this address" */
  these: string;
}) {
  const { asn, ipv4, ipv4Blocks, ipv6Blocks } = network;
  const all = [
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
          ["Blocks", all.filter(Boolean).join(", ")],
          [
            blocks.length > 1 ? "These blocks" : "This block",
            blocks.join(", "),
          ],
          [
            "Flagged",
            info && (
              <>
                {formatPercent(info.flaggedPercent, 100)}{" "}
                <span className="text-muted">
                  of the whole network, not {these}
                </span>
              </>
            ),
          ],
        ]}
      />
      {shared && (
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
