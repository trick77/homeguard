import {
  type ComponentProps,
  useEffect,
  useEffectEvent,
  useId,
  useMemo,
  useState,
} from "react";

import {
  type AddressInfo,
  type AddrInfoStatus,
  type Device,
  errorMessage,
  getAddrInfo,
  getDevices,
  getPolicies,
  getQueries,
  getRules,
  lookUpAddresses,
  type Policy,
  type Query,
  type QueryFilter,
  type QueryNote,
  type Result,
  type Rules,
} from "./api";
import {
  deviceLabel,
  formatDateTime,
  formatDuration,
  formatPercent,
  formatRelative,
  formatTime,
} from "./format";
import { covers, ownRule, type RuleAction, validName } from "./ownRules";
import { profileOf, RuleDialog, ruleActionFor, RuleNow } from "./QueryRule";
import { exactly, Link, navigate, queriesPath, useQueryParam } from "./router";
import {
  Button,
  Empty,
  ErrorBox,
  PageHead,
  Panel,
  Pill,
  Seg,
  usePoll,
} from "./ui";

const typingPause = 300;

const results = [
  { value: "all", label: "All" },
  { value: "allowed", label: "Allowed" },
  { value: "blocked", label: "Blocked" },
  { value: "threat_blocked", label: "Threat blocked" },
] as const satisfies { value: Result | "all"; label: string }[];

interface Loaded {
  /** What was asked for: the page is current while it is the view's filter. */
  filter: QueryFilter;
  queries?: Query[];
  next: string | null;
  problem?: string;
}

const sameFilter = (a: QueryFilter, b: QueryFilter) =>
  a.result === b.result &&
  a.device === b.device &&
  a.client === b.client &&
  a.q === b.q;

export function Queries() {
  // The filter is the page's address: other views link to it.
  const device = Number(useQueryParam("device")) || undefined;
  const client = useQueryParam("client") || undefined;
  const q = useQueryParam("q")?.trim() || undefined;
  const wanted = useQueryParam("result");
  const shown = results.find(({ value }) => value === wanted)?.value ?? "all";
  const result = shown === "all" ? undefined : shown;
  // A new object asks again, an equal one included: that is the refresh.
  const [asked, setAsked] = useState<QueryFilter>({});
  const filter = useMemo<QueryFilter>(
    () => ({ ...asked, result, device, client, q }),
    [asked, result, device, client, q],
  );
  const [text, setText] = useState(q ?? "");
  const [searched, setSearched] = useState(q);
  if (searched !== q) {
    setSearched(q);
    // Not while it says the same: that would take a typed space away.
    if (text.trim() !== (q ?? "")) setText(q ?? "");
  }
  const [loaded, setLoaded] = useState<Loaded>();
  const [loadingMore, setLoadingMore] = useState(false);
  const {
    data: devices,
    error: devicesError,
    reload: reloadDevices,
  } = usePoll(getDevices, 60_000);
  const details = useAddressDetails();
  const {
    data: own,
    error: ownError,
    reload: reloadOwn,
  } = usePoll(getOwnRules, 60_000);
  const [asking, setAsking] = useState<{ query: Query; action: RuleAction }>();
  const askedProfile =
    asking && profileOf(asking.query, own?.policies, devices);
  // Of a rule whose dialog was closed. Stands until the log is asked anew.
  const [ruleProblem, setRuleProblem] = useState<string>();
  const [problemFor, setProblemFor] = useState(filter);
  if (problemFor !== filter) {
    setProblemFor(filter);
    setRuleProblem(undefined);
  }

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    getQueries(filter, signal).then(
      (page) => {
        if (!signal.aborted) setLoaded({ filter, ...page });
      },
      (error: unknown) => {
        if (signal.aborted) return;
        const problem = errorMessage(error);
        // Rows of another filter would pass for the answer to this one.
        setLoaded((before) =>
          before && sameFilter(before.filter, filter)
            ? { ...before, filter, problem }
            : { filter, next: null, problem },
        );
      },
    );
    return () => controller.abort();
  }, [filter]);

  const choose = (change: QueryFilter) =>
    navigate(queriesPath({ ...filter, ...change }));

  function search() {
    const typed = text.trim() || undefined;
    // Back leads to the page before, not through what was typed.
    if (typed !== q)
      navigate(queriesPath({ ...filter, q: typed }), { replace: true });
  }

  const onPause = useEffectEvent(search);
  useEffect(() => {
    const timer = window.setTimeout(() => onPause(), typingPause);
    return () => window.clearTimeout(timer);
  }, [text]);

  async function loadMore(page: Loaded) {
    setLoadingMore(true);
    // Whatever replaced the page meanwhile stays as it is.
    const update = (change: (page: Loaded) => Loaded) =>
      setLoaded((now) => (now === page ? change(now) : now));
    try {
      const more = await getQueries({
        ...page.filter,
        before: page.next ?? undefined,
      });
      update(({ filter, queries = [] }) => ({
        filter,
        queries: [...queries, ...more.queries],
        next: more.next,
      }));
    } catch (error) {
      update((now) => ({ ...now, problem: errorMessage(error) }));
    }
    setLoadingMore(false);
  }

  const busy = loaded?.filter !== filter;
  const queries = loaded?.queries;
  const pollError = devicesError ?? ownError;
  const problem = loaded?.problem ?? (pollError && errorMessage(pollError));
  return (
    <>
      {ruleProblem && <ErrorBox>{ruleProblem}</ErrorBox>}
      {problem && <ErrorBox>{problem}</ErrorBox>}
      {own && askedProfile && (
        <RuleDialog
          {...asking}
          known={askedProfile}
          policies={own.policies}
          rules={own.rules}
          onClose={() => setAsking(undefined)}
          // The log is not asked anew: on a busy one the row would move away.
          onWritten={() => {
            setRuleProblem(undefined);
            reloadOwn();
            // The dialog may know of another profile than the rows do.
            reloadDevices();
          }}
          onLateProblem={setRuleProblem}
        />
      )}
      <PageHead title="Queries" sub={!loaded && "Loading …"} />
      <div className="filters">
        <input
          type="search"
          className="field grow"
          placeholder="Search name"
          aria-label="Search name"
          title='In quotes, as "example.com", it finds exactly that name.'
          value={text}
          onChange={(event) => setText(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === "Enter") search();
          }}
        />
        <Seg
          label="Result"
          options={results}
          value={shown}
          onChange={(value) =>
            choose({ result: value === "all" ? undefined : value })
          }
        />
        <select
          className="field"
          aria-label="Device"
          value={device ?? ""}
          // Takes the place of a client: another device's would match nothing.
          onChange={({ target: { value } }) =>
            choose({ device: Number(value) || undefined, client: undefined })
          }
        >
          <option value="">All devices</option>
          {/* Removed, merged or not loaded: without an option of its own the
              list would claim to show all. */}
          {device && !devices?.some(({ id }) => id === device) && (
            <option value={device}>Device {device}</option>
          )}
          {devices?.map((device) => (
            <option key={device.id} value={device.id}>
              {deviceLabel(device.label, device.addresses[0])}
            </option>
          ))}
        </select>
        {client && (
          <Button
            // An IPv6 address is wider than a phone.
            className="max-w-full text-left whitespace-normal"
            aria-label={`From ${client}, remove this filter`}
            title="Remove this filter"
            onClick={() => choose({ client: undefined })}
          >
            <span className="name">From {client}</span>
            <span aria-hidden="true" className="ml-2">
              ×
            </span>
          </Button>
        )}
        <Button onClick={() => setAsked({})}>Refresh</Button>
      </div>
      {queries && (
        <>
          <Panel className={busy ? "opacity-60" : undefined}>
            {queries.length === 0 ? (
              <Empty>
                {sameFilter(loaded!.filter, {})
                  ? "No queries yet."
                  : "No queries match."}
              </Empty>
            ) : (
              <QueryTable
                queries={queries}
                filter={filter}
                details={details}
                own={own}
                devices={devices}
                onAsk={(query, action) => setAsking({ query, action })}
              />
            )}
          </Panel>
          {loaded!.next !== null && (
            <Button
              className="mt-4"
              disabled={busy || loadingMore}
              onClick={() => void loadMore(loaded!)}
            >
              Load more
            </Button>
          )}
          <p className="note">
            How long queries are kept is set in the{" "}
            <Link to="/settings?tab=system">settings</Link>.
          </p>
        </>
      )}
    </>
  );
}

/** The owner's own domains: those for every profile, and each profile's. */
interface OwnRules {
  rules: Rules;
  policies: Policy[];
}

async function getOwnRules(signal: AbortSignal): Promise<OwnRules> {
  const [rules, policies] = await Promise.all([
    getRules(signal),
    getPolicies(signal),
  ]);
  return { rules, policies };
}

function QueryTable({
  queries,
  filter,
  details,
  own,
  devices,
  onAsk,
}: {
  queries: Query[];
  /** The view's: a row's device, address or name is added to it. */
  filter: QueryFilter;
  details: AddressDetails;
  /** undefined until they are there: what a row offers depends on them. */
  own: OwnRules | undefined;
  /** They know their profile of today, the rows the one when they loaded. */
  devices: Device[] | undefined;
  onAsk: (query: Query, action: RuleAction) => void;
}) {
  return (
    <div className="table-scroll">
      <table className="t min-w-[1060px]">
        <thead>
          <tr>
            <th>Time</th>
            <th>Device</th>
            <th>Name</th>
            <th>Type</th>
            {/* Room for RuleNow, which takes none itself. */}
            <th className="min-w-48">Result</th>
            <th>Answer</th>
            <th className="num">Duration</th>
            {/* As wide without a button as with one. */}
            <th className="w-25 min-w-25" aria-label="Block or allow" />
          </tr>
        </thead>
        <tbody>
          {queries.map((query) => (
            <QueryRow
              key={query.id}
              query={query}
              filter={filter}
              details={details}
              own={own}
              devices={devices}
              onAsk={onAsk}
            />
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Refused, or it would have been without a pause. */
const wasRefused = ({ result, note }: Query) =>
  result !== "allowed" || passedNotes[note] !== undefined;

const ownReason = "Own rule";

/**
 * What refused the name. The rule only where RuledName cannot show it: it was
 * for an alias the name led to, or it is an address at home.
 */
function reasonOf({ name, note, rule, service, list, listRemoved }: Query) {
  const source =
    service ||
    list ||
    (listRemoved ? "List since removed" : note === "" && rule && ownReason);
  // The note of a pause hides which of the owner's settings it was.
  if (!rule || covers(rule, name))
    return source || (note === "paused" && "Own rule or profile");
  return source ? `${source}: alias ${rule}` : rule;
}

/** The name, with the domain of the rule that refused it marked in it. */
function RuledName({ query }: { query: Query }) {
  const { name, rule } = query;
  if (!wasRefused(query) || !rule || rule === name || !covers(rule, name))
    return name;
  return (
    <>
      <span className="text-muted">{name.slice(0, -rule.length)}</span>
      <span title={`The rule is for ${rule}`}>{rule}</span>
    </>
  );
}

function QueryRow({
  query,
  filter,
  details,
  own,
  devices,
  onAsk,
}: Omit<ComponentProps<typeof QueryTable>, "queries"> & { query: Query }) {
  const profile = profileOf(query, own?.policies, devices);
  const rule = own && ownRule(query.name, profile, own.rules);
  const action = validName(query.name) ? ruleActionFor(query) : undefined;
  // A rewrite and a ban go before any rule: it changes nothing here.
  const ruled = query.note !== "rewritten" && query.note !== "banned";
  const reason = wasRefused(query) && reasonOf(query);
  // Then RuleNow alone says it, with the way to the rule.
  const decided =
    reason === ownReason &&
    rule?.action === "block" &&
    rule.domain === query.rule;
  return (
    <tr>
      <td>
        <LogTime ts={query.ts} />
      </td>
      <td>
        {query.deviceName && (
          <Link
            // Takes the place of a client, as the choice above the table does.
            to={queriesPath({
              ...filter,
              device: query.deviceId,
              client: undefined,
            })}
            className="block w-fit text-inherit"
            title={`Only queries of ${query.deviceName}`}
            aria-current={undefined}
          >
            {query.deviceName}
          </Link>
        )}
        {query.clientIp ? (
          <Link
            to={queriesPath({ ...filter, client: query.clientIp })}
            // Not .name: a long name beside it would squeeze the address.
            className={
              query.deviceName
                ? "mono mt-px block w-fit"
                : "block w-fit text-inherit"
            }
            title={`Only queries from ${query.clientIp}`}
            aria-current={undefined}
          >
            {query.clientIp}
          </Link>
        ) : (
          !query.deviceName && deviceLabel("", undefined)
        )}
      </td>
      <td>
        <Link
          to={queriesPath({ ...filter, q: exactly(query.name) })}
          className="name text-inherit"
          title={`Only queries for ${query.name}`}
          aria-current={undefined}
        >
          <RuledName query={query} />
        </Link>
      </td>
      <td>{query.qtype}</td>
      <td>
        <ResultPill
          result={query.result}
          cached={query.cached}
          note={query.note}
        />
        {reason && !decided && <small className="name">{reason}</small>}
        {query.route && <small className="name">via {query.route}</small>}
        {ruled && rule && profile && (
          <RuleNow rule={rule} profile={profile} decided={decided} />
        )}
      </td>
      <td>
        <Answer
          ip={query.answerIp}
          rcode={query.rcode}
          isPublic={query.answerPublic}
          stored={query.answerInfo}
          details={details}
        />
      </td>
      <td className="num">{formatDuration(query.durationMs)}</td>
      <td className="num">
        {profile && action && rule?.action !== action && (
          <Button
            variant="plain"
            // No higher than a line of the row.
            className="-my-1"
            aria-label={`${action === "block" ? "Block" : "Allow"} ${query.name}`}
            onClick={() => onAsk(query, action)}
          >
            {action === "block" ? "Block" : "Allow"}
          </Button>
        )}
      </td>
    </tr>
  );
}

/** The time to the second, with the day below it when it is not today. */
export function LogTime({ ts }: { ts: string }) {
  // eslint-disable-next-line react-hooks/purity -- each render asks which day it is, a kept one would be stale after midnight
  const today = new Date().toDateString() === new Date(ts).toDateString();
  return (
    <span className="whitespace-nowrap text-muted tabular-nums">
      {formatTime(ts)}
      {!today && <small>{formatDateTime(ts).slice(0, -" 21:14".length)}</small>}
    </span>
  );
}

const allowedLabels: Partial<Record<QueryNote, string>> = {
  rewritten: "Rewritten",
  safesearch: "Safe search",
};

/** What an allowed query would have been without a pause. */
const passedNotes: Partial<
  Record<QueryNote, { label: string; title: string }>
> = {
  paused: {
    label: "Allowed, paused",
    title: "This would have been blocked; blocking was paused.",
  },
};

/** What refused a query that no list blocked. */
const refusedLabels: Partial<
  Record<QueryNote, { label: string; title: string }>
> = {
  safesearch: { label: "Safe search blocked", title: "Blocked by Safe Search" },
  frozen: {
    label: "Outside frozen profile",
    title: "The device is frozen and this domain is not among its own.",
  },
  bypass: {
    label: "DNS stays here",
    title: "The name of another encrypted resolver or relay, refused.",
  },
  service: {
    label: "Service blocked",
    title: "Of a service the device's profile blocks.",
  },
  banned: {
    label: "Device banned",
    title: "The device is banned: every name it asks for is refused.",
  },
  rebind: {
    label: "Points into the home",
    title:
      "A public name with an address in the home network. If that is yours, allow the domain under Lists.",
  },
};

export function ResultPill({
  result,
  cached,
  note,
}: {
  result: Result;
  cached: boolean;
  note: QueryNote;
}) {
  switch (result) {
    case "allowed": {
      const passed = passedNotes[note];
      return (
        <>
          {passed ? (
            <span title={passed.title}>
              <Pill>{passed.label}</Pill>
            </span>
          ) : (
            <Pill>{allowedLabels[note] ?? "Allowed"}</Pill>
          )}
          {cached && <span className="ml-2 text-xs text-muted">cached</span>}
        </>
      );
    }
    case "blocked": {
      const refused = refusedLabels[note];
      return refused ? (
        <span title={refused.title}>
          <Pill variant="muted">{refused.label}</Pill>
        </span>
      ) : (
        <Pill variant="muted">Blocked</Pill>
      );
    }
    case "threat_blocked":
      return (
        <Pill variant="bad" dot>
          Threat blocked
        </Pill>
      );
  }
}

/** An address on this page: what a lookup brought and how the last one went. */
interface Looked {
  info?: AddressInfo;
  busy?: boolean;
  problem?: string;
}

export interface AddressDetails {
  /** Without a key nothing can be looked up. */
  keySet: boolean;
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
  const { data } = usePoll(getAddrInfo, 60_000);
  const [looked, setLooked] = useState<Record<string, Looked>>({});
  return {
    keySet: data?.keySet ?? false,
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
        const { details, status } = await lookUpAddresses(addresses);
        const found = new Map(details.map((info) => [info.address, info]));
        update((address, before) => {
          const info = found.get(address);
          const failed = !quiet && (!info || isStale(info));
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

const freshFor = 7 * 86_400_000;

const isStale = ({ checkedAt }: AddressInfo) =>
  Date.now() - Date.parse(checkedAt) > freshFor;

/** Of the row's and the looked up one the later. */
function latest(stored: AddressInfo | null, looked: AddressInfo | undefined) {
  if (!stored || !looked) return stored ?? looked;
  return Date.parse(looked.checkedAt) > Date.parse(stored.checkedAt)
    ? looked
    : stored;
}

/** The address with what is known about it, or why there is none. */
export function Answer({
  ip,
  rcode = "",
  isPublic,
  stored,
  details: { keySet, looked, lookUp },
}: {
  ip: string;
  rcode?: string;
  isPublic: boolean;
  /** What the row came with. */
  stored: AddressInfo | null;
  details: AddressDetails;
}) {
  const id = useId();
  const [expanded, setExpanded] = useState(false);
  if (!ip)
    return (
      <span className="text-muted">
        {rcode && rcode !== "NOERROR" ? rcode : "–"}
      </span>
    );
  if (!isPublic || !keySet) return <span className="mono name">{ip}</span>;

  const { info: fetched, busy = false, problem } = looked[ip] ?? {};
  const info = latest(stored, fetched);
  const open = info !== undefined && expanded;
  return (
    <>
      {/* On the baseline of the row, as a plain address is; a flex button sits
          there with its first line when the address wraps. */}
      <span>
        <button
          type="button"
          className="lookup mono name mr-2 inline-flex text-left disabled:opacity-60"
          title={info ? undefined : "Look up this address"}
          aria-expanded={info && open}
          aria-controls={open ? id : undefined}
          disabled={!info && busy}
          onClick={() => (info ? setExpanded(!expanded) : void lookUp([ip]))}
        >
          {ip}
        </button>
        {info && <AddressPill info={info} />}
      </span>
      {info && <small className="name">{networkOf(info)}</small>}
      {open && (
        <div id={id} className="mt-2 grid justify-items-start gap-1.5">
          <AddressFields info={info} />
          <span
            className="text-xs text-muted"
            title={formatDateTime(info.checkedAt)}
          >
            checked {formatRelative(info.checkedAt)}
          </span>
          {isStale(info) && (
            <Button disabled={busy} onClick={() => void lookUp([ip])}>
              Look up again
            </Button>
          )}
        </div>
      )}
      {problem && (open || !info) && (
        <small role="alert" className="text-ochre">
          {problem}
        </small>
      )}
    </>
  );
}

/** "AS15169 Google LLC, US" */
function networkOf({ routed, asn, organization, asCountry }: AddressInfo) {
  if (!routed) return "no network known";
  const network = [asn && `AS${asn}`, organization].filter(Boolean).join(" ");
  return [network, asCountry].filter(Boolean).join(", ");
}

const networkLabels = {
  dirty: "Dirty network",
  evil: "Evil network",
  shady: "Shady network",
  poor: "Poor network",
};

/** Red before yellow, the address before its network; nothing for the rest. */
function AddressPill({ info: { threat, reputation } }: { info: AddressInfo }) {
  if (threat === "malicious") return <Pill variant="bad">Malicious</Pill>;
  if (reputation === "dirty" || reputation === "evil")
    return <Pill variant="bad">{networkLabels[reputation]}</Pill>;
  if (threat === "suspicious") return <Pill variant="warn">Suspicious</Pill>;
  if (reputation === "shady" || reputation === "poor")
    return <Pill variant="warn">{networkLabels[reputation]}</Pill>;
  return null;
}

function AddressFields({ info }: { info: AddressInfo }) {
  // Text only, "" is left out: a number 0 would be rendered.
  const threat: [label: string, value: string][] = [
    ["Threat", info.threat],
    ["Threat feeds", info.feedCount > 0 ? String(info.feedCount) : ""],
  ];
  const fields: typeof threat = info.routed
    ? [
        ["Hostname", info.hostname],
        ["AS", info.asn > 0 ? `AS${info.asn}` : ""],
        ["Organization", info.organization],
        ["Country", info.asCountry],
        ["Category", info.category],
        ["Network role", info.networkRole],
        ["Prefix", info.prefix],
        ["Prefix country", info.prefixCountry],
        ["Address class", info.ipClass],
        ...threat,
        ["Network reputation", info.reputation],
        [
          "Flagged in network",
          info.reputation && formatPercent(info.flaggedPercent, 100),
        ],
      ]
    : threat;
  return (
    // Without room for both, each value wraps below its label.
    <dl className="grid w-full gap-y-0.5 text-xs">
      {fields
        .filter(([, value]) => value)
        .map(([label, value]) => (
          <div key={label} className="flex flex-wrap gap-x-3">
            <dt className="w-30 text-muted">{label}</dt>
            <dd className="name min-w-24 flex-1">{value}</dd>
          </div>
        ))}
    </dl>
  );
}
