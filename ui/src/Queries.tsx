import {
  type ComponentProps,
  Fragment,
  type ReactNode,
  useEffect,
  useEffectEvent,
  useMemo,
  useState,
} from "react";

import {
  type AddressDetails,
  Answer,
  AnswerDetail,
  useAddressDetails,
  useAnswer,
} from "./Address";
import {
  type Device,
  errorMessage,
  getDevices,
  getPolicies,
  getQueries,
  getRules,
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
  formatTime,
} from "./format";
import { covers, ownRule, type RuleAction, validName } from "./ownRules";
import { type Asked, pairUp, typesOf } from "./pairs";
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
  ShortAddress,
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
      <table className="t min-w-[950px]">
        <thead>
          <tr>
            <th>Time</th>
            <th>Device</th>
            {/* Room for RuleNow, which takes none itself. */}
            <th className="min-w-56">Name</th>
            <th>Type</th>
            <th>Answer</th>
            <th className="num">Duration</th>
            {/* As wide without a button as with one. */}
            <th className="w-25 min-w-25" aria-label="Block or allow" />
          </tr>
        </thead>
        <tbody>
          {pairUp(queries, alike).map((asked) => (
            <QueryRow
              key={asked.first.id}
              asked={asked}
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

/** All a row says of a query but when, its type, the answer and how long. */
const sameIn = [
  "deviceId",
  "clientIp",
  "name",
  "result",
  "note",
  "rcode",
  "list",
  "listRemoved",
  "rule",
  "service",
  "route",
] as const satisfies (keyof Query)[];

const alike = (a: Query, b: Query) =>
  sameIn.every((field) => a[field] === b[field]);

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
  asked: { first: query, all },
  filter,
  details,
  own,
  devices,
  onAsk,
}: Omit<ComponentProps<typeof QueryTable>, "queries"> & {
  asked: Asked<Query>;
}) {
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
  const outcome = outcomeOf(query);
  const about = [
    // The icon alone says a plain one.
    !outcome.plain && (
      <span
        className={outcome.icon === "threat" ? "text-danger-ink" : undefined}
        title={outcome.title}
      >
        {outcome.label}
      </span>
    ),
    reason && !decided && <span>{reason}</span>,
    query.route && <span>Via {query.route}</span>,
  ].filter(Boolean);
  const answer = useAnswer(
    all.map((each) => ({ ...each, key: String(each.id) })),
    details,
  );
  const row = (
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
            <ShortAddress ip={query.clientIp} />
          </Link>
        ) : (
          !query.deviceName && deviceLabel("", undefined)
        )}
      </td>
      <td>
        <div className="grid grid-cols-[16px_minmax(0,1fr)] gap-x-2">
          <OutcomeIcon outcome={outcome} />
          <div>
            <Link
              to={queriesPath({ ...filter, q: exactly(query.name) })}
              className="name text-inherit"
              title={`Only queries for ${query.name}`}
              aria-current={undefined}
            >
              <RuledName query={query} />
            </Link>
            {about.length > 0 && (
              <small className="name">
                {about.map((part, index) => (
                  <Fragment key={index}>
                    {index > 0 && " · "}
                    {part}
                  </Fragment>
                ))}
              </small>
            )}
            {ruled && rule && profile && (
              <RuleNow rule={rule} profile={profile} decided={decided} />
            )}
          </div>
        </div>
      </td>
      <td className="whitespace-nowrap">{typesOf(all)}</td>
      <td>
        <Answer answer={answer} rcode={query.rcode} />
      </td>
      {/* Asked at once: the device waited for the slower one. */}
      <td
        className="num"
        title={
          all.length > 1
            ? all
                .map(
                  ({ qtype, durationMs, cached }) =>
                    `${qtype}: ${formatDuration(durationMs)}${cached ? ", cached" : ""}`,
                )
                .join("\n")
            : undefined
        }
      >
        {formatDuration(Math.max(...all.map(({ durationMs }) => durationMs)))}
        {all.every(({ cached }) => cached) && <small>Cached</small>}
      </td>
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
  return (
    <>
      {row}
      <AnswerDetail answer={answer} columns={7} />
    </>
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

interface Outcome {
  icon: "allowed" | "passed" | "blocked" | "threat";
  label: string;
  title?: string;
  /** The label says no more than the icon. */
  plain?: boolean;
}

function outcomeOf({
  result,
  note,
}: {
  result: Result;
  note: QueryNote;
}): Outcome {
  switch (result) {
    case "allowed": {
      const passed = passedNotes[note];
      if (passed) return { icon: "passed", ...passed };
      const label = allowedLabels[note];
      return label
        ? { icon: "allowed", label }
        : { icon: "allowed", label: "Allowed", plain: true };
    }
    case "blocked": {
      const refused = refusedLabels[note];
      return refused
        ? { icon: "blocked", ...refused }
        : { icon: "blocked", label: "Blocked", plain: true };
    }
    case "threat_blocked":
      return { icon: "threat", label: "Threat blocked" };
  }
}

const outcomeIcons: Record<
  Outcome["icon"],
  { className: string; paths: ReactNode }
> = {
  allowed: {
    className: "fill-none stroke-faint",
    paths: <path d="m3.5 8.5 3 3 6-7" />,
  },
  passed: {
    className: "fill-none stroke-muted",
    paths: <path d="M5.5 4v8M10.5 4v8" />,
  },
  blocked: {
    className: "fill-none stroke-muted",
    paths: (
      <>
        <circle cx="8" cy="8" r="5.5" />
        <path d="m4.2 4.2 7.6 7.6" />
      </>
    ),
  },
  threat: {
    className: "fill-danger/35 stroke-danger-ink",
    paths: (
      <>
        <path d="m8 1.8 5 1.9v3.9c0 3-2 5.4-5 6.6-3-1.2-5-3.6-5-6.6V3.7z" />
        <path d="M8 5v3.2M8 10.7v.01" />
      </>
    ),
  },
};

function OutcomeIcon({ outcome }: { outcome: Outcome }) {
  const { className, paths } = outcomeIcons[outcome.icon];
  return (
    <span title={outcome.label} className="mt-[2.5px]">
      <svg
        viewBox="0 0 16 16"
        className={`size-4 stroke-[1.5] ${className}`}
        strokeLinecap="round"
        strokeLinejoin="round"
        // Else it is read out twice: the label stands below the name.
        {...(outcome.plain
          ? { role: "img", "aria-label": outcome.label }
          : { "aria-hidden": true })}
      >
        {paths}
      </svg>
    </span>
  );
}

const pillVariants = {
  allowed: "plain",
  passed: "plain",
  blocked: "muted",
  threat: "bad",
} as const;

/** The outcome in words, where no name stands beside it. */
export function ResultPill({
  result,
  cached,
  note,
}: {
  result: Result;
  cached: boolean;
  note: QueryNote;
}) {
  const { icon, label, title } = outcomeOf({ result, note });
  return (
    <>
      <span title={title}>
        <Pill variant={pillVariants[icon]} dot={icon === "threat"}>
          {label}
        </Pill>
      </span>
      {cached && <span className="ml-2 text-xs text-muted">Cached</span>}
    </>
  );
}
