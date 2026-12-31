import { Fragment, type ReactNode, useRef } from "react";

import {
  type Check,
  declineSameDevice,
  errorMessage,
  getOverview,
  type Incident,
  mergeDevice,
  type Overview as OverviewData,
  type StepCounts,
  type Summary,
} from "./api";
import { DayChart } from "./charts";
import {
  BarList,
  Legend,
  LimitedBy,
  StatTile,
  StatusLine,
  Tiles,
} from "./figures";
import {
  counted,
  deviceLabel,
  formatAge,
  formatBytes,
  formatCompact,
  formatDateTime,
  formatDay,
  formatDuration,
  formatInteger,
  formatPercent,
  formatRelative,
  formatShort,
  formatStep,
  formatTimeClass,
  formatUntil,
  timeClassMeasure,
  withoutStop,
} from "./format";
import { PublicAddress } from "./PublicAddress";
import { exactly, Link, queriesPath } from "./router";
import { SameDevice } from "./SameDevice";
import {
  announceIncidentsChanged,
  announceSignalsChanged,
  ErrorBox,
  notAnswering,
  PageHead,
  Panel,
  Problem,
  Section,
  type State,
  useAction,
  usePauseChanged,
  usePoll,
  usePressOutside,
} from "./ui";

/** So many incidents have a card, the others are behind a link. */
const incidentCards = 3;

export function Overview() {
  const { data, at, error, reload } = usePoll(getOverview, 5_000);
  usePauseChanged(reload);
  if (!data)
    return (
      <>
        {error && <ErrorBox>{errorMessage(error)}</ErrorBox>}
        <PageHead title="Overview" sub={!error && "Loading …"} />
      </>
    );
  const outage = notAnswering({ error, at });
  return (
    <>
      <PageHead title="Overview" />
      {data.newVersion && (
        <p className="mb-3.5 text-sm text-muted">
          Homeguard {data.newVersion} is available.{" "}
          <Link to="/settings?tab=system">How to update</Link>
        </p>
      )}
      <OpenIncidents data={data} />
      <Protection data={data} />
      <Engine data={data} />
      <StatusLines data={data} outage={outage} />
      <SameDevices data={data} onChanged={reload} />
      <Section
        title="Last 24 hours"
        lead={`Queries per ${formatStep(data.stepMinutes)}`}
        more={
          <Legend
            items={[
              ["bg-other", "Allowed"],
              ["bg-s1", "Ads blocked"],
              ["bg-danger", "Threats blocked"],
            ]}
          />
        }
      >
        <DayChart
          steps={data.steps}
          stepMinutes={data.stepMinutes}
          marks={data.marks}
          startedAt={data.startedAt}
        />
      </Section>
      <div className="grid grid-cols-1 gap-x-14 lg:grid-cols-2">
        <BusiestDevices data={data} />
        <MostBlocked data={data} />
      </div>
      {data.summary && <LastWeek summary={data.summary} />}
      <Foot data={data} outage={outage !== undefined} />
    </>
  );
}

const isBehaviour = ({ kind }: Incident) => kind === "behaviour";

/** Known threats first: newer behaviour must not push them off the page. */
const shownIncidents = ({ openIncidents }: OverviewData) =>
  [
    ...openIncidents.filter((incident) => !isBehaviour(incident)),
    ...openIncidents.filter(isBehaviour),
  ].slice(0, incidentCards);

function OpenIncidents({ data }: { data: OverviewData }) {
  const {
    openIncidentCount: open,
    openBehaviourIncidentCount: behaviour,
    openDeviceCount: devices,
  } = data;
  const shown = shownIncidents(data);
  if (open === 0 && shown.length === 0) return null;
  return (
    <section aria-label="Open incidents" className="mb-3.5 grid gap-2.5">
      {shown.map((incident) => (
        <IncidentCard key={incident.id} incident={incident} />
      ))}
      {/* The answer has only the latest: the counts come on their own. */}
      {open > shown.length && (
        <p className="flex flex-wrap gap-x-3 px-0.5 text-sm text-muted">
          <Link to="/incidents">
            {open === 1
              ? "1 open incident"
              : `All ${formatInteger(open)} incidents`}
          </Link>
          <span>
            on {counted(devices, "device")}
            {behaviour > 0 &&
              open > behaviour &&
              `, ${counted(open - behaviour, "known threat")} among them`}
          </span>
        </p>
      )}
    </section>
  );
}

function asked({ kind, origin }: Incident): string {
  if (kind === "behaviour") return "Shows several unusual signals";
  if (origin === "lookback")
    return "Asked for a name that is now on a threat list";
  return "Asked for a known threat";
}

/** "Blocked 37 times" only when none got through. */
function howOften({ kind, origin, passed, count }: Incident): string {
  const times = counted(count, "time");
  if (kind === "behaviour") return `Seen ${times}`;
  if (passed) return `Asked ${times}, not blocked`;
  return origin === "lookback" ? `Asked ${times}` : `Blocked ${times}`;
}

function IncidentCard({ incident }: { incident: Incident }) {
  const behaviour = isBehaviour(incident);
  const device = deviceLabel(incident.deviceName, incident.deviceIp);
  // A look-back find has the time it was found, not when the device asked.
  const before = incident.origin === "lookback" ? incident.askedAt : undefined;
  const first = before ?? incident.firstSeen;
  const last = before && incident.count === 1 ? before : incident.lastSeen;
  return (
    <article className={behaviour ? "incident unusual" : "incident"}>
      <div className="device">
        <h2 className="name">{device}</h2>
        {incident.deviceName && <small>{incident.deviceIp}</small>}
      </div>
      <div className="what">
        <p>
          {asked(incident)}
          {!behaviour && (
            <>
              : <span className="name">{incident.indicator}</span>
            </>
          )}
        </p>
        <small>
          {howOften(incident)}, first {formatUntil(first)}
          {!behaviour && incident.listName && (
            <span className="name">, on {incident.listName}</span>
          )}
        </small>
      </div>
      <span className="last" title={formatDateTime(last)}>
        last {formatRelative(last)}
      </span>
      <Link
        to={`/incidents?id=${incident.id}`}
        className="btn"
        aria-label={`View incident of ${device}`}
      >
        View
      </Link>
    </article>
  );
}

/** Without the running step, which would always end in a drop. */
function course(steps: StepCounts[], of: (step: StepCounts) => number) {
  const values = steps.slice(0, -1).map(of);
  return values.some((value) => value > 0) ? values : [];
}

const queriesOf = (step: StepCounts) =>
  step.allowed + step.adBlocked + step.threatBlocked;

function Protection({ data }: { data: OverviewData }) {
  const { totals, steps, lists } = data;
  const lastBlocked = data.marks.filter(({ blocked }) => blocked).pop();
  const devices = data.watchedDevices + data.learningDevices;
  return (
    <Tiles label="Protection">
      <StatTile
        label="Queries"
        to="/queries"
        value={formatInteger(totals.queries)}
        spark={course(steps, queriesOf)}
      >
        last 24 hours
      </StatTile>
      <StatTile
        label="Ads blocked"
        to={queriesPath({ result: "ad_blocked" })}
        value={formatInteger(totals.adBlocked)}
        spark={course(steps, (step) => step.adBlocked)}
      >
        {formatPercent(totals.adBlocked, totals.queries)} of all queries
      </StatTile>
      <StatTile
        label="Threats blocked"
        to="/incidents"
        value={formatInteger(totals.threatBlocked)}
        threat={totals.threatBlocked > 0}
      >
        {totals.threatBlocked > 0
          ? lastBlocked
            ? `last ${formatRelative(lastBlocked.at)}`
            : "last 24 hours"
          : data.lastThreatAt
            ? `last one ${formatRelative(data.lastThreatAt)}`
            : "none so far"}
      </StatTile>
      <StatTile
        label="Open signals"
        to="/signals"
        value={formatInteger(data.openSignalCount)}
      >
        {signalsNote(data)}
      </StatTile>
      <StatTile
        label="Devices"
        to="/devices"
        value={formatInteger(devices)}
        wide
      >
        {devices === 0
          ? "none seen yet"
          : data.learningDevices > 0
            ? `${formatInteger(data.learningDevices)} still learning`
            : "all learned"}
      </StatTile>
      <StatTile
        label="List rules"
        to="/lists"
        value={formatCompact(lists.rules)}
        wide
      >
        {lists.total === 0
          ? "no list is switched on"
          : `${formatInteger(lists.current)} of ${counted(lists.total, "list")} up to date`}
      </StatTile>
    </Tiles>
  );
}

function signalsNote({
  openSignalCount,
  signalDeviceCount,
  latestSignal,
  reasons,
}: OverviewData): string {
  // Blind in part, nobody knows whether nothing is unusual.
  if (openSignalCount === 0)
    return reasons.length > 0 ? "detection is limited" : "nothing unusual";
  return signalDeviceCount === 1 && latestSignal
    ? deviceLabel(latestSignal.deviceName, latestSignal.deviceIp)
    : `on ${counted(signalDeviceCount, "device")}`;
}

function Engine({ data }: { data: OverviewData }) {
  const { engine, totals, steps, dropped } = data;
  const { perMinute, upstreamP95Ms: p95 } = engine;
  const minutes = perMinute.length;
  const cache = formatBytes(engine.cacheBytes);
  const database = formatBytes(engine.databaseBytes);
  const running = formatAge(data.startedAt);
  const median = timeClassMeasure(engine.upstreamMedianMs);
  return (
    <Tiles label="Engine">
      <StatTile
        label="Queries per minute"
        to="/statistics"
        value={
          minutes > 0
            ? formatShort(perMinute.reduce((sum, n) => sum + n, 0) / minutes)
            : "–"
        }
        spark={perMinute}
      >
        {minutes === 0
          ? "just started"
          : minutes === 1
            ? "last minute"
            : `last ${formatInteger(minutes)} minutes`}
      </StatTile>
      <StatTile
        label="From cache"
        to="/statistics"
        value={formatPercent(totals.cached, totals.queries)}
        // The share, as the figure: a step without queries has none.
        spark={course(
          steps.filter(
            (step, index) => queriesOf(step) > 0 || index === steps.length - 1,
          ),
          (step) => step.cached / Math.max(1, queriesOf(step)),
        )}
        wide
      >
        {counted(totals.cached, "answer")}
      </StatTile>
      <StatTile
        label="Cache size"
        to="/settings?tab=dns"
        value={cache.value}
        unit={cache.unit}
        about={engine.cacheBytes > 0}
        spark={engine.cacheHistory}
      >
        {formatInteger(engine.cacheEntries)} of{" "}
        {counted(engine.cacheSize, "entry", "entries")}
      </StatTile>
      <StatTile
        label="Upstream answers in"
        to="/statistics"
        value={median.value}
        unit={median.unit}
        spark={engine.upstreamHours.filter((ms) => ms !== null)}
        wide
      >
        {p95 === null
          ? "not asked yet"
          : formatTimeClass(p95).startsWith(">")
            ? `median, slowest ${formatTimeClass(p95)}`
            : `median, 95% within ${formatDuration(p95)}`}
      </StatTile>
      <StatTile
        label="Database"
        to="/settings?tab=system"
        value={database.value}
        unit={database.unit}
        spark={engine.logDays}
        wide
      >
        {engine.logSince
          ? `${counted(engine.logQueries, "query", "queries")} since ${formatDay(engine.logSince)}`
          : "no query logged yet"}
      </StatTile>
      <StatTile
        label="Running for"
        to="/settings?tab=system"
        value={running.value}
        unit={running.unit}
        wide
      >
        {dropped > 0
          ? `${counted(dropped, "log entry", "log entries")} dropped in the last hour`
          : "no log entry dropped in the last hour"}
      </StatTile>
    </Tiles>
  );
}

function StatusLines({
  data,
  outage,
}: {
  data: OverviewData;
  outage: ReturnType<typeof notAnswering>;
}) {
  const { reasons, pausedPolicies, checks } = data;
  const lines: { state: State; title: string; detail: ReactNode }[] = [];
  const now = outage ?? message(data);
  if (now) lines.push(now);
  // Whatever else there is to say must not hide that more may go unseen.
  if (reasons.length > 0 || data.state === "degraded")
    lines.push({
      state: "warn",
      title: "Detection is limited",
      detail: <LimitedBy reasons={reasons} />,
    });
  const wrong = checks.filter((check) => check.state !== "ok");
  const unsaid = wrong.filter((check) => !isSaid(check, data));
  return (
    <div className="status">
      {lines.map(({ state, title, detail }, index) => (
        <StatusLine
          key={title}
          state={state}
          title={title}
          right={
            index === 0 &&
            checks.length > 0 && (
              <Checks
                checks={checks}
                title={
                  wrong.length > 0 || outage
                    ? "All checks"
                    : reasons.length > 0
                      ? "Other checks fine"
                      : "All checks fine"
                }
              />
            )
          }
        >
          {detail}
        </StatusLine>
      ))}
      {pausedPolicies.length > 0 && (
        <div role="status" className="text-ochre">
          {pausedPolicies.map(({ id, name, pausedUntil }) => (
            <p key={id} className="name">
              Profile {name} is paused until {formatUntil(pausedUntil)}
            </p>
          ))}
        </div>
      )}
      {unsaid.length > 0 && (
        <CheckItems checks={unsaid} className="flex flex-wrap gap-x-6" />
      )}
      <PublicAddress state={data.publicAddress} />
    </div>
  );
}

/** What there is to say besides that detection is limited. */
function message(
  data: OverviewData,
): { state: State; title: string; detail: ReactNode } | undefined {
  const { latestSignal: latest, reasons, lists } = data;
  switch (data.state) {
    case "calm":
      if (reasons.length > 0) return undefined;
      return {
        state: "ok",
        title: "No anomalies detected",
        detail: sinceThreat(data.lastThreatAt),
      };
    case "paused":
      return {
        state: "warn",
        title: "Blocking is paused",
        detail:
          "Nothing is blocked. Detection goes on and threats are still reported. Safe Search stays on",
      };
    case "degraded":
      return undefined;
    case "notice":
      return {
        state: "warn",
        title: counted(data.openSignalCount, "unusual signal"),
        detail: (
          <>
            {latest && (
              <span className="name">
                {deviceLabel(latest.deviceName, latest.deviceIp)}:{" "}
                {withoutStop(latest.reason)}{" "}
              </span>
            )}
            <Link to="/signals">All signals</Link>
          </>
        ),
      };
    case "alarm":
      if (reasons.length > 0) return undefined;
      return {
        state: "ok",
        title: "Detection is running",
        detail: listsSentence(lists),
      };
  }
}

/** Whether the page says without the check what it found. */
function isSaid({ id }: Check, data: OverviewData): boolean {
  const cards = shownIncidents(data);
  switch (id) {
    case "blocking":
      return data.pausedUntil
        ? data.state === "paused"
        : data.pausedPolicies.length > 0;
    case "names":
      return cards.some((incident) => !isBehaviour(incident));
    case "behaviour":
      return data.state === "notice" || cards.some(isBehaviour);
    default:
      return false;
  }
}

function Checks({ checks, title }: { checks: Check[]; title: string }) {
  const ref = useRef<HTMLDetailsElement>(null);
  const close = () => {
    if (ref.current) ref.current.open = false;
  };
  usePressOutside(ref, close);
  return (
    <details
      ref={ref}
      className="checks"
      onKeyDown={(event) => {
        if (event.key !== "Escape") return;
        close();
        ref.current?.querySelector("summary")?.focus();
      }}
    >
      <summary>{title}</summary>
      <CheckItems checks={checks} />
    </details>
  );
}

function CheckItems({
  checks,
  className,
}: {
  checks: Check[];
  className?: string;
}) {
  return (
    <ul className={className}>
      {checks.map(({ id, state, text }) => (
        <li key={id} className="flex min-w-0 gap-2.5 py-1">
          <span className={`dot mt-[7px] ${state}`} aria-hidden />
          <span className="name min-w-0">{withoutStop(text)}</span>
        </li>
      ))}
    </ul>
  );
}

/** "No threat for 12 days" */
function sinceThreat(at: string | null): string {
  if (!at) return "No threat seen so far";
  const ago = formatRelative(at);
  // "just now", or a clock slightly ahead of this one.
  if (!ago.endsWith(" ago")) return "The last threat was just now";
  return `No threat for ${ago.slice(0, -" ago".length)}`;
}

function listsSentence({ total, current, failed }: OverviewData["lists"]) {
  if (total === 0) return "No list is switched on";
  const upToDate = `${formatInteger(current)} of ${counted(total, "list")} up to date`;
  return failed > 0
    ? `${upToDate}, ${counted(failed, "download")} failed`
    : upToDate;
}

/** Devices that may be one with another, for the owner to say. No signal: nothing about them is suspicious. */
function SameDevices({
  data: { suggestions, suggestionCount },
  onChanged,
}: {
  data: OverviewData;
  onChanged: () => void;
}) {
  const action = useAction();
  if (suggestions.length === 0) return null;
  const answer = async (send: () => Promise<void>) => {
    const done = await action.run(send);
    onChanged();
    return done;
  };
  return (
    <Section
      title="Same device?"
      more={
        suggestionCount > suggestions.length && (
          <Link to="/devices">
            All {formatInteger(suggestionCount)} suggestions
          </Link>
        )
      }
    >
      <Problem of={action} />
      {suggestions.map(({ id, name, address, sameAs, sameAddress, held }) => (
        <SameDevice
          key={`${id} ${sameAs.id}`}
          name={deviceLabel(name, address)}
          named
          other={deviceLabel(sameAs.name, sameAddress)}
          sameAs={sameAs}
          instead={
            held && (
              <>
                A merge would change their settings.{" "}
                <Link to="/devices">Review under Devices</Link>
              </>
            )
          }
          busy={action.busy}
          onMerge={() =>
            answer(async () => {
              await mergeDevice(id, sameAs.id);
              // What both had open is one now.
              announceIncidentsChanged();
              announceSignalsChanged();
            })
          }
          onDecline={() => answer(() => declineSameDevice(id))}
        />
      ))}
    </Section>
  );
}

function BusiestDevices({ data: { topDevices } }: { data: OverviewData }) {
  return (
    <Section
      title="Busiest devices"
      lead="queries, share blocked"
      more={<Link to="/devices">All devices</Link>}
    >
      {topDevices.length === 0 ? (
        <p className="text-sm text-muted">No queries yet.</p>
      ) : (
        <BarList
          items={topDevices.map(({ id, name, ip, queries, blocked }) => ({
            key: id,
            name: deviceLabel(name, ip),
            to: queriesPath({ device: id }),
            count: queries,
            share: formatPercent(blocked, queries),
            parts: [
              { value: queries - blocked, color: "other" },
              { value: blocked, color: "ads" },
            ],
          }))}
        />
      )}
    </Section>
  );
}

function MostBlocked({ data: { topBlocked, totals } }: { data: OverviewData }) {
  const all = totals.adBlocked + totals.threatBlocked;
  return (
    <Section
      title="Most blocked names"
      lead="count, share of blocked"
      more={<Link to="/queries">All queries</Link>}
    >
      {topBlocked.length === 0 ? (
        <p className="text-sm text-muted">Nothing blocked yet.</p>
      ) : (
        <BarList
          items={topBlocked.map((blocked) => {
            const threat = blocked.class === "threat";
            return {
              key: `${blocked.class} ${blocked.name}`,
              name: threat ? (
                <span className="text-danger-ink">{blocked.name} (threat)</span>
              ) : (
                blocked.name
              ),
              to: queriesPath({
                result: threat ? "threat_blocked" : "ad_blocked",
                q: exactly(blocked.name),
              }),
              count: blocked.count,
              share: formatPercent(blocked.count, all),
              parts: [
                { value: blocked.count, color: threat ? "threat" : "ads" },
              ],
            };
          })}
        />
      )}
    </Section>
  );
}

/** ("2026-12-21", 6) → "27 Dec", the day that many days later */
function weekday(monday: string, days: number): string {
  // At noon: midnight does not exist on every day.
  const date = new Date(`${monday}T12:00`);
  date.setDate(date.getDate() + days);
  return formatDateTime(date.toISOString()).slice(0, -" 12:00".length);
}

function LastWeek({ summary: { week, text, facts } }: { summary: Summary }) {
  const figures: [label: string, count: number][] = [
    ["Recorded lookups", facts.queries],
    ["Ads blocked", facts.adBlocked],
    ["Threats blocked", facts.threatBlocked],
    ["New devices", facts.newDevices],
    ["Incidents opened", facts.incidentsOpened],
    ["Incidents resolved", facts.incidentsResolved],
    ["Signals", facts.signals],
    ["Signals rated likely harmless", facts.dampedSignals],
  ];
  return (
    <Section
      title="Last week"
      lead={`${weekday(week, 0)} to ${weekday(week, 6)}`}
    >
      <Panel padded>
        <dl className="grid grid-cols-2 gap-x-5 gap-y-3.5 lg:grid-cols-4">
          {figures.map(([label, count]) => (
            <div key={label} className="min-w-0">
              <dt className="text-[13px] text-muted">{label}</dt>
              <dd
                className={
                  count > 0 && label === "Threats blocked"
                    ? "text-danger-ink"
                    : undefined
                }
              >
                {formatInteger(count)}
              </dd>
            </div>
          ))}
        </dl>
        {text && (
          <>
            <p className="mt-4 max-w-[80ch]">{text}</p>
            <p className="mt-1 text-xs text-muted">Written by a model</p>
          </>
        )}
      </Panel>
    </Section>
  );
}

/** The check is fine as well when no upstream was asked. */
function upstreamState({ checks, engine, upstreams }: OverviewData): {
  dot?: State;
  text: string;
} {
  const check = checks.find(({ id }) => id === "upstream");
  if (check && check.state !== "ok")
    return { dot: check.state, text: withoutStop(check.text) };
  // The running hour may have just begun.
  if (!check || engine.upstreamHours.slice(-2).every((ms) => ms === null))
    return { text: "Upstream not asked lately" };
  return {
    dot: "ok",
    // One that stands in for another hides that the other is down.
    text:
      upstreams.length > 1 ? "An upstream is answering" : "Upstream answering",
  };
}

function Foot({ data, outage }: { data: OverviewData; outage: boolean }) {
  const { upstreams } = data;
  // Nobody knows it of an old answer.
  const state = outage ? { text: "Upstream" } : upstreamState(data);
  return (
    <footer className="page-foot">
      <p className="min-w-0">
        {upstreams.length === 0 ? (
          "No upstream is set"
        ) : (
          <>
            {state.dot && <span className={`dot ${state.dot}`} aria-hidden />}
            <b>{state.text}</b>{" "}
            {upstreams.map(({ address, encrypted }, index) => (
              <Fragment key={address}>
                {index > 0 && "; "}
                <span className="mono name">{address}</span>
                {encrypted ? ", encrypted" : ", not encrypted"}
              </Fragment>
            ))}
          </>
        )}
      </p>
      <p>
        Version {data.version}, started {formatDateTime(data.startedAt)}
      </p>
    </footer>
  );
}
