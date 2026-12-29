import type { ReactNode } from "react";

import {
  type Check,
  errorMessage,
  getOverview,
  type Incident,
  type Overview as OverviewData,
  type Summary,
  type TopBlocked,
  type TopDevice,
  type Totals,
} from "./api";
import { HoursChart } from "./charts";
import {
  counted,
  deviceLabel,
  formatDateTime,
  formatInteger,
  formatPercent,
  formatRelative,
  formatUntil,
} from "./format";
import { Link } from "./router";
import {
  Empty,
  ErrorBox,
  notAnswering,
  PageHead,
  Panel,
  Pill,
  Section,
  type State,
  usePauseChanged,
  usePoll,
} from "./ui";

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
  return (
    <>
      <PageHead {...(notAnswering({ error, at }) ?? headline(data))} />
      {/* What is open must not hide that more may go unseen. */}
      {(data.state === "alarm" || data.state === "notice") &&
        data.reasons.length > 0 && (
          <p className="mt-2 max-w-[80ch] text-ochre">
            {data.reasons.map(asSentence).join(" ")}
          </p>
        )}
      {data.pausedPolicies.length > 0 && (
        <div role="status" className="mt-2 text-ochre">
          {data.pausedPolicies.map(({ id, name, pausedUntil }) => (
            <p key={id} className="name">
              Profile {name} is paused until {formatUntil(pausedUntil)}.
            </p>
          ))}
        </div>
      )}
      <Checks checks={data.checks} />
      <Section
        title="Open incidents"
        more={<Link to="/incidents">All incidents</Link>}
      >
        {data.openIncidents.length > 0 ? (
          <OpenIncidents incidents={data.openIncidents} />
        ) : (
          <p className="text-muted">No open incidents.</p>
        )}
      </Section>
      <Section
        title="Last 24 hours"
        lead="One bar per hour, labelled by time of day."
      >
        <Panel padded>
          <div className="grid grid-cols-1 items-center gap-5 lg:grid-cols-[minmax(0,1.7fr)_minmax(0,1fr)]">
            <HoursChart hours={data.hours} />
            <div className="min-w-0">
              <TotalsSentence totals={data.totals} />
              <ul className="mt-3.5 flex flex-wrap gap-x-4 gap-y-1.5 text-[13px] text-ink-dim">
                <LegendItem color="bg-other">allowed</LegendItem>
                <LegendItem color="bg-s1">ads blocked</LegendItem>
                <LegendItem color="bg-danger">threats blocked</LegendItem>
              </ul>
            </div>
          </div>
        </Panel>
        <div className="mt-5 grid grid-cols-1 gap-5 lg:grid-cols-2">
          <BusiestDevices devices={data.topDevices} />
          <MostBlocked names={data.topBlocked} />
        </div>
      </Section>
      {data.summary && <LastWeek summary={data.summary} />}
      <Status data={data} />
    </>
  );
}

function headline(data: OverviewData): {
  title: string;
  sub?: ReactNode;
  state: State;
} {
  switch (data.state) {
    case "calm":
      return {
        title: "No anomalies detected.",
        sub: `${sinceThreat(data.lastThreatAt)} ${listsSentence(data.lists)}.`,
        state: "ok",
      };
    case "paused":
      return {
        title: "Blocking is paused.",
        sub: "Nothing is blocked. Detection goes on and threats are still reported. Safe Search stays on.",
        state: "warn",
      };
    case "degraded":
      return {
        title: "Detection is limited.",
        sub: data.reasons.map(asSentence).join(" "),
        state: "warn",
      };
    case "notice":
      return { ...notice(data), state: "warn" };
    case "alarm":
      return { ...alarm(data), state: "bad" };
  }
}

function notice({ openSignalCount: open, latestSignal: latest }: OverviewData) {
  return {
    title: `Nothing blocked, but ${counted(open, "thing looks", "things look")} unusual.`,
    sub: (
      <>
        {latest &&
          `${deviceLabel(latest.deviceName, latest.deviceIp)}: ${asSentence(latest.reason)} `}
        <Link to="/signals">All signals</Link>
      </>
    ),
  };
}

/** The incidents are only the latest: the counts come on their own. */
function alarm({
  openIncidents: incidents,
  openIncidentCount: open,
  openBehaviourIncidentCount: behaviour,
  openDeviceCount: devices,
}: OverviewData): { title: string; sub?: string } {
  if (incidents.length === 0)
    return { title: "A device is asking for a known threat." };
  const latest = incidents.reduce((a, b) =>
    Date.parse(b.lastSeen) > Date.parse(a.lastSeen) ? b : a,
  );
  const device = deviceLabel(latest.deviceName, latest.deviceIp);
  const names = open - behaviour;
  // Only when none of those cut off could be a known threat.
  const only = (wanted: Incident["origin"]) =>
    names > 0 &&
    incidents.filter(({ origin }) => origin === wanted).length === names;
  const one = names === 1;
  const threats = one ? "a known threat" : "known threats";
  let asked: string | undefined;
  if (only("decoy"))
    asked = one ? "asked for a decoy name" : "asked for decoy names";
  else if (only("lookback"))
    asked = one
      ? "asked for a name that is now on a threat list"
      : "asked for names that are now on a threat list";
  const many = `${formatInteger(devices)} devices`;
  let title: string;
  if (devices === 1)
    // A known threat is the graver of the two, also when the other is newer.
    title =
      behaviour === open
        ? `${device} shows several unusual signals.`
        : `${device} ${asked ?? `is asking for ${threats}`}.`;
  else if (behaviour === 0)
    title = `${many} ${asked ?? `are asking for ${threats}`}.`;
  else if (behaviour === open) title = `${many} show several unusual signals.`;
  else title = `${many} need attention.`;
  return {
    title,
    sub: `${device}, last ${formatRelative(latest.lastSeen)}. ${counted(open, "open incident")}.`,
  };
}

const isBehaviour = ({ kind }: Incident) => kind === "behaviour";

/** "No threat for 12 days." */
function sinceThreat(at: string | null): string {
  if (!at) return "No threat seen so far.";
  const ago = formatRelative(at);
  // "just now", or a clock slightly ahead of this one.
  if (!ago.endsWith(" ago")) return "The last threat was just now.";
  return `No threat for ${ago.slice(0, -" ago".length)}.`;
}

function listsSentence({ total, current, failed }: OverviewData["lists"]) {
  if (total === 0) return "No list is switched on";
  const upToDate = `${formatInteger(current)} of ${counted(total, "list")} up to date`;
  return failed > 0
    ? `${upToDate}, ${counted(failed, "download")} failed`
    : upToDate;
}

function asSentence(text: string): string {
  const start = text.charAt(0).toUpperCase() + text.slice(1);
  return /[.!?]$/.test(start) ? start : `${start}.`;
}

function Checks({ checks }: { checks: Check[] }) {
  if (checks.length === 0) return null;
  return (
    <section aria-label="What is checked" className="mt-7">
      <Panel>
        {/* The lines between them are the background in the gaps. */}
        <ul className="grid gap-px bg-border-soft text-sm md:grid-cols-2 lg:grid-cols-3">
          {checks.map((check) => (
            <li
              key={check.id}
              className="flex min-w-0 gap-2.5 bg-panel px-[22px] py-4"
            >
              <span className={`dot mt-[7px] ${check.state}`} aria-hidden />
              <span className="min-w-0">{check.text}</span>
            </li>
          ))}
        </ul>
      </Panel>
    </section>
  );
}

function OpenIncidents({ incidents }: { incidents: Incident[] }) {
  return (
    <Panel>
      <div className="table-scroll">
        <table className="t cards">
          <thead>
            <tr>
              <th>Device</th>
              <th>Name asked</th>
              <th>List</th>
              <th className="num">Count</th>
              <th>First seen</th>
              <th>Last seen</th>
              <th aria-label="Details" />
            </tr>
          </thead>
          <tbody>
            {incidents.map((incident) => (
              // data-label: the column's title, for a card, which has no head.
              <tr key={incident.id}>
                <td className="name [grid-area:device]">
                  {deviceLabel(incident.deviceName, incident.deviceIp)}
                  {incident.deviceName && (
                    <small className="mono">{incident.deviceIp}</small>
                  )}
                </td>
                <td className="[grid-area:name]">
                  <span className="name">
                    {isBehaviour(incident)
                      ? "Unusual behaviour"
                      : incident.indicator}
                  </span>
                </td>
                {/* Left empty, a card drops the line. */}
                <td className="name [grid-area:list]" data-label="List">
                  {!isBehaviour(incident) && incident.listName}
                </td>
                <td className="num [grid-area:count]" data-label="Count">
                  {formatInteger(incident.count)}
                </td>
                <td
                  className="whitespace-nowrap [grid-area:first]"
                  data-label="First seen"
                >
                  {formatDateTime(incident.firstSeen)}
                </td>
                <td
                  className="whitespace-nowrap [grid-area:last]"
                  data-label="Last seen"
                  title={formatDateTime(incident.lastSeen)}
                >
                  {formatRelative(incident.lastSeen)}
                </td>
                <td className="self-end justify-self-end [grid-area:details]">
                  <Link to={`/incidents?id=${incident.id}`}>View</Link>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  );
}

function TotalsSentence({ totals }: { totals: Totals }) {
  return (
    <p className="text-ink-dim">
      {counted(totals.queries, "query", "queries")},{" "}
      {counted(totals.adBlocked, "ad")} blocked,{" "}
      {totals.threatBlocked > 0 ? (
        <span className="text-danger-ink">
          {counted(totals.threatBlocked, "threat")} blocked
        </span>
      ) : (
        "no threats"
      )}
      , {formatPercent(totals.cached, totals.queries)} from cache
    </p>
  );
}

function LegendItem({ color, children }: { color: string; children: string }) {
  return (
    <li className="flex items-center gap-[7px]">
      <span className={`size-2.5 rounded-[2px] ${color}`} aria-hidden />
      {children}
    </li>
  );
}

function BusiestDevices({ devices }: { devices: TopDevice[] }) {
  return (
    <Panel title="Busiest devices" note="last 24 hours">
      {devices.length === 0 ? (
        <Empty>No queries yet.</Empty>
      ) : (
        <div className="table-scroll">
          <table className="t min-w-[320px]">
            <thead>
              <tr>
                <th>Device</th>
                <th className="num">Queries</th>
                <th className="num">Share blocked</th>
              </tr>
            </thead>
            <tbody>
              {devices.map((device) => (
                <tr key={device.id}>
                  <td className="name">
                    {deviceLabel(device.name, device.ip)}
                  </td>
                  <td className="num">{formatInteger(device.queries)}</td>
                  <td className="num">
                    {formatPercent(device.blocked, device.queries)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

function MostBlocked({ names }: { names: TopBlocked[] }) {
  return (
    <Panel title="Most blocked names" note="last 24 hours">
      {names.length === 0 ? (
        <Empty>Nothing blocked yet.</Empty>
      ) : (
        <div className="table-scroll">
          <table className="t min-w-[320px]">
            <thead>
              <tr>
                <th>Name</th>
                <th>Class</th>
                <th className="num">Count</th>
              </tr>
            </thead>
            <tbody>
              {names.map((blocked) => (
                <tr key={`${blocked.class} ${blocked.name}`}>
                  <td>
                    <span className="name">{blocked.name}</span>
                  </td>
                  <td>
                    {blocked.class === "threat" ? (
                      <Pill variant="bad" dot>
                        Threat
                      </Pill>
                    ) : (
                      <Pill variant="muted">Ads &amp; tracking</Pill>
                    )}
                  </td>
                  <td
                    className={
                      blocked.class === "threat" ? "num text-danger-ink" : "num"
                    }
                  >
                    {formatInteger(blocked.count)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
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

function Status({ data }: { data: OverviewData }) {
  return (
    <Section
      title="Status"
      lead={`${listsSentence(data.lists)}.`}
      more={<Link to="/lists">View lists</Link>}
    >
      <Panel title="Upstreams">
        {data.upstreams.length === 0 ? (
          <Empty>No upstream is set.</Empty>
        ) : (
          <ul className="rows">
            {data.upstreams.map((upstream) => (
              <li key={upstream.address}>
                <span className="mono name min-w-0">{upstream.address}</span>
                <Pill variant={upstream.encrypted ? "plain" : "muted"}>
                  {upstream.encrypted ? "encrypted" : "not encrypted"}
                </Pill>
              </li>
            ))}
          </ul>
        )}
      </Panel>
      {data.dropped > 0 && (
        <p className="note">
          <span className="text-ochre">
            {counted(data.dropped, "log entry", "log entries")} dropped in the
            last hour.
          </span>
        </p>
      )}
      <p className="note">
        Version {data.version}, started {formatDateTime(data.startedAt)}.
      </p>
    </Section>
  );
}
