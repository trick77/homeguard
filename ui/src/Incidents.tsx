import { type ReactNode, useId, useState } from "react";

import { Answer } from "./Address";
import {
  allowIncident,
  type Delivery,
  errorMessage,
  getIncident,
  getIncidents,
  type Incident,
  type IncidentDetail,
  type IncidentFilter,
  type IncidentLookup,
  muteDevice,
  resolveIncident,
} from "./api";
import {
  counted,
  deviceLabel,
  formatDateTime,
  formatInteger,
  formatRelative,
} from "./format";
import { pairUp, typesOf } from "./pairs";
import { LogTime, ResultPill } from "./Queries";
import { Link } from "./router";
import { KindPill, SignalActions, SignalHelp } from "./Signals";
import { SortBy, type SortColumn, SortTh, useSort } from "./sort";
import {
  announceIncidentsChanged,
  Button,
  Empty,
  ErrorBox,
  PageHead,
  Panel,
  Pill,
  Seg,
  ShortAddress,
  usePoll,
  useSignalsChanged,
  VerdictPill,
} from "./ui";

const pollEvery = 5_000;

const filters = [
  { value: "open", label: "Open" },
  { value: "resolved", label: "Resolved" },
  { value: "all", label: "All" },
] as const satisfies { value: IncidentFilter; label: string }[];

const nouns: Record<IncidentFilter, string> = {
  open: "open incident",
  resolved: "resolved incident",
  all: "incident",
};

type SortKey = "device" | "name" | "list" | "count" | "first" | "last";

const sortColumns: readonly SortColumn<SortKey>[] = [
  { key: "device", label: "Device", first: "asc" },
  { key: "name", label: "Name asked", first: "asc" },
  { key: "list", label: "List", first: "asc" },
  { key: "count", label: "Count", first: "desc" },
  { key: "first", label: "First seen", first: "desc" },
  { key: "last", label: "Last seen", first: "desc" },
];

/** The incident a link from the overview or a notification is about. */
function linkedId(): number | undefined {
  const id = Number(new URLSearchParams(window.location.search).get("id"));
  return Number.isInteger(id) && id > 0 ? id : undefined;
}

export function Incidents() {
  const [expanded, setExpanded] = useState(linkedId);
  // A linked incident may be resolved by now, only "all" is sure to hold it.
  const [filter, setFilter] = useState<IncidentFilter>(() =>
    linkedId() === undefined ? "open" : "all",
  );
  const sort = useSort(sortColumns, "last");
  // The server sorts, it cuts the list off. Its own order needs no asking for.
  const standard = sort.key === "last" && sort.dir === "desc";
  const { data, error, reload } = usePoll(
    (signal) =>
      getIncidents(
        filter,
        signal,
        standard ? undefined : { key: sort.key, dir: sort.dir },
      ),
    pollEvery,
    `${filter} ${sort.key} ${sort.dir}`,
    filter,
  );
  const incidents = data?.incidents;

  return (
    <>
      {error && <ErrorBox>{errorMessage(error)}</ErrorBox>}
      <PageHead
        title="Incidents"
        lead={
          data?.total ? `${counted(data.total, nouns[filter])}.` : undefined
        }
        sub={
          incidents || error
            ? "An incident opens when a device asks for a known threat or shows several unusual signals. Nuisances such as trackers never open an incident."
            : "Loading …"
        }
      />
      <div className="filters">
        <Seg
          label="State"
          options={filters}
          value={filter}
          onChange={setFilter}
        />
        <SortBy sort={sort} />
      </div>
      {incidents && (
        <Panel>
          {incidents.length === 0 ? (
            <Empty>
              {filter === "open" ? "No open incidents." : "No incidents."}
            </Empty>
          ) : (
            <div className="table-scroll">
              <table className="t cards">
                <thead>
                  <tr>
                    <SortTh sort={sort} column="device" />
                    <SortTh sort={sort} column="name" />
                    <SortTh sort={sort} column="list" />
                    <SortTh sort={sort} column="count" className="num" />
                    <SortTh sort={sort} column="first" />
                    <SortTh sort={sort} column="last" />
                    <th>State</th>
                    <th aria-label="Details" />
                  </tr>
                </thead>
                <tbody>
                  {incidents.map((incident) => (
                    <IncidentRows
                      key={incident.id}
                      incident={incident}
                      expanded={incident.id === expanded}
                      onToggle={() =>
                        setExpanded(
                          incident.id === expanded ? undefined : incident.id,
                        )
                      }
                      onChanged={reload}
                    />
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      )}
      {data && data.incidents.length < data.total && (
        <p className="note">
          Showing the {standard ? "latest" : "first"}{" "}
          {formatInteger(data.incidents.length)}.
        </p>
      )}
    </>
  );
}

/** Asked for before a list knew the name, and let through by no pause since. */
const fromLookback = ({
  origin,
  passed,
}: Pick<Incident, "origin" | "passed">) => origin === "lookback" && !passed;

function openLabel({ kind, origin, passed }: Incident): string {
  // Behaviour is only watched, its names were answered.
  if (kind === "behaviour") return "Open";
  if (fromLookback({ origin, passed })) return "Not blocked earlier";
  return passed ? "Not blocked" : "Blocked";
}

function IncidentRows({
  incident,
  expanded,
  onToggle,
  onChanged,
}: {
  incident: Incident;
  expanded: boolean;
  onToggle: () => void;
  onChanged: () => void;
}) {
  const detailId = useId();
  const behaviour = incident.kind === "behaviour";
  return (
    <>
      {/* data-label: the column's title, for a card, which has no head. */}
      <tr>
        <td className="name [grid-area:device]">
          {deviceLabel(incident.deviceName, incident.deviceIp)}
          {incident.deviceName && (
            <small className="mono">
              <ShortAddress ip={incident.deviceIp} />
            </small>
          )}
        </td>
        <td className="[grid-area:name]">
          {behaviour ? (
            "Unusual behaviour"
          ) : (
            <span className="name">{incident.indicator}</span>
          )}
        </td>
        <td className="name [grid-area:list]" data-label="List">
          {!behaviour && incident.listName}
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
        <td className="[grid-area:state]">
          <span className="flex flex-wrap gap-1.5">
            {incident.state === "open" ? (
              <span
                title={
                  fromLookback(incident)
                    ? "The device asked for this name before a threat list knew it. It is blocked now."
                    : undefined
                }
              >
                <Pill variant="bad" dot>
                  {openLabel(incident)}
                </Pill>
              </span>
            ) : (
              <Pill variant="muted">Resolved</Pill>
            )}
            {incident.muted && <Pill variant="muted">Muted</Pill>}
          </span>
        </td>
        <td className="self-end justify-self-end [grid-area:details]">
          <Button
            variant="plain"
            aria-expanded={expanded}
            aria-controls={expanded ? detailId : undefined}
            onClick={onToggle}
          >
            Details
          </Button>
        </td>
      </tr>
      {expanded && (
        <tr id={detailId} className="detail">
          <td colSpan={8} className="bg-bg">
            <Detail id={incident.id} onChanged={onChanged} />
          </td>
        </tr>
      )}
    </>
  );
}

function Detail({ id, onChanged }: { id: number; onChanged: () => void }) {
  const { data, error, reload } = usePoll(
    (signal) => getIncident(id, signal),
    pollEvery,
    String(id),
  );
  useSignalsChanged(reload);
  const [problem, setProblem] = useState<string>();
  const [busy, setBusy] = useState(false);

  async function run(action: Promise<void>) {
    setBusy(true);
    try {
      await action;
      setProblem(undefined);
    } catch (cause) {
      setProblem(errorMessage(cause));
    }
    setBusy(false);
    reload();
    onChanged();
    announceIncidentsChanged();
  }

  const shown = problem ?? (error && errorMessage(error));
  return (
    <div className="grid gap-4 py-2">
      {shown && <ErrorBox>{shown}</ErrorBox>}
      {!data && !error && <p className="text-muted">Loading …</p>}
      {data && (
        // On a narrow page one column with the actions first, else they are the
        // last thing on the right.
        <div className="grid grid-cols-1 gap-6 min-[820px]:grid-cols-2">
          <div className="flex min-w-0 flex-col gap-5 min-[820px]:order-last">
            <div className="flex flex-wrap gap-2 min-[820px]:order-last">
              {data.state === "open" && (
                <Button
                  variant="primary"
                  disabled={busy}
                  onClick={() => void run(resolveIncident(id))}
                >
                  Mark as resolved
                </Button>
              )}
              {data.kind === "list" && (
                <Button
                  disabled={busy}
                  onClick={() => void run(allowIncident(id))}
                >
                  Allow name
                </Button>
              )}
              <Button
                disabled={busy}
                onClick={() =>
                  void run(muteDevice(data.deviceId, data.muted ? 0 : 24))
                }
              >
                {data.muted ? "Unmute device" : "Mute device (24 h)"}
              </Button>
            </div>
            <Block title="Notifications">
              <Deliveries
                deliveries={data.deliveries}
                muted={data.muted}
                held={data.held}
              />
              {data.bundled && data.deliveries.length > 0 && (
                <p className="mt-2 text-xs text-muted">
                  Reported together with other threats on this device.
                </p>
              )}
            </Block>
          </div>
          {data.kind === "behaviour" ? (
            <div className="flex min-w-0 flex-col gap-5">
              {data.explanation && (
                <Block title="What this could mean">
                  <p className="name">{data.explanation}</p>
                  <p className="mt-1 text-xs text-muted">Written by a model</p>
                </Block>
              )}
              <Block title="Signals">
                <IncidentSignals signals={data.signals} />
              </Block>
            </div>
          ) : (
            <Block title="Lookups">
              {data.origin === "lookback" && data.askedAt && (
                <p className="mb-3">
                  Asked for last on {formatDateTime(data.askedAt)}, before the
                  list knew the name. It was not blocked then.
                  {data.count > 1 &&
                    ` Asked for again since, ${counted(data.count - 1, "time")}.`}
                </p>
              )}
              <div className="lookups">
                <Lookups lookups={data.lookups} />
              </div>
            </Block>
          )}
        </div>
      )}
    </div>
  );
}

function Block({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <h3 className="mb-2 text-sm font-semibold">{title}</h3>
      {children}
    </div>
  );
}

function IncidentSignals({ signals }: { signals: IncidentDetail["signals"] }) {
  if (signals.length === 0)
    return <p className="text-muted">The signals are no longer kept.</p>;
  return (
    <ul className="grid gap-4">
      {signals.map((signal) => (
        <li key={signal.id} className="grid gap-1">
          <p className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
            <KindPill kind={signal.kind} />
            <VerdictPill verdict={signal.verdict} />
            <span
              className="text-xs text-muted"
              title={formatDateTime(signal.lastSeen)}
            >
              last seen {formatRelative(signal.lastSeen)}
            </span>
            {signal.state === "normal" && (
              <Pill variant="muted">Marked normal</Pill>
            )}
          </p>
          <p className="name">{signal.reason}</p>
          {signal.subjectName ? (
            <p className="name">{signal.subjectName}</p>
          ) : (
            signal.subject && <p className="mono name">{signal.subject}</p>
          )}
          <SignalHelp signal={signal} />
          <SignalActions signal={signal} />
        </li>
      ))}
    </ul>
  );
}

function Lookups({ lookups }: { lookups: IncidentLookup[] }) {
  if (lookups.length === 0)
    return (
      <p className="text-muted">The lookups are no longer in the query log.</p>
    );
  return (
    <table className="t">
      <thead>
        <tr>
          <th>Time</th>
          <th>Type</th>
          <th>Result</th>
          <th>Answer</th>
        </tr>
      </thead>
      <tbody>
        {pairUp(lookups, alike).map(({ first: lookup, all }, index) => (
          // They have no id, and a row keeps nothing.
          <tr key={index}>
            <td>
              <LogTime ts={lookup.ts} />
            </td>
            <td>{typesOf(all)}</td>
            <td>
              <ResultPill
                result={lookup.result}
                cached={all.every(({ cached }) => cached)}
                note={lookup.note}
              />
            </td>
            <td>
              <Answer rows={all} />
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

const alike = (a: IncidentLookup, b: IncidentLookup) =>
  a.name === b.name && a.result === b.result && a.note === b.note;

function Deliveries({
  deliveries,
  muted,
  held,
}: {
  deliveries: Delivery[];
  /** The device is muted now; whether it was back then is not known. */
  muted: boolean;
  held: boolean;
}) {
  if (deliveries.length === 0) {
    if (muted)
      return <p className="text-muted">Not reported: the device is muted.</p>;
    if (held)
      return (
        <p className="text-muted">
          Waiting to be reported together with this device&apos;s other threats.
        </p>
      );
    return (
      <p className="text-muted">
        No channel was notified.{" "}
        <Link to="/settings?tab=notifications">Set up channels</Link>
      </p>
    );
  }
  return (
    <ul className="grid gap-2">
      {deliveries.map((delivery, index) => (
        <li key={index} className="flex flex-wrap items-center gap-x-2.5">
          <span>{delivery.channel}</span>
          <DeliveryPill delivery={delivery} />
          {delivery.at && (
            <span className="text-xs text-muted">
              {formatDateTime(delivery.at)}
            </span>
          )}
          {delivery.error && (
            <span className="name basis-full text-[13px] text-muted">
              {delivery.error}
            </span>
          )}
        </li>
      ))}
    </ul>
  );
}

function DeliveryPill({ delivery }: { delivery: Delivery }) {
  switch (delivery.state) {
    case "sent":
      return (
        <Pill variant="ok" dot>
          Sent
        </Pill>
      );
    case "pending":
      return (
        <Pill variant="muted">
          Pending, {counted(delivery.attempts, "attempt")}
        </Pill>
      );
    case "failed":
      return (
        <Pill variant="warn" dot>
          Failed
        </Pill>
      );
  }
}
