import { type ReactNode, useId, useState } from "react";

import {
  allowIncident,
  type Delivery,
  errorMessage,
  getIncident,
  getIncidents,
  type Incident,
  type IncidentDetail,
  type IncidentFilter,
  muteDevice,
  resolveIncident,
} from "./api";
import { counted } from "./charts";
import { formatDateTime, formatInteger, formatRelative } from "./format";
import { Answer, LogTime, ResultPill } from "./Queries";
import { Link } from "./router";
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
  const {
    data: incidents,
    error,
    reload,
  } = usePoll((signal) => getIncidents(filter, signal), pollEvery, filter);

  return (
    <>
      {error && <ErrorBox>{errorMessage(error)}</ErrorBox>}
      <PageHead
        title={
          incidents?.length
            ? `${counted(incidents.length, nouns[filter])}.`
            : "Incidents"
        }
        sub={
          incidents || error
            ? "An incident opens when a device asks for a known threat. Ads never open an incident."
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
      </div>
      {incidents && (
        <Panel>
          {incidents.length === 0 ? (
            <Empty>
              {filter === "open" ? "No open incidents." : "No incidents."}
            </Empty>
          ) : (
            <div className="table-scroll">
              <table className="t min-w-[960px]">
                <thead>
                  <tr>
                    <th>Device</th>
                    <th>Name asked</th>
                    <th>List</th>
                    <th className="num">Count</th>
                    <th>First seen</th>
                    <th>Last seen</th>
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
    </>
  );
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
  return (
    <>
      <tr>
        <td>
          {incident.deviceName || incident.deviceIp}
          {incident.deviceName && (
            <small className="mono">{incident.deviceIp}</small>
          )}
        </td>
        <td>
          <span className="name">{incident.indicator}</span>
        </td>
        <td>{incident.listName}</td>
        <td className="num">{formatInteger(incident.count)}</td>
        <td className="whitespace-nowrap">
          {formatDateTime(incident.firstSeen)}
        </td>
        <td
          className="whitespace-nowrap"
          title={formatDateTime(incident.lastSeen)}
        >
          {formatRelative(incident.lastSeen)}
        </td>
        <td>
          <span className="flex flex-wrap gap-1.5">
            {incident.state === "open" ? (
              <Pill variant="bad" dot>
                blocked
              </Pill>
            ) : (
              <Pill variant="muted">resolved</Pill>
            )}
            {incident.muted && <Pill variant="muted">muted</Pill>}
          </span>
        </td>
        <td>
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
        <tr id={detailId}>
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
  }

  const shown = problem ?? (error && errorMessage(error));
  return (
    <div className="grid gap-4 py-2">
      {shown && <ErrorBox>{shown}</ErrorBox>}
      {!data && !error && <p className="text-muted">Loading …</p>}
      {data && (
        <div className="grid grid-cols-2 gap-6">
          <Block title="Lookups">
            <Lookups lookups={data.lookups} />
          </Block>
          <div className="min-w-0">
            <Block title="Notifications">
              <Deliveries deliveries={data.deliveries} />
            </Block>
            <div className="mt-5 flex flex-wrap gap-2">
              {data.state === "open" && (
                <Button
                  variant="primary"
                  disabled={busy}
                  onClick={() => void run(resolveIncident(id))}
                >
                  Mark as resolved
                </Button>
              )}
              <Button
                disabled={busy}
                onClick={() => void run(allowIncident(id))}
              >
                Allow name
              </Button>
              <Button
                disabled={busy}
                onClick={() =>
                  void run(muteDevice(data.deviceId, data.muted ? 0 : 24))
                }
              >
                {data.muted ? "Unmute device" : "Mute device (24 h)"}
              </Button>
            </div>
          </div>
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

function Lookups({ lookups }: { lookups: IncidentDetail["lookups"] }) {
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
        {lookups.map((lookup, index) => (
          <tr key={index}>
            <td>
              <LogTime ts={lookup.ts} />
            </td>
            <td>{lookup.qtype}</td>
            <td>
              <ResultPill result={lookup.result} cached={lookup.cached} />
            </td>
            <td>
              <Answer ip={lookup.answerIp} />
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function Deliveries({ deliveries }: { deliveries: Delivery[] }) {
  if (deliveries.length === 0)
    return (
      <p className="text-muted">
        No channel was notified. <Link to="/settings">Set up channels</Link>
      </p>
    );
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
          sent
        </Pill>
      );
    case "pending":
      return (
        <Pill variant="muted">
          pending, {counted(delivery.attempts, "attempt")}
        </Pill>
      );
    case "failed":
      return (
        <Pill variant="warn" dot>
          failed
        </Pill>
      );
  }
}
