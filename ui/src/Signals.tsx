import { useState, useSyncExternalStore } from "react";

import {
  dismissSignal,
  errorMessage,
  getNormals,
  getSignals,
  markSignalNormal,
  type Normal,
  removeNormal,
  type Signal,
  type SignalFilter,
  type SignalKind,
  type SignalPage,
  type SignalState,
} from "./api";
import { LimitedBy, StatusLine } from "./figures";
import {
  counted,
  deviceLabel,
  formatDateTime,
  formatInteger,
  formatRelative,
} from "./format";
import { Link } from "./router";
import {
  announceSignalsChanged,
  Button,
  Empty,
  ErrorBox,
  notAnswering,
  PageHead,
  Panel,
  Pill,
  Problem,
  Remove,
  Section,
  Seg,
  type State,
  useAction,
  usePoll,
  useSignalsChanged,
  VerdictPill,
} from "./ui";

const pollEvery = 5_000;

const filters = [
  { value: "open", label: "Open" },
  { value: "closed", label: "Closed" },
  { value: "all", label: "All" },
] as const satisfies { value: SignalFilter; label: string }[];

const kindLabels: Record<SignalKind, string> = {
  new_destination: "New destination",
  beacon: "Regular contact",
  nx_burst: "Burst of unknown names",
  lookup_data: "Data in lookups",
  young_destination: "Young destination",
  frozen: "Outside frozen profile",
  bypass: "Asks elsewhere",
  vpn: "Possible VPN",
};

const closedLabels: Record<Exclude<SignalState, "open">, string> = {
  dismissed: "dismissed",
  normal: "marked normal",
  escalated: "escalated",
  expired: "expired",
};

// With the year and without the time: a domain is years old, or its day counts.
const registered = new Intl.DateTimeFormat("en-GB", {
  day: "numeric",
  month: "short",
  year: "numeric",
});

export function KindPill({ kind }: { kind: SignalKind }) {
  return <Pill variant="warn">{kindLabels[kind]}</Pill>;
}

function subscribe(onChange: () => void) {
  window.addEventListener("popstate", onChange);
  return () => window.removeEventListener("popstate", onChange);
}

/**
 * The device a link from the devices is about. Followed, not read once: the
 * menu entry leads from it to all devices without leaving this view.
 */
function useLinkedDevice(): number | undefined {
  const search = useSyncExternalStore(subscribe, () => window.location.search);
  const id = Number(new URLSearchParams(search).get("device"));
  return Number.isInteger(id) && id > 0 ? id : undefined;
}

const explained =
  "A signal is behaviour that does not fit a device. A signal by itself blocks nothing; several signals on one device open an incident.";

/** How many there are, where no status line says it. */
function lead(
  filter: SignalFilter,
  kind: SignalKind | undefined,
  total: number,
): string | undefined {
  if ((filter === "open" && !kind) || total === 0) return undefined;
  return `${counted(total, filter === "all" ? "signal" : `${filter} signal`)}.`;
}

/** What the open signals come to, if that can be told. */
function verdict(
  { signals, total, reasons }: SignalPage,
  ofDevice: boolean,
): { state: State; title: string } | undefined {
  // The total counts damped ones too, so of those left out nothing is known.
  const cutOff = signals.length < total;
  const unusual = signals.filter((signal) => !signal.damped).length;
  if (unusual > 0) {
    const things = counted(unusual, "thing looks", "things look");
    return {
      state: "warn",
      title: `${cutOff ? "At least " : ""}${things} unusual`,
    };
  }
  // Blind in part, nobody knows whether nothing is unusual.
  if (cutOff || reasons.length > 0) return undefined;
  return {
    state: "ok",
    title: ofDevice
      ? "Nothing looks unusual on this device"
      : "Nothing looks unusual",
  };
}

export function Signals() {
  const device = useLinkedDevice();
  const [filter, setFilter] = useState<SignalFilter>("open");
  const [kind, setKind] = useState<SignalKind>();
  const { data, at, error, reload } = usePoll(
    (signal) => getSignals(filter, signal, device, kind),
    pollEvery,
    `${filter} ${device} ${kind}`,
  );
  const normals = usePoll(getNormals, pollEvery);
  useSignalsChanged(reload);
  useSignalsChanged(normals.reload);
  const signals = data?.signals;
  const damped =
    signals?.filter((signal) => signal.damped && signal.state === "open")
      .length ?? 0;
  const outage = notAnswering({ error, at });
  // The status line says it already, for the normals too.
  const problem = outage ? undefined : (error ?? normals.error);
  const open = filter === "open" ? data : undefined;
  // One kind says nothing of the others: no "Nothing looks unusual" from it.
  const now =
    outage ?? (open && !kind ? verdict(open, device !== undefined) : undefined);
  const limited = open !== undefined && open.reasons.length > 0;

  return (
    <>
      {problem && <ErrorBox>{errorMessage(problem)}</ErrorBox>}
      <PageHead
        title="Signals"
        lead={data && lead(filter, kind, data.total)}
        sub={data || error ? explained : "Loading …"}
      />
      {(now || limited || damped > 0) && (
        <div className="status">
          {now && (
            <StatusLine state={now.state} title={now.title}>
              {outage?.detail}
            </StatusLine>
          )}
          {limited && (
            <StatusLine state="warn" title="Detection is limited">
              <LimitedBy reasons={open.reasons} />
            </StatusLine>
          )}
          {damped > 0 && (
            <p className="text-muted">
              {formatInteger(damped)} rated likely harmless
            </p>
          )}
        </div>
      )}
      <div className="filters">
        <Seg
          label="State"
          options={filters}
          value={filter}
          onChange={setFilter}
        />
        <select
          className="field"
          aria-label="Kind"
          value={kind ?? ""}
          onChange={(event) =>
            setKind((event.target.value || undefined) as SignalKind | undefined)
          }
        >
          <option value="">All kinds</option>
          {Object.entries(kindLabels).map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
        {device !== undefined && (
          <p className="text-sm text-muted">
            Only{" "}
            {signals?.[0]
              ? deviceLabel(signals[0].deviceName, signals[0].deviceIp)
              : "one device"}
            . <Link to="/signals">Show all devices</Link>
          </p>
        )}
      </div>
      {signals && (
        <Panel>
          {signals.length === 0 ? (
            <Empty>
              {`No ${filter === "all" ? "" : `${filter} `}signals${kind ? " of this kind" : ""}.`}
            </Empty>
          ) : (
            <div className="table-scroll">
              <table className="t cards">
                <thead>
                  <tr>
                    <th>Device</th>
                    <th>Signal</th>
                    <th>What happened</th>
                    <th>Domain</th>
                    <th>First seen</th>
                    <th>Last seen</th>
                    <th className="num">Count</th>
                    <th aria-label="State or actions" />
                  </tr>
                </thead>
                <tbody>
                  {signals.map((signal) => (
                    <SignalRow key={signal.id} signal={signal} />
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      )}
      {data && data.signals.length < data.total && (
        <p className="note">
          Showing the latest {formatInteger(data.signals.length)}.
        </p>
      )}
      <Section title="Marked as normal">
        {normals.data && (
          <Normals normals={normals.data} onRemoved={normals.reload} />
        )}
        <p className="note">
          Homeguard learns what a device usually does on its first 7 active days
          and raises no signals for it until then. Marking a signal as normal
          closes it, and the same behaviour of that device raises no signal
          again until you remove the entry here.
        </p>
      </Section>
    </>
  );
}

/** data-label: the column's title, for a card, which has no head. */
function SignalRow({ signal }: { signal: Signal }) {
  return (
    <tr className={signal.damped ? "damped" : undefined}>
      <DeviceCell of={signal} />
      <td className="[grid-area:state]">
        {/* One below the other: side by side they leave a card's device no room. */}
        <span className="grid justify-items-end gap-1.5 min-[820px]:justify-items-start">
          <KindPill kind={signal.kind} />
          <VerdictPill verdict={signal.verdict} />
        </span>
      </td>
      <td className="min-w-56 [grid-area:name]">
        <span className="name">{signal.reason}</span>
      </td>
      <td className="min-w-40 [grid-area:list]">
        <Subject of={signal} />
        {signal.registeredAt && (
          <small>
            registered {registered.format(new Date(signal.registeredAt))}
          </small>
        )}
      </td>
      <td
        className="whitespace-nowrap [grid-area:first]"
        data-label="First seen"
      >
        {formatDateTime(signal.firstSeen)}
      </td>
      <td
        className="whitespace-nowrap [grid-area:last]"
        data-label="Last seen"
        title={formatDateTime(signal.lastSeen)}
      >
        {formatRelative(signal.lastSeen)}
      </td>
      <td className="num [grid-area:count]" data-label="Count">
        {formatInteger(signal.count)}
      </td>
      {/* In a card a line of its own below the others. */}
      <td className="max-[819.98px]:mt-2 max-[819.98px]:[grid-area:7/1/auto/-1]">
        <div className="grid gap-2">
          {signal.state !== "open" && (
            <span className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
              <Pill variant="muted">{closedLabels[signal.state]}</Pill>
              {signal.incidentId !== null && (
                <Link
                  to={`/incidents?id=${signal.incidentId}`}
                  className="text-[13px] whitespace-nowrap"
                >
                  Show incident
                </Link>
              )}
            </span>
          )}
          <SignalActions signal={signal} />
        </div>
      </td>
    </tr>
  );
}

/**
 * What can be done about a signal, nothing once it is closed. One in an
 * incident is dealt with there, but it may be a false alarm all the same.
 */
export function SignalActions({ signal }: { signal: Signal }) {
  const actionable = signal.state === "open" || signal.state === "escalated";
  return actionable && <Actions signal={signal} />;
}

function Actions({ signal }: { signal: Signal }) {
  const action = useAction();
  // Until the reload takes the signal away, it must not be sent again.
  const [done, setDone] = useState(false);
  const disabled = action.busy || done;
  const about = describe(signal);
  // What a frozen device was refused is not told from now on, but let through.
  const accept =
    signal.kind === "frozen"
      ? "Allow for this device"
      : "This is normal for this device";

  async function run(send: (id: number) => Promise<void>) {
    if (!(await action.run(() => send(signal.id)))) return;
    setDone(true);
    // This view reloads on it as well.
    announceSignalsChanged();
  }

  return (
    <div className="flex flex-wrap gap-2 min-[820px]:w-max min-[820px]:max-w-56">
      <Button
        className="text-[13px]"
        aria-label={`${accept}: ${about}`}
        disabled={disabled}
        onClick={() => void run(markSignalNormal)}
      >
        {accept}
      </Button>
      {signal.state === "open" && (
        <Button
          variant="plain"
          aria-label={`Dismiss: ${about}`}
          disabled={disabled}
          onClick={() => void run(dismissSignal)}
        >
          Dismiss
        </Button>
      )}
      <Problem of={action} />
    </div>
  );
}

function Normals({
  normals,
  onRemoved,
}: {
  normals: Normal[];
  onRemoved: () => void;
}) {
  if (normals.length === 0)
    return <p className="text-sm text-muted">Nothing is marked as normal.</p>;
  return (
    <Panel>
      <div className="table-scroll">
        <table className="t cards">
          <thead>
            <tr>
              <th>Device</th>
              <th>Signal</th>
              <th>Domain</th>
              <th>Since</th>
              <th aria-label="Remove" />
            </tr>
          </thead>
          <tbody>
            {normals.map((normal) => (
              <NormalRow
                key={normal.id}
                normal={normal}
                onRemoved={onRemoved}
              />
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  );
}

function NormalRow({
  normal,
  onRemoved,
}: {
  normal: Normal;
  onRemoved: () => void;
}) {
  const action = useAction();
  return (
    <tr>
      <DeviceCell of={normal} />
      <td className="[grid-area:state]">
        <Pill>{kindLabels[normal.kind]}</Pill>
      </td>
      <td className="[grid-area:name]">
        {normal.subject ? (
          <Subject of={normal} />
        ) : (
          <span className="text-muted">bursts of names that do not exist</span>
        )}
      </td>
      <td className="whitespace-nowrap [grid-area:first]" data-label="Since">
        {formatDateTime(normal.createdAt)}
      </td>
      {/* In a card a line of its own: the question needs the width. */}
      <td className="max-[819.98px]:mt-1 max-[819.98px]:[grid-area:7/1/auto/-1] min-[820px]:text-right">
        <Remove
          name={describe(normal)}
          question="Remove this entry?"
          busy={action.busy}
          onRemove={async () => {
            const done = await action.run(() => removeNormal(normal.id));
            if (done) onRemoved();
            return done;
          }}
        />
        <Problem of={action} />
      </td>
    </tr>
  );
}

function DeviceCell({ of }: { of: Signal | Normal }) {
  return (
    // Wide enough for an IPv4 address on one line.
    <td className="name [grid-area:device] min-[820px]:min-w-38">
      {deviceLabel(of.deviceName, of.deviceIp)}
      {of.deviceName && <small className="mono">{of.deviceIp}</small>}
    </td>
  );
}

/** A domain, or a provider by its name. */
function Subject({ of: { subject, subjectName } }: { of: Signal | Normal }) {
  return subjectName ? (
    <span className="name">{subjectName}</span>
  ) : (
    <span className="mono name">{subject || "–"}</span>
  );
}

/** For a button's label: one device may have several signals on one domain. */
function describe({
  kind,
  subject,
  subjectName,
  deviceName,
  deviceIp,
}: Signal | Normal): string {
  const about = subjectName || subject;
  const what = about ? `${kindLabels[kind]}, ${about}` : kindLabels[kind];
  return `${what} on ${deviceLabel(deviceName, deviceIp)}`;
}
