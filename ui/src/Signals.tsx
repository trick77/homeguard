import { useState } from "react";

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
import { Link, useQueryParam } from "./router";
import { SortBy, type SortColumn, SortTh, useSort } from "./sort";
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
  ShortAddress,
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

/** Keys as the API knows them: it sorts, the answer holds only the top ones. */
const columns = [
  { key: "device", label: "Device", first: "asc" },
  { key: "domain", label: "Domain", first: "asc" },
  { key: "first", label: "First seen", first: "desc" },
  { key: "last", label: "Last seen", first: "desc" },
  { key: "count", label: "Count", first: "desc" },
] as const satisfies SortColumn<string>[];

type SortKey = (typeof columns)[number]["key"];

const kindLabels: Record<SignalKind, string> = {
  new_destination: "New destination",
  beacon: "Regular contact",
  nx_burst: "Burst of unknown names",
  lookup_data: "Data in lookups",
  young_destination: "Young destination",
  frozen: "Outside frozen profile",
  bypass: "Asks elsewhere",
  vpn: "Possible VPN",
  domain_burst: "Sudden activity",
};

/** An ordinary explanation of each kind, and what to do about it. */
const help: Record<SignalKind, { harmless: string; next: string }> = {
  new_destination: {
    harmless: "An update or a new feature brings a device to a new service.",
    next: "Think of what changed on the device: an update, a new app, a new setting. If that explains it, mark the signal as normal.",
  },
  beacon: {
    harmless:
      "Many apps and appliances check for updates or messages at a fixed interval.",
    next: "See whether the domain belongs to the maker of the device or to an app on it. If nobody at home knows it, take the device off the network and check what runs on it.",
  },
  nx_burst: {
    harmless:
      "A broken app, or one whose service was shut down, keeps asking for names that do not exist.",
    next: "Look at the names in the query log. Readable ones point to a broken app; random letters are a reason to check the device for malware.",
  },
  lookup_data: {
    harmless:
      "Virus scanners, spam filters and some content networks put long codes into the names they ask for.",
    next: "Find out who runs the domain. If it is no service you use, block the domain and check the device.",
  },
  young_destination: {
    harmless: "A new shop, campaign or project has a new domain as well.",
    next: "Ask whoever uses the device whether they know the site. If not, block the domain, and change any password entered there.",
  },
  frozen: {
    harmless:
      "After an update a device may use another address of the same maker.",
    next: "If the device still works, dismiss the signal: it stays refused. If something stopped working and the domain belongs to its maker, allow it.",
  },
  bypass: {
    harmless:
      "Some browsers and phones bring encrypted DNS of their own, or somebody chose it in the settings.",
    next: "Switch off private or secure DNS on the device, or switch on “DNS stays here” in its profile.",
  },
  vpn: {
    harmless: "Many use a VPN for work or while travelling.",
    next: "Ask whose device it is. While the VPN is on, Homeguard neither sees nor blocks what the device looks up. If it is wanted, mark the signal as normal, otherwise remove the app.",
  },
  domain_burst: {
    harmless:
      "A crawler, a network scanner or a device that is being set up asks for many domains at once.",
    next: "Look at the names in the query log and ask whoever uses the device what was running. On a TV, a streaming box or a camera it is a reason to worry: remove the app installed last, or reset the device.",
  },
};

const closedLabels: Record<Exclude<SignalState, "open">, string> = {
  dismissed: "Dismissed",
  normal: "Marked normal",
  escalated: "Escalated",
  expired: "Expired",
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

/**
 * What may explain a signal and what to do about it, folded away; nothing once
 * it is dealt with.
 */
export function SignalHelp({ signal }: { signal: Signal }) {
  const [open, setOpen] = useState(false);
  if (!isActionable(signal)) return null;
  const { harmless, next } = help[signal.kind];
  return (
    <div className="mt-1">
      <Button
        variant="plain"
        aria-label={`What to do: ${describe(signal)}`}
        aria-expanded={open}
        onClick={() => setOpen(!open)}
      >
        What to do
      </Button>
      {open && (
        // Contained: unfolded, it must not widen its column of the table.
        <dl className="mt-1 grid max-w-prose gap-1.5 text-[13px] contain-inline-size">
          <div>
            <dt className="text-muted">Often harmless</dt>
            <dd>{harmless}</dd>
          </div>
          <div>
            <dt className="text-muted">Next step</dt>
            <dd>{next}</dd>
          </div>
        </dl>
      )}
    </div>
  );
}

/**
 * The device a link from the devices is about. Followed, not read once: the
 * menu entry leads from it to all devices without leaving this view.
 */
function useLinkedDevice(): number | undefined {
  const id = Number(useQueryParam("device"));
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
  { unusual, reasons }: SignalPage,
  ofDevice: boolean,
): { state: State; title: string } | undefined {
  if (unusual > 0) {
    const things = counted(unusual, "thing looks", "things look");
    return { state: "warn", title: `${things} unusual` };
  }
  // Blind in part, nobody knows whether nothing is unusual.
  if (reasons.length > 0) return undefined;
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
  const sort = useSort<SortKey>(columns, "last");
  // The API's own order is not asked for.
  const order =
    sort.key === "last" && sort.dir === "desc"
      ? undefined
      : { key: sort.key, dir: sort.dir };
  const { data, at, error, reload } = usePoll(
    (signal) => getSignals(filter, signal, device, kind, order),
    pollEvery,
    `${filter} ${device} ${kind} ${sort.key} ${sort.dir}`,
    `${filter} ${device} ${kind}`,
  );
  const normals = usePoll(getNormals, pollEvery);
  useSignalsChanged(reload);
  useSignalsChanged(normals.reload);
  const signals = data?.signals;
  const damped = data?.damped ?? 0;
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
        <SortBy sort={sort} />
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
                    <SortTh sort={sort} column="device" />
                    <th>Signal</th>
                    <th>What happened</th>
                    <SortTh sort={sort} column="domain" />
                    <SortTh sort={sort} column="first" />
                    <SortTh sort={sort} column="last" />
                    <SortTh sort={sort} column="count" className="num" />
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
          Showing the {order ? "first" : "latest"}{" "}
          {formatInteger(data.signals.length)}.
        </p>
      )}
      <Section title="Marked as normal">
        {normals.data && (
          <Normals normals={normals.data} onRemoved={normals.reload} />
        )}
        <p className="note">
          Homeguard learns what a device usually does on its first 7 active days
          and raises few signals for it until then: sudden activity, encrypted
          DNS elsewhere and a possible VPN. Marking a signal as normal closes
          it, and the same behaviour of that device raises no signal again until
          you remove the entry here.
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
        <SignalHelp signal={signal} />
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
  return isActionable(signal) && <Actions signal={signal} />;
}

const isActionable = ({ state }: Signal) =>
  state === "open" || state === "escalated";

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
          <span className="text-muted">
            {normal.kind === "domain_burst"
              ? "bursts of many domains"
              : "bursts of names that do not exist"}
          </span>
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
      {of.deviceName && (
        <small className="mono">
          <ShortAddress ip={of.deviceIp} />
        </small>
      )}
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
