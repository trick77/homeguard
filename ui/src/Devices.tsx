import {
  Fragment,
  type FormEvent,
  type MouseEvent,
  type ReactNode,
  useId,
  useRef,
  useState,
} from "react";

import {
  allowFrozen,
  banDevice,
  declineSameDevice,
  deleteDevice,
  type Device,
  type DeviceMAC,
  errorMessage,
  expectSilent,
  freezeDevice,
  frozenDomains,
  getDevices,
  getIdentified,
  getMergeTargets,
  getPolicies,
  getSilentDevices,
  type Guess,
  type Identified,
  identifyDevice,
  mergeDevice,
  type MergeTarget,
  muteDevice,
  type Policy,
  removeFrozen,
  renameDevice,
  setDevicePolicy,
  unbanDevice,
  unfreezeDevice,
} from "./api";
import {
  counted,
  deviceLabel,
  formatDateTime,
  formatDay,
  formatInteger,
  formatPercent,
  formatRelative,
} from "./format";
import { Link, queriesPath } from "./router";
import { SameDevice } from "./SameDevice";
import {
  type Field,
  type Found,
  matcher,
  SearchField,
  useSearch,
} from "./search";
import { type Sort, SortBy, type SortColumn, SortTh, useSort } from "./sort";
import {
  announceIncidentsChanged,
  announceSignalsChanged,
  Button,
  deviceKindLabel,
  Empty,
  ErrorBox,
  PageHead,
  Panel,
  Pill,
  Problem,
  Remove,
  SaveOrCancel,
  Section,
  stamped,
  TextField,
  useAction,
  usePoll,
} from "./ui";
import { useUnsaved } from "./unsaved";

const maxAddresses = 3;
const learningDays = 7;
/** More domains than this are worth a search. */
const fewDomains = 10;

type SortKey = "device" | "last" | "queries" | "blocked" | "behaviour";

const sortColumns: readonly SortColumn<SortKey>[] = [
  { key: "device", label: "Device", first: "asc" },
  { key: "last", label: "Last lookup", first: "desc" },
  { key: "queries", label: "Queries", first: "desc" },
  { key: "blocked", label: "Blocked", first: "desc" },
  { key: "behaviour", label: "Behaviour", first: "desc" },
];

const collator = new Intl.Collator(undefined, {
  sensitivity: "base",
  numeric: true,
});

const labelOf = ({ label, addresses }: Device) =>
  deviceLabel(label, addresses[0]);
/** "probably TP-Link Deco X60", "probably a TV", "" for no guess. */
const guessText = (guess: Guess | null) =>
  guess?.label ? `probably ${guess.label}` : deviceKindLabel(guess?.kind ?? "");
/**
 * What the row is headed with. Only there a guess stands in for a name: two
 * devices can have the same, so what is done to one goes by labelOf.
 */
const titleOf = (device: Device) => {
  const guess = device.name
    ? ""
    : guessText(device.guess) || deviceKindLabel(device.kind);
  return guess
    ? guess.charAt(0).toUpperCase() + guess.slice(1)
    : labelOf(device);
};
/** What it seems to be, unless the owner said so by naming it. */
const guessOf = (device: Device) =>
  (!device.nameOwner && guessText(device.guess)) ||
  deviceKindLabel(device.kind);
const byLastSeen = (a: Device, b: Device) =>
  Date.parse(a.lastSeen) - Date.parse(b.lastSeen);
/** What the column shows, see formatPercent. */
const blockedShare = ({ blocked, queries }: Device) =>
  queries > 0 ? blocked / queries : 0;
const isLearning = ({ learning }: Device) =>
  Number(learning.state === "learning");

/** Each ascending. */
const comparators: Record<SortKey, (a: Device, b: Device) => number> = {
  device: (a, b) => collator.compare(titleOf(a), titleOf(b)),
  last: byLastSeen,
  queries: (a, b) => a.queries - b.queries,
  blocked: (a, b) => blockedShare(a) - blockedShare(b),
  // What needs attention ranks highest.
  behaviour: (a, b) =>
    a.openIncidents - b.openIncidents ||
    a.openSignals - b.openSignals ||
    isLearning(a) - isLearning(b),
};

/** Equal ones: the last seen first, whatever the direction. */
function sorted(devices: Device[], { key, dir }: Sort<SortKey>): Device[] {
  const turn = dir === "asc" ? 1 : -1;
  return [...devices].sort(
    (a, b) => turn * comparators[key](a, b) || byLastSeen(b, a) || b.id - a.id,
  );
}

/** What the owner did to a device, warn where it does not hold. */
function statesOf(device: Device): { label: string; warn?: boolean }[] {
  const held = (label: string, enforced: boolean) => {
    if (!enforced) return { label: `${label}, not enforced`, warn: true };
    return device.unenforced
      ? { label: `${label}, not everywhere`, warn: true }
      : { label };
  };
  return [
    ...(device.bannedAt !== undefined
      ? [held("Banned", device.macVisible)]
      : []),
    ...(device.frozenAt !== undefined
      ? [held("Frozen", device.freeze !== "mac")]
      : []),
    ...(isMuted(device) ? [{ label: "Muted" }] : []),
  ];
}

/** What a device is found by. Its figures are not: a 7 would find half the list. */
function searchable(
  device: Device,
  devices: Device[],
  policies: Policy[],
): Field[] {
  const { name, autoName, addresses, sameAs } = device;
  const open = device.openIncidents > 0 || device.openSignals > 0;
  const policy = policies.find(({ id }) => id === device.policy);
  const plain = (guess: string) => guess.replace(/^probably (an? )?/, "");
  const kind = plain(
    deviceKindLabel((!device.nameOwner && device.guess?.kind) || ""),
  );
  const shown = [
    labelOf(device),
    autoName,
    device.randomMac ? "Private address" : device.vendor,
    // "pro" would find every kind.
    plain(guessOf(device)),
    addresses[0],
    sameAs && sameLabel(sameAs, devices),
    ...statesOf(device).map(({ label }) => label),
    // The singular is a part of it.
    device.openIncidents > 0 && "incidents",
    device.openSignals > 0 && "signals",
    !open && (isLearning(device) ? "Learning" : "Watching"),
  ];
  const macs = new Set([device.mac, ...device.macs.map(({ mac }) => mac)]);
  return [
    ...shown
      .filter((text) => typeof text === "string")
      .map((text) => ({ text })),
    // The label cuts a long one.
    { text: name, unseen: name },
    // A model alone is shown without its kind.
    ...(kind ? [{ text: kind, unseen: kind }] : []),
    ...addresses.slice(1).map((text) => ({ text, unseen: text })),
    ...[...macs].map((text) => ({ text, mac: true, unseen: text })),
    // With one there is none to choose.
    ...(policy && policies.length > 1
      ? [{ text: policy.name, unseen: `profile ${policy.name}` }]
      : []),
    ...(open && isLearning(device)
      ? [{ text: "Learning", unseen: "learning" }]
      : []),
  ];
}

export function Devices() {
  const sort = useSort(sortColumns, "last");
  const [search, setSearch] = useSearch();
  const { data, error, reload } = usePoll(
    (signal) => stamped(Promise.all([getDevices(signal), getPolicies(signal)])),
    15_000,
  );
  const [devices, policies = []] = data?.value ?? [];
  const [problem, setProblem] = useState<string>();
  const [busy, setBusy] = useState(false);

  /** Resolves to whether it went through. */
  async function change(send: () => Promise<void>): Promise<boolean> {
    setBusy(true);
    let done = true;
    try {
      await send();
      setProblem(undefined);
    } catch (cause) {
      setProblem(errorMessage(cause));
      done = false;
    }
    setBusy(false);
    reload();
    return done;
  }

  const shown = problem ?? (error && errorMessage(error));
  const choice = policies.length > 1;
  const match = matcher(search);
  const found = new Map(
    devices?.map((device) => [
      device.id,
      match(searchable(device, devices, policies)),
    ]),
  );
  const matches = [...found.values()].filter(Boolean).length;
  return (
    <>
      {shown && <ErrorBox>{shown}</ErrorBox>}
      <PageHead
        title="Devices"
        lead={
          devices &&
          (devices.length === 0
            ? "No devices asked in the last 7 days."
            : (search.trim() ? `${formatInteger(matches)} of ` : "") +
              counted(devices.length, "device"))
        }
        sub={
          devices
            ? devices.length > 0 &&
              "seen in the last 7 days, with a name or profile of yours, frozen or banned."
            : !error && "Loading …"
        }
      />
      {devices && (
        <div className="mt-7">
          {devices.length > 0 && (
            <div className="filters">
              <SearchField
                label="Search devices"
                value={search}
                onChange={setSearch}
              />
              <SortBy sort={sort} />
            </div>
          )}
          <Panel>
            {devices.length === 0 ? (
              <Empty>
                A device appears here with its first lookup through Homeguard.
              </Empty>
            ) : (
              <table className="t cards devices" hidden={matches === 0}>
                <thead>
                  <tr>
                    <SortTh sort={sort} column="device" />
                    <SortTh sort={sort} column="last" />
                    <SortTh sort={sort} column="queries" className="num" />
                    <SortTh sort={sort} column="blocked" className="num" />
                    <SortTh sort={sort} column="behaviour" />
                  </tr>
                </thead>
                <tbody>
                  {sorted(devices, sort).map((device) => (
                    <DeviceRow
                      key={device.id}
                      device={device}
                      devices={devices}
                      found={found.get(device.id)}
                      busy={busy}
                      onMerge={(into) =>
                        change(async () => {
                          await mergeDevice(device.id, into);
                          // What both had open is one now.
                          announceIncidentsChanged();
                          announceSignalsChanged();
                        })
                      }
                      onDecline={() =>
                        change(() => declineSameDevice(device.id))
                      }
                      onMute={(hours) =>
                        void change(() => muteDevice(device.id, hours))
                      }
                      change={change}
                      onChanged={reload}
                      onRemove={() =>
                        change(async () => {
                          await deleteDevice(device.id);
                          // Its own are gone with it.
                          announceIncidentsChanged();
                          announceSignalsChanged();
                        })
                      }
                      profile={
                        choice && (
                          <ProfileChoice
                            device={device}
                            policies={policies}
                            at={data!.at}
                            busy={busy}
                            change={change}
                          />
                        )
                      }
                    />
                  ))}
                </tbody>
              </table>
            )}
            {devices.length > 0 && matches === 0 && (
              // The silent ones have a list of their own below.
              <Empty>No match among the devices that ask.</Empty>
            )}
          </Panel>
          <p className="note">
            A device is recognised by its MAC address where Homeguard can see
            the network&apos;s neighbour table, otherwise by its address. On its
            first {learningDays} active days Homeguard learns what is normal for
            it, and signals nothing unusual.
          </p>
        </div>
      )}
      {/* Without devices there is no field to clear the search in. */}
      <SilentDevices search={devices?.length ? search : ""} />
    </>
  );
}

/** Who is online but never asks, so nothing it does is seen. Nothing without one. */
function SilentDevices({ search }: { search: string }) {
  const { data, error, reload } = usePoll(getSilentDevices, 60_000);
  const match = matcher(search);
  const devices = data?.filter(({ mac, address, name, randomMac, vendor }) =>
    match([
      { text: deviceLabel(name, address) },
      { text: address },
      { text: mac, mac: true },
      { text: randomMac ? "Private address" : vendor },
    ]),
  );
  const action = useAction();
  if (error && !devices) return <ErrorBox>{errorMessage(error)}</ErrorBox>;
  if (!devices?.length) return null;

  async function expect(mac: string, expected: boolean) {
    await action.run(() => expectSilent(mac, expected));
    reload();
  }

  return (
    <Section
      title="Online but not asking"
      lead="In the network for a day or longer without a lookup through Homeguard."
    >
      <Panel>
        <ul className="rows">
          {devices.map((device) => {
            const { mac, address, name, askedAt, expected } = device;
            const label = deviceLabel(name, address);
            return (
              <li key={mac} className={expected ? "text-muted" : undefined}>
                <div className="min-w-0 flex-[1_1_220px]">
                  <span className="name">{label}</span>
                  <p className="name text-[13px] text-muted">
                    {[
                      device.randomMac ? "Private address" : device.vendor,
                      name && address,
                      mac,
                    ]
                      .filter(Boolean)
                      .join(" · ")}
                  </p>
                </div>
                <span
                  className="text-[13px] text-muted"
                  title={askedAt ? formatDateTime(askedAt) : undefined}
                >
                  {askedAt
                    ? `Last asked ${formatRelative(askedAt)}`
                    : "Never asked"}
                </span>
                <Button
                  variant="plain"
                  aria-label={
                    expected
                      ? `Not expected: ${label}`
                      : `That is expected: ${label}`
                  }
                  disabled={action.busy}
                  onClick={() => void expect(mac, !expected)}
                >
                  {expected ? "Not expected" : "That is expected"}
                </Button>
              </li>
            );
          })}
        </ul>
        <Problem of={action} />
      </Panel>
      <p className="note">
        Such a device uses another resolver or needs none, as many printers and
        switches do. Homeguard sees nothing of what it does. Once marked as
        expected, it no longer counts in the overview.
      </p>
    </Section>
  );
}

function Behaviour({
  device: { id, learning, openIncidents, openSignals },
}: {
  device: Device;
}) {
  // Ahead of the learning: some signals are raised during it too.
  if (openIncidents > 0 || openSignals > 0)
    return (
      <span className="flex flex-wrap gap-1.5">
        {openIncidents > 0 && (
          <Link to="/incidents">
            <Pill variant="bad" dot>
              {counted(openIncidents, "incident")}
            </Pill>
          </Link>
        )}
        {openSignals > 0 && (
          <Link to={`/signals?device=${id}`}>
            <Pill variant="warn" dot>
              {counted(openSignals, "signal")}
            </Pill>
          </Link>
        )}
      </span>
    );
  if (learning.state === "learning") {
    const day = Math.min(Math.max(learning.activeDays, 1), learningDays);
    return (
      <span className="flex items-center gap-2.5 text-[13px] whitespace-nowrap text-muted">
        <span className="ticks" aria-hidden="true">
          {Array.from({ length: learningDays }, (_, i) => (
            <i key={i} className={i < day ? "on" : undefined} />
          ))}
        </span>
        <span>
          Learning, day {day} of {learningDays}
        </span>
      </span>
    );
  }
  return <span className="text-[13px] text-muted">Watching</span>;
}

/** Shows a device's profile and changes it at once. */
function ProfileChoice({
  device,
  policies,
  at,
  busy,
  change,
}: {
  device: Device;
  policies: Policy[];
  /** Of the answer the device comes from. */
  at: number;
  busy: boolean;
  /** Resolves to whether it went through. */
  change: (send: () => Promise<void>) => Promise<boolean>;
}) {
  // As useSwitch: an answer asked for before the call was through still names
  // the old one.
  const [sent, setSent] = useState<{ policy: number; doneAt: number }>();

  async function choose(policy: number) {
    setSent({ policy, doneAt: Infinity });
    const done = await change(async () => {
      await setDevicePolicy(device.id, policy);
      // Only for the clock's time, ahead of the reload that follows.
      const { at: doneAt } = await stamped(Promise.resolve());
      setSent({ policy, doneAt });
    });
    if (!done) setSent(undefined);
  }

  return (
    <select
      className="field"
      aria-label={`Profile of ${labelOf(device)}`}
      disabled={busy}
      value={sent && at < sent.doneAt ? sent.policy : device.policy}
      onChange={(event) => void choose(Number(event.target.value))}
    >
      {policies.map(({ id, name }) => (
        <option key={id} value={id}>
          {name}
        </option>
      ))}
    </select>
  );
}

/** Which addresses of a held device are not held, "" for none. */
function exceptFor({ unenforced }: Device): string {
  if (!unenforced) return "";
  const named =
    unenforced.length > 2
      ? counted(unenforced.length, "of its address", "of its addresses")
      : unenforced.join(" and ");
  return `, but not for ${named}: the router does not know ${unenforced.length > 1 ? "their" : "its"} MAC address.`;
}

/** Holds a device to the domains it knows. */
function FreezeDevice({
  device,
  busy,
  change,
  listId,
  onList,
}: {
  device: Device;
  busy: boolean;
  /** Resolves to whether it went through. */
  change: (send: () => Promise<void>) => Promise<boolean>;
  /** Of the list of its domains, undefined while that is closed. */
  listId: string | undefined;
  onList: (open: boolean) => void;
}) {
  const group = useRef<HTMLDivElement>(null);
  const name = labelOf(device);

  async function send(call: (id: number) => Promise<void>): Promise<boolean> {
    const done = await change(() => call(device.id));
    // The button that had the focus goes.
    if (done) group.current?.focus();
    return done;
  }

  return (
    <div
      ref={group}
      role="group"
      aria-label={`Freeze: ${name}`}
      tabIndex={-1}
      className="flex flex-wrap items-center gap-x-2.5 gap-y-1 outline-none"
    >
      {device.frozenAt === undefined ? (
        device.freeze === "" ? (
          <Remove
            key="freeze"
            name={name}
            label="Freeze"
            question={`Freeze ${name}? The domains it has used so far and everything below them stay reachable, everything else is refused.`}
            busy={busy}
            onRemove={() => send(freezeDevice)}
          />
        ) : (
          <span className="text-muted">
            {device.freeze === "learning"
              ? `Possible after the ${learningDays} days of learning.`
              : "Not possible: its MAC address is not visible here."}
          </span>
        )
      ) : (
        <>
          <span className="min-w-0 wrap-anywhere">
            {device.freeze === "mac"
              ? "Frozen, not enforced here: its MAC address is not visible."
              : `Frozen since ${formatDay(device.frozenAt)}${exceptFor(device)}`}
          </span>
          <Button
            variant="plain"
            aria-expanded={listId !== undefined}
            aria-controls={listId}
            onClick={() => onList(listId === undefined)}
          >
            {counted(device.frozenDomains, "domain")}
          </Button>
          <Remove
            key="unfreeze"
            name={name}
            label="Unfreeze"
            question={`Unfreeze ${name}? Nothing is refused any more, and this list of its domains goes.`}
            busy={busy}
            onRemove={async () => {
              const done = await send(unfreezeDevice);
              // Frozen again, it starts closed.
              if (done) onList(false);
              return done;
            }}
          />
        </>
      )}
    </div>
  );
}

/** Has a device refused every name. */
function BanDevice({
  device,
  busy,
  change,
}: {
  device: Device;
  busy: boolean;
  /** Resolves to whether it went through. */
  change: (send: () => Promise<void>) => Promise<boolean>;
}) {
  const group = useRef<HTMLDivElement>(null);
  const name = labelOf(device);

  async function send(call: (id: number) => Promise<void>): Promise<boolean> {
    const done = await change(() => call(device.id));
    // The button that had the focus goes.
    if (done) group.current?.focus();
    return done;
  }

  return (
    <div
      ref={group}
      role="group"
      aria-label={`Ban: ${name}`}
      tabIndex={-1}
      className="flex flex-wrap items-center gap-x-2.5 gap-y-1 outline-none"
    >
      {device.bannedAt !== undefined ? (
        <>
          <span className="min-w-0 wrap-anywhere">
            {device.macVisible
              ? `Banned since ${formatDay(device.bannedAt)}${exceptFor(device)}`
              : "Banned, not enforced here: its MAC address is not visible."}
          </span>
          <Remove
            key="unban"
            name={name}
            label="Unban"
            question={`Unban ${name}? It can look up names again.`}
            busy={busy}
            onRemove={() => send(unbanDevice)}
          />
        </>
      ) : device.macVisible ? (
        <Remove
          key="ban"
          name={name}
          label="Ban"
          question={`Ban ${name}? Every DNS lookup is refused, also while blocking is paused. Connections that need no DNS go on.`}
          busy={busy}
          onRemove={() => send(banDevice)}
        />
      ) : (
        <span className="text-muted">
          Not possible: its MAC address is not visible here.
        </span>
      )}
    </div>
  );
}

/** What a frozen device may ask for, to add to and to take from. */
function FrozenDomains({
  id,
  onChanged,
}: {
  id: number;
  onChanged: () => void;
}) {
  const {
    data: domains,
    error,
    reload,
  } = usePoll((signal) => frozenDomains(id, signal), 60_000);
  const action = useAction();
  const [search, setSearch] = useState("");
  const match = matcher(search);
  const matching = domains?.filter(({ domain }) => match([{ text: domain }]));
  const [added, setAdded] = useState("");
  useUnsaved(added.trim() !== "", "Domain to allow");

  async function change(send: () => Promise<void>): Promise<boolean> {
    const done = await action.run(send);
    reload();
    onChanged();
    return done;
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    const domain = added.trim();
    if (domain && (await change(() => allowFrozen(id, domain)))) setAdded("");
  }

  return (
    <>
      {error && <ErrorBox>{errorMessage(error)}</ErrorBox>}
      {!domains && !error && (
        <p className="text-[13px] text-muted">Loading …</p>
      )}
      {domains?.length === 0 && (
        <p className="text-[13px] text-muted">
          None: everything it asks for is refused.
        </p>
      )}
      {domains && (domains.length > fewDomains || search) && (
        <SearchField
          label="Search domains"
          className="mb-3 w-full max-w-md"
          value={search}
          onChange={setSearch}
        />
      )}
      {domains && domains.length > 0 && matching?.length === 0 && (
        <p className="text-[13px] text-muted">No domain matches.</p>
      )}
      {matching && matching.length > 0 && (
        <ul
          aria-label="Domains it may ask for"
          className="grid max-h-64 grid-cols-[repeat(auto-fill,minmax(210px,1fr))] gap-x-5 gap-y-1 overflow-y-auto"
        >
          {matching.map(({ domain }) => (
            <FrozenDomainItem
              key={domain}
              domain={domain}
              busy={action.busy}
              onRemove={() => change(() => removeFrozen(id, domain))}
            />
          ))}
        </ul>
      )}
      <form
        noValidate
        className="form mt-3 max-w-md"
        onSubmit={(event) => void submit(event)}
      >
        <TextField
          label="Domain to allow"
          placeholder="example.com"
          value={added}
          onChange={setAdded}
        />
        <Button type="submit" variant="primary" disabled={action.busy}>
          Add
        </Button>
        <Problem of={action} />
      </form>
    </>
  );
}

/** A domain and its ×, then the question on a line of its own. As Remove, which has no room for its word here. */
function FrozenDomainItem({
  domain,
  busy,
  onRemove,
}: {
  domain: string;
  busy: boolean;
  /** Resolves to whether it is gone. */
  onRemove: () => Promise<boolean>;
}) {
  const [step, setStep] = useState<"idle" | "asking" | "declined" | "gone">(
    "idle",
  );
  const disabled = busy || step === "gone";
  if (step === "idle" || step === "declined")
    return (
      <li className="flex min-w-0 items-center gap-1">
        <span className="mono min-w-0 break-all">{domain}</span>
        <Button
          variant="plain"
          className="flex-none border-transparent px-1.5 py-0"
          aria-label={`Remove ${domain}`}
          // The button that had the focus is gone.
          autoFocus={step === "declined"}
          disabled={disabled}
          onClick={() => setStep("asking")}
        >
          ×
        </Button>
      </li>
    );
  return (
    <li className="col-span-full flex flex-wrap items-center gap-2 py-1">
      <span className="mono break-all">{domain}</span>
      <span className="text-[13px] text-ink-dim">
        Remove this domain? It is refused from then on, with everything below
        it.
      </span>
      <Button
        variant="plain"
        disabled={disabled}
        onClick={async () => {
          if (await onRemove()) setStep("gone");
        }}
      >
        Yes
      </Button>
      <Button
        variant="plain"
        autoFocus
        disabled={disabled}
        onClick={() => setStep("declined")}
      >
        No
      </Button>
    </li>
  );
}

function RenameDevice({
  device,
  onDone,
}: {
  device: Device;
  onDone: (changed: boolean) => void;
}) {
  const action = useAction();
  // Polling can bring another one while this is open.
  const [opened] = useState(device.name);
  const [name, setName] = useState(opened);
  const next = name.trim();
  // Also: a name that was looked up must not become a fixed one unasked.
  const dirty = next !== opened;

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (await action.run(() => renameDevice(device.id, next))) onDone(true);
  }

  return (
    <form
      noValidate
      className="form mt-2"
      onSubmit={(event) => void submit(event)}
    >
      <TextField
        label="New name, empty for the automatic one"
        autoFocus
        value={name}
        onChange={setName}
      />
      <SaveOrCancel
        name={`Rename ${labelOf(device)}`}
        busy={action.busy}
        dirty={dirty}
        onCancel={() => onDone(false)}
      />
      {device.nameOwner && (
        <small className="basis-full">
          {device.autoName
            ? `The automatic name is ${device.autoName}.`
            : "Homeguard looks the automatic name up within about 2 minutes, if the network knows one."}
        </small>
      )}
      <Problem of={action} />
    </form>
  );
}

/** What of a device a merge drops or hands on. */
interface Held {
  frozen: boolean;
  banned: boolean;
  /** Not known of a merge target. */
  muted?: boolean;
  /** The router does not know its MAC address: a ban and a freeze go by that. */
  noMAC?: boolean;
}

const heldOf = (device: Device | undefined): Held => ({
  frozen: device?.frozenAt !== undefined,
  banned: device?.bannedAt !== undefined,
  muted: device && isMuted(device),
  noMAC: device?.mac === "",
});

/** What a merge makes of banned, frozen and muted devices, "" for nothing. The ban and freeze of the one that stays count. */
function heldOutcome(
  name: string,
  held: Held,
  otherName: string,
  other: Held,
): string {
  const reach = held.noMAC
    ? `but that does not reach ${name}: the router does not know its MAC address.`
    : `which then counts for ${name} too.`;
  return [
    banOutcome(name, held.banned, otherName, other.banned, reach),
    frozenOutcome(name, held.frozen, otherName, other.frozen, reach),
    (held.muted || other.muted) && "Both are muted then.",
  ]
    .filter(Boolean)
    .join(" ");
}

/** "" when neither is banned. */
function banOutcome(
  name: string,
  banned: boolean,
  otherName: string,
  otherBanned: boolean,
  reach: string,
): string {
  if (banned && !otherBanned)
    return `${otherName} is not banned and stays so; the ban of ${name} ends.`;
  return otherBanned ? `${otherName} stays banned, ${reach}` : "";
}

/** "" when neither is frozen. */
function frozenOutcome(
  name: string,
  frozen: boolean,
  otherName: string,
  otherFrozen: boolean,
  reach: string,
): string {
  if (frozen && otherFrozen)
    return `${otherName} keeps its own frozen profile; ${name}'s is dropped.`;
  if (frozen)
    return `${otherName} is not frozen and stays so; ${name}'s frozen profile is dropped.`;
  return otherFrozen
    ? `${otherName} keeps its own frozen profile, ${reach}`
    : "";
}

/** Picks the device this one is, then asks before merging. */
function MergeDevice({
  device,
  devices,
  busy,
  onMerge,
  onCancel,
}: {
  device: Device;
  /** All of the list, this one too. */
  devices: Device[];
  busy: boolean;
  /** Resolves to whether it went through. */
  onMerge: (into: number) => Promise<boolean>;
  onCancel: () => void;
}) {
  // Not the list: a phone that comes back belongs to one the list leaves out.
  const { data: targets, error } = usePoll(getMergeTargets, 60_000);
  const [into, setInto] = useState<number>();
  const [merged, setMerged] = useState(false);
  const others = targets?.filter(({ id }) => id !== device.id) ?? [];
  // Undefined again when the chosen one is gone meanwhile.
  const other = others.find(({ id }) => id === into);
  const label = (each: MergeTarget) => deviceLabel(each.name, each.address);
  const name = labelOf(device);
  const otherName = other && label(other);
  const disabled = busy || merged;
  const held = other && heldOutcome(name, heldOf(device), label(other), other);

  /** What becomes of the other one's name: the owner's wins over one that was looked up. */
  function outcome(id: number): string {
    if (!device.nameOwner) return `${otherName} keeps its name and profile.`;
    const listed = devices.find((each) => each.id === id);
    if (!listed)
      return `${otherName} keeps its profile, and its name if you gave it one. Otherwise it takes the name ${device.name}.`;
    return listed.nameOwner
      ? `${otherName} keeps its name and profile.`
      : `${otherName} keeps its profile and takes the name ${device.name}.`;
  }

  return (
    <div className="mt-2 flex flex-wrap items-center gap-2">
      {error && (
        <div className="basis-full">
          <ErrorBox>{errorMessage(error)}</ErrorBox>
        </div>
      )}
      {!targets && !error && (
        <p className="basis-full text-[13px] text-muted">Loading …</p>
      )}
      {targets && others.length === 0 && (
        <p className="basis-full text-[13px] text-muted">
          There is no other device.
        </p>
      )}
      {others.length > 0 && (
        <select
          className="field w-full"
          aria-label={`${name} is the same device as`}
          autoFocus
          disabled={disabled}
          value={other?.id ?? ""}
          onChange={(event) => setInto(Number(event.target.value))}
        >
          <option value="" disabled>
            Choose a device
          </option>
          {others.map((each) => (
            <option key={each.id} value={each.id}>
              {label(each)},{" "}
              {wasSeen(each.lastSeen)
                ? `last seen ${formatRelative(each.lastSeen)}`
                : "not seen yet"}
            </option>
          ))}
        </select>
      )}
      {other && (
        <>
          <span className="basis-full text-[13px] text-ink-dim">
            Merge {name} into {otherName}? {outcome(other.id)}{" "}
            {held && `${held} `}This cannot be undone.
          </span>
          <Button
            variant="plain"
            aria-label={`Merge ${name} into ${otherName}`}
            disabled={disabled}
            onClick={async () => {
              if (await onMerge(other.id)) setMerged(true);
            }}
          >
            Merge
          </Button>
        </>
      )}
      <Button variant="plain" disabled={disabled} onClick={onCancel}>
        Cancel
      </Button>
    </div>
  );
}

/** One restored from a backup has 1970 until it is seen. */
const wasSeen = (iso: string) => new Date(iso).getTime() > 0;

/** The latest few; IPv6 privacy addresses add up to dozens. */
function Addresses({ name, addresses }: { name: string; addresses: string[] }) {
  const [open, setOpen] = useState(false);
  const more = addresses.length - maxAddresses;
  return (
    <>
      {(open ? addresses : addresses.slice(0, maxAddresses)).map((address) => (
        <Link
          key={address}
          to={queriesPath({ client: address })}
          className="mono name block w-fit"
          title={`Queries from ${address}`}
        >
          {address}
        </Link>
      ))}
      {more > 0 && (
        <Button
          variant="plain"
          aria-label={`+${more} more addresses: ${name}`}
          aria-expanded={open}
          onClick={() => setOpen(!open)}
        >
          +{more} more
        </Button>
      )}
    </>
  );
}

/** The MACs a device had before its latest one. */
function EarlierMACs({ name, macs }: { name: string; macs: DeviceMAC[] }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button
        variant="plain"
        className="mt-1"
        aria-label={`+${macs.length} earlier: ${name}`}
        aria-expanded={open}
        onClick={() => setOpen(!open)}
      >
        +{macs.length} earlier
      </Button>
      {open && (
        <ul className="mt-1">
          {macs.map(({ mac, lastSeen }) => (
            <li key={mac} className="mt-1">
              <span className="mono whitespace-nowrap">{mac}</span>
              <small>
                {wasSeen(lastSeen)
                  ? `last seen ${formatDay(lastSeen)}`
                  : "not seen yet"}
              </small>
            </li>
          ))}
        </ul>
      )}
    </>
  );
}

/** What the row says of a device; a click on it unfolds the rest. */
function DeviceRow({ found, ...props }: DetailsProps & { found: Found }) {
  const { device, devices } = props;
  const [open, setOpen] = useState(false);
  const detailId = useId();
  const name = labelOf(device);
  const title = titleOf(device);
  const address = device.addresses[0];
  const { sameAs } = device;
  const about = [
    device.autoName !== name && device.autoName,
    device.randomMac ? "Private address" : device.vendor,
    // Without a name the title says it.
    device.name && guessOf(device),
    address !== title && address,
    sameAs && `looks like ${sameLabel(sameAs, devices)}`,
    ...(found?.unseen ?? []),
  ]
    .filter(Boolean)
    .join(", ");

  function onRowClick(event: MouseEvent<HTMLTableRowElement>) {
    if ((event.target as Element).closest("a, button")) return;
    // Marking an address to copy it is not a click.
    if (window.getSelection()?.isCollapsed === false) return;
    setOpen(!open);
  }

  return (
    <>
      {/* The button in it does the same for the keyboard. Hidden, not gone,
          when the search leaves it out: what is typed below it stays. */}
      <tr
        className={open ? "device open" : "device"}
        hidden={!found}
        onClick={onRowClick}
      >
        <td>
          <button
            type="button"
            className="unfold"
            aria-expanded={open}
            aria-controls={open ? detailId : undefined}
            onClick={() => setOpen(!open)}
          >
            <span className="min-w-0 grow">
              <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <span
                  className={`max-w-full truncate ${device.name ? "font-medium" : "text-muted"}`}
                  title={title}
                >
                  {title}
                </span>{" "}
                {/* The spaces part the words when the button is read out. */}
                {statesOf(device).map(({ label, warn }) => (
                  <Fragment key={label}>
                    <Pill variant={warn ? "warn" : undefined}>
                      {label}
                    </Pill>{" "}
                  </Fragment>
                ))}
              </span>{" "}
              {about && <small>{about}</small>}
            </span>
          </button>
        </td>
        <td
          className="last whitespace-nowrap"
          title={
            wasSeen(device.lastSeen)
              ? formatDateTime(device.lastSeen)
              : undefined
          }
        >
          {wasSeen(device.lastSeen)
            ? formatRelative(device.lastSeen)
            : "not seen yet"}
        </td>
        <td
          className="num"
          data-unit={device.queries === 1 ? "query," : "queries,"}
        >
          {/* By device, not by address: it has several, and they change hands. */}
          <Link
            to={queriesPath({ device: device.id })}
            title={`Queries of ${name}`}
          >
            {formatInteger(device.queries)}
          </Link>
        </td>
        <td className="num" data-unit="blocked,">
          {formatPercent(device.blocked, device.queries)}
        </td>
        <td>
          <Behaviour device={device} />
        </td>
      </tr>
      {open && (
        <tr id={detailId} className="detail" hidden={!found}>
          <td colSpan={5}>
            <DeviceDetails {...props} />
          </td>
        </tr>
      )}
    </>
  );
}

const isMuted = ({ mutedUntil }: Device) =>
  mutedUntil !== null && new Date(mutedUntil) > new Date();

/** The other one's name, or its address when the list has it. */
const sameLabel = (
  { id, name }: NonNullable<Device["sameAs"]>,
  devices: Device[],
) => deviceLabel(name, devices.find((each) => each.id === id)?.addresses[0]);

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <dt>{label}</dt>
      <dd className="min-w-0">{children}</dd>
    </div>
  );
}

interface DetailsProps {
  device: Device;
  /** All of the list, this one too. */
  devices: Device[];
  busy: boolean;
  /** Both resolve to whether it went through. */
  onMerge: (into: number) => Promise<boolean>;
  onDecline: () => Promise<boolean>;
  onMute: (hours: number) => void;
  /** Resolves to whether it went through. */
  change: (send: () => Promise<void>) => Promise<boolean>;
  /** Without change: its name or its frozen domains. */
  onChanged: () => void;
  /** Resolves to whether it is gone. */
  onRemove: () => Promise<boolean>;
  /** Chooses its profile; nothing when there is only one. */
  profile: ReactNode;
}

function DeviceDetails({
  device,
  devices,
  busy,
  onMerge,
  onDecline,
  onMute,
  change,
  onChanged,
  onRemove,
  profile,
}: DetailsProps) {
  const [listing, setListing] = useState(false);
  const domainsId = useId();
  const showsDomains = listing && device.frozenAt !== undefined;
  const [renaming, setRenaming] = useState(false);
  const renameButton = useRef<HTMLButtonElement>(null);
  const [merging, setMerging] = useState(false);
  const mergeButton = useRef<HTMLButtonElement>(null);
  const identifying = useAction();
  const [identified, setIdentified] = useState<Identified>();
  const earlierLook = usePoll(
    (signal) => getIdentified(device.id, signal),
    60_000,
  );
  const name = labelOf(device);
  const { sameAs } = device;
  // Undefined when it is one the list leaves out.
  const same = devices.find(({ id }) => id === sameAs?.id);
  const sameName = sameAs && sameLabel(sameAs, devices);
  const [latest, ...earlier] = device.macs;
  const muted = isMuted(device);
  return (
    <>
      {sameAs && sameName && (
        <SameDevice
          key={sameAs.id}
          name={name}
          other={sameName}
          sameAs={sameAs}
          held={heldOutcome(name, heldOf(device), sameName, heldOf(same))}
          busy={busy}
          onMerge={() => onMerge(sameAs.id)}
          onDecline={async () => {
            const done = await onDecline();
            // The button that had the focus goes.
            if (done) renameButton.current?.focus();
            return done;
          }}
        />
      )}
      <div className="facts">
        <dl>
          <Fact label="Addresses">
            <Addresses name={name} addresses={device.addresses} />
          </Fact>
          <Fact label="MAC address">
            {device.mac ? (
              // The log holds no MAC, but the device is its MACs.
              <Link
                to={queriesPath({ device: device.id })}
                className="mono"
                title={`Queries of ${name}`}
              >
                {device.mac}
              </Link>
            ) : (
              <span className="text-muted">not visible</span>
            )}
            {latest?.joined === "name" && (
              <small>
                Recognised by its name on {formatDay(latest.firstSeen)}
              </small>
            )}
            {earlier.length > 0 && <EarlierMACs name={name} macs={earlier} />}
          </Fact>
          <Fact label="First seen">
            {wasSeen(device.firstSeen)
              ? formatDateTime(device.firstSeen)
              : "not seen yet"}
          </Fact>
        </dl>
        <dl>
          {profile && <Fact label="Profile">{profile}</Fact>}
          <Fact label="Notifications">
            <span className="mr-2.5">
              {muted
                ? `Muted until ${formatDateTime(device.mutedUntil!)}`
                : "On"}
            </span>
            <Button
              variant="plain"
              disabled={busy}
              aria-label={`${muted ? "Unmute" : "Mute 24 h"}: ${name}`}
              onClick={() => onMute(muted ? 0 : 24)}
            >
              {muted ? "Unmute" : "Mute 24 h"}
            </Button>
          </Fact>
          <Fact label="Freeze">
            <FreezeDevice
              device={device}
              busy={busy}
              change={change}
              listId={showsDomains ? domainsId : undefined}
              onList={setListing}
            />
          </Fact>
          <Fact label="Ban">
            <BanDevice device={device} busy={busy} change={change} />
          </Fact>
        </dl>
      </div>
      {showsDomains && (
        <div id={domainsId} className="mt-4">
          <FrozenDomains id={device.id} onChanged={onChanged} />
        </div>
      )}
      <div className="device-actions">
        <Button
          ref={renameButton}
          variant="plain"
          className="link"
          aria-label={`Rename ${name}`}
          aria-expanded={renaming}
          onClick={() => setRenaming(!renaming)}
        >
          Rename
        </Button>
        <Button
          ref={mergeButton}
          variant="plain"
          className="link"
          aria-label={`Same device as…: ${name}`}
          aria-expanded={merging}
          onClick={() => setMerging(!merging)}
        >
          Same device as…
        </Button>
        <Button
          variant="plain"
          className="link"
          aria-label={`Identify ${name}`}
          disabled={identifying.busy}
          onClick={() =>
            void identifying.run(async () => {
              setIdentified(await identifyDevice(device.id));
              onChanged(); // the guess in the row
            })
          }
        >
          {identifying.busy ? "Asking the device …" : "Identify"}
        </Button>
        <Remove
          name={name}
          className="link ml-auto"
          question="Remove this device? Its incidents, signals, profile and what was learned about it go, the query log stays. If it asks again, it is a new device in the default profile."
          busy={busy}
          onRemove={onRemove}
        />
      </div>
      <div className="max-w-xl">
        {merging && (
          <MergeDevice
            device={device}
            devices={devices}
            busy={busy}
            onMerge={onMerge}
            onCancel={() => {
              setMerging(false);
              // The button that had the focus is gone.
              mergeButton.current?.focus();
            }}
          />
        )}
        {renaming && (
          <RenameDevice
            device={device}
            onDone={(changed) => {
              setRenaming(false);
              // The field that had the focus is gone.
              renameButton.current?.focus();
              if (changed) onChanged();
            }}
          />
        )}
      </div>
      <Problem of={identifying} />
      {/* Always there: only then a screen reader says what comes into it. */}
      <div role="status">
        {identified && !identifying.busy && !identifying.problem && (
          <IdentifiedAs found={identified} />
        )}
      </div>
      {!identified && earlierLook.data?.askedAt && (
        <IdentifiedAs found={earlierLook.data} />
      )}
    </>
  );
}

const claimLabels: Record<Identified["claims"][number]["source"], string> = {
  bonjour: "Bonjour",
  upnp: "UPnP",
  netbios: "NetBIOS",
  web: "Web page",
  certificate: "Certificate",
  banner: "Greeting",
  device: "Device page",
  ipp: "Printer service",
  rtsp: "Camera stream",
  smb: "File sharing",
  snmp: "SNMP",
  wsd: "WS-Discovery",
  coap: "CoAP",
  tplink: "TP-Link",
};

const guessSources: Record<Guess["source"], string> = {
  ...claimLabels,
  dhcp: "its request for an address",
  name: "its name in the network",
  ports: "what it offers",
  lookup: "what it looked up",
  model: "the language model",
};

/** How asking the device went; "" when it said something. */
function silence({ asked, answered, claims, services, ports }: Identified) {
  // Of an earlier look only what was found is known, not why nothing was.
  if (!asked) return answered ? "" : "It has not answered so far.";
  if (asked.length === 0)
    return "Not reachable from here: it has no recent address in a network that Homeguard is in, so it was not asked.";
  if (!answered)
    return "No answer. It may be asleep, gone, or refuse to be asked. Try again while it is in use.";
  if (claims.length + services.length + ports.length === 0)
    return "It is there, but does not say what it is.";
  return "";
}

/** What a click on Identify found, or a look before. */
function IdentifiedAs({ found }: { found: Identified }) {
  const { claims, services, ports, mac, vendor, hints, domains, dhcp, guess } =
    found;
  const silent = silence(found);
  const said = [dhcp?.hostname, dhcp?.vendorClass].filter(Boolean).join(", ");
  // The model only ever chose the kind, the label is from elsewhere.
  const probably = [guess?.label, deviceKindLabel(guess?.kind ?? "")]
    .filter(Boolean)
    .join(", ");
  return (
    <div className="mt-4">
      {silent && <p className="mb-2">{silent}</p>}
      <div className="facts">
        <dl>
          {guess && probably && (
            <Fact label="Best guess">
              {probably.charAt(0).toUpperCase() + probably.slice(1)}
              <small>Going by {guessSources[guess.source]}</small>
            </Fact>
          )}
          {claims.map(({ source, name, maker, model }) => (
            <Fact
              key={[source, name, maker, model].join("\n")}
              label={claimLabels[source]}
            >
              {[name, maker, model].filter(Boolean).join(", ")}
            </Fact>
          ))}
          {mac && (
            <Fact label="Reported MAC">
              <span className="mono">{mac}</span>
              {vendor && <small>{vendor}</small>}
            </Fact>
          )}
          {hints.length > 0 && (
            <Fact label="Looks like">
              {[...new Set(hints.map(({ hint }) => hint))].join(", ")}
              <small>It asked for {hints.map((h) => h.name).join(", ")}</small>
            </Fact>
          )}
          {domains.length > 0 && (
            <Fact label="Asks most for">{domains.join(", ")}</Fact>
          )}
        </dl>
        <dl>
          {ports.length > 0 && (
            <Fact label="Open ports">
              {ports
                .map(({ port, service }) => `${port} (${service})`)
                .join(", ")}
            </Fact>
          )}
          {services.length > 0 && (
            <Fact label="Services">{services.join(", ")}</Fact>
          )}
          {said && <Fact label="DHCP">{said}</Fact>}
          {found.askedAt && (
            <Fact label="Last looked at">
              <span title={formatDateTime(found.askedAt)}>
                {formatRelative(found.askedAt)}
              </span>
            </Fact>
          )}
        </dl>
      </div>
      {claims.length > 0 && (
        <p className="note">
          Names and models are what the device says of itself. Homeguard only
          shows them: use Rename for a name that stays.
        </p>
      )}
    </div>
  );
}
