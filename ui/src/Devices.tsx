import { type FormEvent, type ReactNode, useId, useRef, useState } from "react";

import {
  allowFrozen,
  declineSameDevice,
  deleteDevice,
  type Device,
  type DeviceMAC,
  errorMessage,
  freezeDevice,
  frozenDomains,
  getDevices,
  getMergeTargets,
  getPolicies,
  mergeDevice,
  type MergeTarget,
  muteDevice,
  type Policy,
  removeFrozen,
  renameDevice,
  setDevicePolicy,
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
import { SaveOrCancel } from "./Lists";
import { Link } from "./router";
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
  stamped,
  TextField,
  useAction,
  usePoll,
} from "./ui";

const maxAddresses = 3;
const learningDays = 7;

export function Devices() {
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
  return (
    <>
      {shown && <ErrorBox>{shown}</ErrorBox>}
      <PageHead
        title="Devices"
        lead={
          devices &&
          (devices.length === 0
            ? "No devices asked in the last 7 days."
            : `${counted(devices.length, "device")}: those that asked in the last 7 days, those with a name or profile of yours, and frozen ones.`)
        }
        sub={!devices && !error && "Loading …"}
      />
      {devices && (
        <div className="mt-7">
          <Panel>
            {devices.length === 0 ? (
              <Empty>
                A device appears here with its first lookup through Homeguard.
              </Empty>
            ) : (
              <div className="@container table-scroll">
                <table className="t cards devices min-[820px]:min-w-[1240px]">
                  <thead>
                    <tr>
                      <th>Device</th>
                      <th>Addresses</th>
                      <th>MAC address</th>
                      <th>First seen</th>
                      <th>Last lookup</th>
                      <th className="num">Queries</th>
                      <th className="num">Share blocked</th>
                      <th>Behaviour</th>
                      <th>Open incidents</th>
                      <th>Notifications</th>
                    </tr>
                  </thead>
                  <tbody>
                    {devices.map((device) => (
                      <DeviceRow
                        key={device.id}
                        device={device}
                        devices={devices}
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
                      >
                        {choice && (
                          <ProfileChoice
                            device={device}
                            policies={policies}
                            at={data!.at}
                            busy={busy}
                            change={change}
                          />
                        )}
                      </DeviceRow>
                    ))}
                  </tbody>
                </table>
              </div>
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
    </>
  );
}

function Behaviour({
  device: { id, learning, openSignals },
}: {
  device: Device;
}) {
  if (learning.state === "learning") {
    const day = Math.min(Math.max(learning.activeDays, 1), learningDays);
    return (
      <span className="text-muted">
        learning, day {day} of {learningDays}
      </span>
    );
  }
  if (openSignals > 0)
    return (
      <Link to={`/signals?device=${id}`}>
        <Pill variant="warn" dot>
          {counted(openSignals, "signal")}
        </Pill>
      </Link>
    );
  return <span className="text-muted">watching</span>;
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
    <label className="mt-2 flex items-center gap-2 text-[13px] text-muted">
      Profile
      <select
        className="field w-[112px]"
        aria-label={`Profile of ${deviceLabel(device.name, device.addresses[0])}`}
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
    </label>
  );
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
  const name = deviceLabel(device.name, device.addresses[0]);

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
      // As narrow as what is above it, or other columns are cut off.
      className="mt-2 flex flex-wrap items-center gap-2 outline-none min-[820px]:max-w-[164px]"
    >
      {device.frozenAt === undefined ? (
        <>
          <Remove
            key="freeze"
            name={name}
            label="Freeze"
            question={`Freeze ${name}? The domains it has used so far and everything below them stay reachable, everything else is refused.`}
            busy={busy || device.freeze !== ""}
            onRemove={() => send(freezeDevice)}
          />
          {device.freeze !== "" && (
            <span className="text-[13px] text-muted">
              {device.freeze === "learning"
                ? "Still learning."
                : "Its MAC address is not visible here."}
            </span>
          )}
        </>
      ) : (
        <>
          <span className="basis-full text-[13px] text-ink-dim">
            {device.freeze === "mac"
              ? "Frozen, not enforced here: its MAC address is not visible."
              : `Frozen since ${formatDay(device.frozenAt)}`}
          </span>
          {/* Into the cell's padding: with hundreds of domains both buttons
              still fit side by side. */}
          <div className="flex grow basis-full flex-wrap items-center gap-2 min-[820px]:-mr-3">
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
          </div>
        </>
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
  const [added, setAdded] = useState("");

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
      {domains && domains.length > 0 && (
        <ul
          aria-label="Domains it may ask for"
          className="grid max-h-64 grid-cols-[repeat(auto-fill,minmax(210px,1fr))] gap-x-5 gap-y-1 overflow-y-auto"
        >
          {domains.map(({ domain }) => (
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
  const [name, setName] = useState(device.name);

  async function submit(event: FormEvent) {
    event.preventDefault();
    const next = name.trim();
    // A name that was looked up must not become a fixed one unasked.
    if (next === device.name) return onDone(false);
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
      <SaveOrCancel busy={action.busy} onCancel={() => onDone(false)} />
      {device.nameOwner && (
        <small className="basis-full">
          Homeguard looks the automatic name up within about 2 minutes, if the
          network knows one.
        </small>
      )}
      <Problem of={action} />
    </form>
  );
}

type Named = Pick<MergeTarget, "id" | "name" | "address">;

/** As the list names it, with its address when another one has that name. */
function distinctLabel(device: Named, devices: Named[]): string {
  const label = ({ name, address }: Named) => deviceLabel(name, address);
  const own = label(device);
  return device.address &&
    devices.some((other) => other.id !== device.id && label(other) === own)
    ? `${own} (${device.address})`
    : own;
}

/** What a merge makes of a frozen device: the state of the one that stays counts, "" when neither is frozen. */
function frozenOutcome(
  name: string,
  frozen: boolean,
  otherName: string,
  otherFrozen: boolean,
): string {
  if (frozen && otherFrozen)
    return `${otherName} keeps its own frozen profile; ${name}'s is dropped.`;
  if (frozen)
    return `${otherName} is not frozen and stays so; ${name}'s frozen profile is dropped.`;
  if (otherFrozen)
    return `${otherName} keeps its own frozen profile, which then counts for ${name} too.`;
  return "";
}

/** Asks whether the device is one that was there before. */
function SameDevice({
  name,
  other,
  lastSeen,
  frozen,
  busy,
  onMerge,
  onDecline,
}: {
  name: string;
  other: string;
  lastSeen: string;
  /** What a merge makes of a frozen one, "" for nothing. */
  frozen: string;
  busy: boolean;
  /** Both resolve to whether it went through. */
  onMerge: () => Promise<boolean>;
  onDecline: () => Promise<boolean>;
}) {
  // Until the list without it is there.
  const [answered, setAnswered] = useState(false);
  const disabled = busy || answered;
  const answer = async (send: () => Promise<boolean>) => {
    if (await send()) setAnswered(true);
  };
  return (
    <div className="mt-2 flex flex-wrap items-center gap-2">
      <span className="basis-full text-[13px] text-ink-dim">
        Looks like {other}, last seen {formatRelative(lastSeen)}. Same device?
        {frozen && ` If merged: ${frozen}`}
      </span>
      <Button
        variant="plain"
        aria-label={`Merge ${name} into ${other}`}
        disabled={disabled}
        onClick={() => void answer(onMerge)}
      >
        Merge
      </Button>
      <Button
        variant="plain"
        aria-label={`Different device: ${name} is not ${other}`}
        disabled={disabled}
        onClick={() => void answer(onDecline)}
      >
        Different device
      </Button>
    </div>
  );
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
  const label = (each: Named) => distinctLabel(each, targets ?? []);
  const name = label({ ...device, address: device.addresses[0] ?? "" });
  const otherName = other && label(other);
  const disabled = busy || merged;
  const frozen =
    other &&
    frozenOutcome(
      name,
      device.frozenAt !== undefined,
      label(other),
      other.frozen,
    );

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
            {frozen && `${frozen} `}This cannot be undone.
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

function DeviceRow({
  device,
  devices,
  busy,
  onMerge,
  onDecline,
  onMute,
  change,
  onChanged,
  onRemove,
  children,
}: {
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
  /** Below the buttons under the name. */
  children?: ReactNode;
}) {
  const [listing, setListing] = useState(false);
  const detailId = useId();
  const showsDomains = listing && device.frozenAt !== undefined;
  const [renaming, setRenaming] = useState(false);
  const renameButton = useRef<HTMLButtonElement>(null);
  const [merging, setMerging] = useState(false);
  const mergeButton = useRef<HTMLButtonElement>(null);
  const name = deviceLabel(device.name, device.addresses[0]);
  const { sameAs } = device;
  // Undefined when it is one the list leaves out.
  const same = devices.find(({ id }) => id === sameAs?.id);
  const sameName = sameAs && deviceLabel(sameAs.name, same?.addresses[0]);
  const [latest, ...earlier] = device.macs;
  const more = device.addresses.slice(maxAddresses);
  const maker = [
    device.randomMac ? "Private address" : device.vendor,
    deviceKindLabel(device.kind),
  ]
    .filter(Boolean)
    .join(", ");
  const muted =
    // eslint-disable-next-line react-hooks/purity -- each render asks the clock, so a mute that ran out shows as over
    device.mutedUntil !== null && new Date(device.mutedUntil) > new Date();
  return (
    <>
      {/* data-label: the column's title, for a card, which has no head. */}
      <tr>
        <td
          className={`wrap-break-word [grid-area:device] ${device.name ? "" : "text-muted"}`}
        >
          {name}
          {/* The question and the form must not take the width from the other
            columns. */}
          <div className="mt-1 min-[820px]:max-w-[164px]">
            <div className="flex flex-wrap items-center gap-2">
              <Button
                ref={renameButton}
                variant="plain"
                aria-label={`Rename ${name}`}
                aria-expanded={renaming}
                onClick={() => setRenaming(!renaming)}
              >
                Rename
              </Button>
              <Remove
                name={name}
                question="Remove this device? Its incidents, signals, profile and what was learned about it go, the query log stays. If it asks again, it is a new device in the default profile."
                busy={busy}
                onRemove={onRemove}
              />
              <Button
                ref={mergeButton}
                variant="plain"
                aria-label={`Same device as…: ${name}`}
                aria-expanded={merging}
                onClick={() => setMerging(!merging)}
              >
                Same device as…
              </Button>
            </div>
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
            {sameAs && sameName && (
              <SameDevice
                key={sameAs.id}
                name={name}
                other={sameName}
                lastSeen={sameAs.lastSeen}
                frozen={frozenOutcome(
                  name,
                  device.frozenAt !== undefined,
                  sameName,
                  same?.frozenAt !== undefined,
                )}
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
            {children}
          </div>
          <FreezeDevice
            device={device}
            busy={busy}
            change={change}
            listId={showsDomains ? detailId : undefined}
            onList={setListing}
          />
        </td>
        <td className="[grid-area:addresses]" data-label="Addresses">
          {device.addresses.slice(0, maxAddresses).map((address) => (
            <span key={address} className="mono block leading-[21px]">
              {address}
            </span>
          ))}
          {more.length > 0 && (
            <small title={more.join(", ")}>+{more.length} more</small>
          )}
        </td>
        <td className="[grid-area:mac]" data-label="MAC address">
          {device.mac ? (
            <span className="mono whitespace-nowrap">{device.mac}</span>
          ) : (
            <span className="text-muted">not visible</span>
          )}
          {/* A long name must not take the width from the other columns. */}
          {maker && <small className="max-w-[180px]">{maker}</small>}
          {latest?.joined === "name" && (
            <small className="max-w-[180px]">
              Recognised by its name on {formatDay(latest.firstSeen)}
            </small>
          )}
          {earlier.length > 0 && <EarlierMACs name={name} macs={earlier} />}
        </td>
        <td
          className="whitespace-nowrap [grid-area:first]"
          data-label="First seen"
        >
          {wasSeen(device.firstSeen)
            ? formatDateTime(device.firstSeen)
            : "not seen yet"}
        </td>
        <td
          className="whitespace-nowrap [grid-area:last]"
          data-label="Last lookup"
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
        <td className="num [grid-area:queries]" data-label="Queries">
          {formatInteger(device.queries)}
        </td>
        <td className="num [grid-area:blocked]" data-label="Share blocked">
          {formatPercent(device.blocked, device.queries)}
        </td>
        <td className="whitespace-nowrap [grid-area:behaviour]">
          <Behaviour device={device} />
        </td>
        <td className="[grid-area:incidents]" data-label="Open incidents">
          {device.openIncidents > 0 ? (
            <Link to="/incidents">
              <Pill variant="bad" dot>
                {formatInteger(device.openIncidents)} open
              </Pill>
            </Link>
          ) : (
            <span className="text-muted">none</span>
          )}
        </td>
        <td className="[grid-area:notifications]" data-label="Notifications">
          <Button
            variant="plain"
            disabled={busy}
            aria-label={`${muted ? "Unmute" : "Mute 24 h"}: ${name}`}
            onClick={() => onMute(muted ? 0 : 24)}
          >
            {muted ? "Unmute" : "Mute 24 h"}
          </Button>
          {muted && (
            <small className="whitespace-nowrap">
              muted until {formatDateTime(device.mutedUntil!)}
            </small>
          )}
        </td>
      </tr>
      {showsDomains && (
        <tr id={detailId} className="detail">
          <td colSpan={10} className="bg-bg">
            {/* As wide as what shows of the table, not as the table: the list's
                scroll bar would be out of sight. */}
            <div className="min-[820px]:sticky min-[820px]:left-[22px] min-[820px]:w-[calc(100cqi-44px)]">
              <FrozenDomains id={device.id} onChanged={onChanged} />
            </div>
          </td>
        </tr>
      )}
    </>
  );
}
