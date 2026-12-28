import { type FormEvent, type ReactNode, useRef, useState } from "react";

import {
  deleteDevice,
  type Device,
  errorMessage,
  getDevices,
  getPolicies,
  muteDevice,
  type Policy,
  renameDevice,
  setDevicePolicy,
} from "./api";
import {
  counted,
  deviceLabel,
  formatDateTime,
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
          `${devices.length === 0 ? "No devices" : counted(devices.length, "device")} asked in the last 7 days.`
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
              <div className="table-scroll">
                <table
                  className={`t cards devices ${choice ? "min-[820px]:min-w-[1390px]" : "min-[820px]:min-w-[1240px]"}`}
                >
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
                      {choice && <th>Profile</th>}
                    </tr>
                  </thead>
                  <tbody>
                    {devices.map((device) => (
                      <DeviceRow
                        key={device.id}
                        device={device}
                        busy={busy}
                        onMute={(hours) =>
                          void change(() => muteDevice(device.id, hours))
                        }
                        onRenamed={reload}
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

/** The cell that shows a device's profile and changes it at once. */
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
    // A card has no area for it: a line of its own, after the others.
    <td className="[grid-column:1/-1]" data-label="Profile">
      <select
        className="field min-[820px]:w-[160px]"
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
    </td>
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

function DeviceRow({
  device,
  busy,
  onMute,
  onRenamed,
  onRemove,
  children,
}: {
  device: Device;
  busy: boolean;
  onMute: (hours: number) => void;
  onRenamed: () => void;
  /** Resolves to whether it is gone. */
  onRemove: () => Promise<boolean>;
  /** More cells at the end. */
  children?: ReactNode;
}) {
  const [renaming, setRenaming] = useState(false);
  const renameButton = useRef<HTMLButtonElement>(null);
  const name = deviceLabel(device.name, device.addresses[0]);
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
    // data-label: the column's title, for a card, which has no head.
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
          </div>
          {renaming && (
            <RenameDevice
              device={device}
              onDone={(changed) => {
                setRenaming(false);
                // The field that had the focus is gone.
                renameButton.current?.focus();
                if (changed) onRenamed();
              }}
            />
          )}
        </div>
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
      </td>
      <td
        className="whitespace-nowrap [grid-area:first]"
        data-label="First seen"
      >
        {formatDateTime(device.firstSeen)}
      </td>
      <td
        className="whitespace-nowrap [grid-area:last]"
        data-label="Last lookup"
        title={formatDateTime(device.lastSeen)}
      >
        {formatRelative(device.lastSeen)}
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
      {children}
    </tr>
  );
}
