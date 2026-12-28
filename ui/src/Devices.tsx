import { useState } from "react";

import { type Device, errorMessage, getDevices, muteDevice } from "./api";
import {
  counted,
  deviceLabel,
  formatDateTime,
  formatInteger,
  formatPercent,
  formatRelative,
} from "./format";
import { Link } from "./router";
import {
  Button,
  deviceKindLabel,
  Empty,
  ErrorBox,
  PageHead,
  Panel,
  Pill,
  usePoll,
} from "./ui";

const maxAddresses = 3;
const learningDays = 7;

export function Devices() {
  const { data: devices, error, reload } = usePoll(getDevices, 15_000);
  const [problem, setProblem] = useState<string>();
  const [busy, setBusy] = useState(false);

  async function mute(id: number, hours: number) {
    setBusy(true);
    try {
      await muteDevice(id, hours);
      setProblem(undefined);
    } catch (cause) {
      setProblem(errorMessage(cause));
    }
    setBusy(false);
    reload();
  }

  const shown = problem ?? (error && errorMessage(error));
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
                        busy={busy}
                        onMute={(hours) => void mute(device.id, hours)}
                      />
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

function DeviceRow({
  device,
  busy,
  onMute,
}: {
  device: Device;
  busy: boolean;
  onMute: (hours: number) => void;
}) {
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
    </tr>
  );
}
