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
import { Button, Empty, ErrorBox, PageHead, Panel, Pill, usePoll } from "./ui";

const maxAddresses = 3;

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
        title={
          devices
            ? `${devices.length === 0 ? "No devices" : counted(devices.length, "device")} asked in the last 7 days.`
            : "Devices"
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
                <table className="t min-w-[1080px]">
                  <thead>
                    <tr>
                      <th>Device</th>
                      <th>Addresses</th>
                      <th>MAC address</th>
                      <th>First seen</th>
                      <th>Last lookup</th>
                      <th className="num">Queries</th>
                      <th className="num">Share blocked</th>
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
            the network&apos;s neighbour table, otherwise by its address.
          </p>
        </div>
      )}
    </>
  );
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
  const muted =
    device.mutedUntil !== null && new Date(device.mutedUntil) > new Date();
  return (
    <tr>
      <td className={device.name ? undefined : "text-muted"}>{name}</td>
      <td>
        {device.addresses.slice(0, maxAddresses).map((address) => (
          <span key={address} className="mono block leading-[21px]">
            {address}
          </span>
        ))}
        {more.length > 0 && (
          <small title={more.join(", ")}>+{more.length} more</small>
        )}
      </td>
      <td>
        {device.mac ? (
          <span className="mono whitespace-nowrap">{device.mac}</span>
        ) : (
          <span className="text-muted">not visible</span>
        )}
      </td>
      <td className="whitespace-nowrap">{formatDateTime(device.firstSeen)}</td>
      <td className="whitespace-nowrap" title={formatDateTime(device.lastSeen)}>
        {formatRelative(device.lastSeen)}
      </td>
      <td className="num">{formatInteger(device.queries)}</td>
      <td className="num">{formatPercent(device.blocked, device.queries)}</td>
      <td>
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
      <td>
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
