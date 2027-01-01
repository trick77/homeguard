import type { ReactNode } from "react";

import type { TopBlocked, TopDevice } from "./api";
import { BarList } from "./figures";
import { deviceLabel, formatPercent } from "./format";
import { exactly, queriesPath } from "./router";
import { Section } from "./ui";

/** The devices that ask most. */
export function BusiestDevices({
  devices,
  span,
  more,
}: {
  devices: TopDevice[];
  /** What the counts cover, where the page does not say it: "7 days". */
  span?: string;
  /** At the end of the title line. */
  more?: ReactNode;
}) {
  return (
    <Section
      title="Busiest devices"
      lead={`queries, share blocked${span ? `, last ${span}` : ""}`}
      more={more}
    >
      {devices.length === 0 ? (
        <p className="text-sm text-muted">No queries yet.</p>
      ) : (
        <BarList
          items={devices.map(({ id, name, ip, queries, blocked }) => ({
            key: id,
            name: deviceLabel(name, ip),
            to: queriesPath({ device: id }),
            count: queries,
            share: formatPercent(blocked, queries),
            parts: [
              { value: queries - blocked, color: "other" },
              { value: blocked, color: "blocked" },
            ],
          }))}
        />
      )}
    </Section>
  );
}

/** The names blocked most, threats in red. */
export function MostBlocked({
  names,
  all,
  span,
  more,
}: {
  names: TopBlocked[];
  /** Everything blocked in that time, threats too; without it no shares. */
  all?: number;
  /** As for BusiestDevices. */
  span?: string;
  more?: ReactNode;
}) {
  const lead = [
    "count",
    all !== undefined && "share of blocked",
    span && `last ${span}`,
  ];
  return (
    <Section
      title="Most blocked names"
      lead={lead.filter(Boolean).join(", ")}
      more={more}
    >
      {names.length === 0 ? (
        <p className="text-sm text-muted">Nothing blocked yet.</p>
      ) : (
        <BarList
          items={names.map((blocked) => {
            const threat = blocked.class === "threat";
            return {
              key: `${blocked.class} ${blocked.name}`,
              name: threat ? (
                <span className="text-danger-ink">{blocked.name} (threat)</span>
              ) : (
                blocked.name
              ),
              to: queriesPath({
                result: threat ? "threat_blocked" : "blocked",
                q: exactly(blocked.name),
              }),
              count: blocked.count,
              share:
                all === undefined
                  ? undefined
                  : formatPercent(blocked.count, all),
              parts: [
                { value: blocked.count, color: threat ? "threat" : "blocked" },
              ],
            };
          })}
        />
      )}
    </Section>
  );
}
