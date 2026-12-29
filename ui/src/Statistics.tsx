import type { ReactNode } from "react";

import {
  errorMessage,
  getStatistics,
  type Statistics as StatisticsData,
  type StatisticsBucket,
  type StatisticsList,
  type StatisticsRange,
  type StatisticsUpstream,
  type TimeClassMs,
} from "./api";
import { AnswersChart, LimitedChart, UpstreamTimeChart } from "./charts";
import {
  counted,
  formatDateTime,
  formatInteger,
  formatPercent,
  formatTimeClass,
} from "./format";
import { navigate, useQueryParam } from "./router";
import {
  Empty,
  ErrorBox,
  PageHead,
  Panel,
  Pill,
  Section,
  Seg,
  usePoll,
} from "./ui";

const ranges: readonly { value: StatisticsRange; label: string }[] = [
  { value: "24h", label: "24 hours" },
  { value: "7d", label: "7 days" },
  { value: "30d", label: "30 days" },
];

export function Statistics() {
  const wanted = useQueryParam("range");
  const { value: range, label: span } =
    ranges.find(({ value }) => value === wanted) ?? ranges[0]!;
  const { data, error } = usePoll(
    (signal) => getStatistics(range, signal),
    // The long ranges read many rows and hardly change.
    range === "24h" ? 5_000 : 60_000,
    range,
  );
  return (
    <>
      {error && <ErrorBox>{errorMessage(error)}</ErrorBox>}
      <PageHead title="Statistics" />
      <div className="filters">
        <Seg
          label="Range"
          options={ranges}
          value={range}
          onChange={(value) => navigate(`/statistics?range=${value}`)}
        />
        {/* Beside the switch, which must not move while a range loads. */}
        <p className="text-sm text-muted">
          {data ? <Totals data={data} /> : !error && "Loading …"}
        </p>
      </div>
      {data && <Sections data={data} span={span} />}
    </>
  );
}

const sum = (items: { count: number }[]) =>
  items.reduce((total, { count }) => total + count, 0);

function Totals({ data: { types, lists } }: { data: StatisticsData }) {
  return `${counted(sum(types), "query", "queries")}, ${formatInteger(sum(lists))} blocked.`;
}

function Sections({ data, span }: { data: StatisticsData; span: string }) {
  const first = data.buckets[0]?.start;
  /** Says that a source has nothing from the range's beginning. */
  const late = (since: string | null) =>
    since && first && Date.parse(since) > Date.parse(first)
      ? `since ${formatDateTime(since)}`
      : undefined;
  const chart = {
    buckets: data.step === "day" ? inDays(data.buckets) : data.buckets,
    step: data.step,
    span,
  };
  const answersLate = late(data.since.answers);
  const upstreamsLate = late(data.since.upstreams);
  return (
    // The switch above belongs to the first section as well.
    <div className="[&>.section:first-child]:mt-2">
      <Cache data={data} chart={chart} late={answersLate} />
      <ResponseTime
        times={data.responseTime}
        chart={chart}
        late={answersLate}
      />
      <Section title="Query types" more={<Late>{answersLate}</Late>}>
        <Shares
          rows={data.types.map(({ type, count }) => ({ name: type, count }))}
        />
      </Section>
      <Section title="Response codes" more={<Late>{answersLate}</Late>}>
        <Shares
          rows={data.codes.map(({ code, count }) => ({ name: code, count }))}
        />
      </Section>
      <Section title="Names and lists">
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          <MostAsked
            names={data.topNames}
            note={late(data.since.names) ?? `last ${span}`}
          />
          <BlocksPerList
            lists={data.lists}
            note={answersLate ?? `last ${span}`}
          />
        </div>
      </Section>
      <Upstreams upstreams={data.upstreams} late={upstreamsLate} />
      <RateLimit
        rateLimit={data.rateLimit}
        chart={chart}
        late={upstreamsLate}
      />
    </div>
  );
}

function Late({ children }: { children: string | undefined }) {
  return children && <span className="text-muted">{children}</span>;
}

/** Hours to days of this browser's time: the server does not know its zone. */
function inDays(hours: StatisticsBucket[]): StatisticsBucket[] {
  const days = new Map<string, StatisticsBucket[]>();
  for (const hour of hours) {
    const day = new Date(hour.start).toDateString();
    days.set(day, [...(days.get(day) ?? []), hour]);
  }
  return [...days.values()].map((ofDay) => ({
    start: ofDay[0]!.start,
    fromCache: ofDay.reduce((total, hour) => total + hour.fromCache, 0),
    fromUpstream: ofDay.reduce((total, hour) => total + hour.fromUpstream, 0),
    upstreamClassMs: medianClass(ofDay),
    limited: ofDay.reduce((total, hour) => total + hour.limited, 0),
  }));
}

/** The median of the hours' classes, each counting as often as it was asked. */
function medianClass(hours: StatisticsBucket[]): TimeClassMs {
  const measured = hours
    .flatMap(({ upstreamClassMs: ms, fromUpstream: weight }) =>
      ms !== null && weight > 0 ? [{ ms, weight }] : [],
    )
    .sort((a, b) => a.ms - b.ms);
  const half = measured.reduce((total, { weight }) => total + weight, 0) / 2;
  let passed = 0;
  for (const { ms, weight } of measured) {
    passed += weight;
    if (passed >= half) return ms;
  }
  return null;
}

type Chart = Parameters<typeof AnswersChart>[0];

function Figure({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-[13px] text-muted">{label}</dt>
      {children}
    </div>
  );
}

function Cache({
  data: { cache, startedAt },
  chart,
  late,
}: {
  data: StatisticsData;
  chart: Chart;
  late: string | undefined;
}) {
  const answers = cache.fromCache + cache.fromUpstream;
  const full = formatPercent(cache.entries, cache.size);
  return (
    <Section
      title="Cache"
      lead="Answers that were not blocked come from the cache or from an upstream."
      more={<Late>{late}</Late>}
    >
      <Panel padded>
        <dl className="grid grid-cols-2 gap-x-5 gap-y-3.5 tabular-nums lg:grid-cols-5">
          <Figure label="Hit rate">
            <dd>
              {answers > 0 ? formatPercent(cache.fromCache, answers) : "–"}
            </dd>
          </Figure>
          <Figure label="Entries">
            <dd>
              {formatInteger(cache.entries)} of {formatInteger(cache.size)}
              <div
                role="img"
                aria-label={`${full} full`}
                className="mt-[7px] h-1 max-w-40 overflow-hidden rounded-[2px] bg-cell-empty"
              >
                <div
                  className="h-full bg-s1"
                  style={{ width: width(cache.entries, cache.size) }}
                />
              </div>
            </dd>
          </Figure>
          <Figure label="Evicted">
            <dd>{formatInteger(cache.evicted)}</dd>
          </Figure>
          <Figure label="Served stale">
            <dd>{formatInteger(cache.servedStale)}</dd>
          </Figure>
          <Figure label="Refreshed in the background">
            <dd>{formatInteger(cache.refreshed)}</dd>
          </Figure>
        </dl>
        <p className="mt-3.5 text-[13px] text-muted">
          Evicted, served stale and refreshed count since the start,{" "}
          {formatDateTime(startedAt)}, whatever the range.
        </p>
      </Panel>
      <Panel className="mt-5" padded={answers > 0}>
        {answers === 0 ? (
          <Empty>No answers yet.</Empty>
        ) : (
          <div className="grid grid-cols-1 items-center gap-5 lg:grid-cols-[minmax(0,1.7fr)_minmax(0,1fr)]">
            <AnswersChart {...chart} />
            <div className="min-w-0">
              <p className="text-ink-dim">
                {counted(cache.fromCache, "answer")} from the cache,{" "}
                {formatInteger(cache.fromUpstream)} from an upstream
              </p>
              <ul className="mt-3.5 flex flex-wrap gap-x-4 gap-y-1.5 text-[13px] text-ink-dim">
                <LegendItem color="bg-s1">from cache</LegendItem>
                <LegendItem color="bg-other">from upstream</LegendItem>
              </ul>
            </div>
          </div>
        )}
      </Panel>
    </Section>
  );
}

/** Of a bar in CSS, never past its track. */
const width = (part: number, whole: number) =>
  `${whole > 0 ? Math.min(100, (part / whole) * 100) : 0}%`;

function LegendItem({ color, children }: { color: string; children: string }) {
  return (
    <li className="flex items-center gap-[7px]">
      <span className={`size-2.5 rounded-[2px] ${color}`} aria-hidden />
      {children}
    </li>
  );
}

function ResponseTime({
  times: { cache, upstream },
  chart,
  late,
}: {
  times: StatisticsData["responseTime"];
  chart: Chart;
  late: string | undefined;
}) {
  const figures: [label: string, ms: TimeClassMs][] = [
    ["Median, from cache", cache.medianMs],
    ["95th percentile, from cache", cache.p95Ms],
    ["Median, from upstream", upstream.medianMs],
    ["95th percentile, from upstream", upstream.p95Ms],
  ];
  const measured = figures.some(([, ms]) => ms !== null);
  const drawn = chart.buckets.some((bucket) => bucket.upstreamClassMs !== null);
  return (
    <Section
      title="Response time"
      lead="From the question to the answer."
      more={<Late>{late}</Late>}
    >
      <Panel padded={measured}>
        {!measured ? (
          <Empty>Nothing measured yet.</Empty>
        ) : (
          <div className="grid grid-cols-1 items-center gap-5 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.7fr)]">
            <dl className="grid grid-cols-2 gap-x-5 gap-y-3.5 tabular-nums">
              {figures.map(([label, ms]) => (
                <Figure key={label} label={label}>
                  <dd>{formatTimeClass(ms)}</dd>
                </Figure>
              ))}
            </dl>
            {drawn ? (
              <div className="min-w-0">
                <UpstreamTimeChart {...chart} />
                <p className="text-[13px] text-muted">
                  Median from upstream, per {chart.step}.
                </p>
              </div>
            ) : (
              <p className="text-sm text-muted">No upstream was asked yet.</p>
            )}
          </div>
        )}
      </Panel>
    </Section>
  );
}

function Shares({ rows }: { rows: { name: string; count: number }[] }) {
  const all = sum(rows);
  if (all === 0)
    return (
      <Panel>
        <Empty>No queries yet.</Empty>
      </Panel>
    );
  return (
    <Panel padded>
      {/* One grid for all rows: the longest name and count set the columns. */}
      <ul className="grid max-w-[760px] grid-cols-[minmax(72px,auto)_minmax(0,1fr)_auto_auto] gap-x-2.5 gap-y-2.5 text-sm">
        {rows.map(({ name, count }) => {
          const rest = name === "other";
          return (
            <li
              key={name}
              className="col-span-4 grid grid-cols-subgrid items-center"
            >
              <span className={rest ? "text-muted" : undefined}>{name}</span>{" "}
              <span
                className="h-2.5 rounded-[2px] bg-cell-empty"
                aria-hidden="true"
              >
                <span
                  className={`block h-full min-w-0.5 rounded-[2px] ${rest ? "bg-other" : "bg-s1"}`}
                  style={{ width: width(count, all) }}
                />
              </span>{" "}
              <span className="text-right whitespace-nowrap text-muted tabular-nums">
                {formatPercent(count, all)}
              </span>{" "}
              <span className="text-right whitespace-nowrap tabular-nums">
                {formatInteger(count)}
              </span>
            </li>
          );
        })}
      </ul>
    </Panel>
  );
}

function MostAsked({
  names,
  note,
}: {
  names: StatisticsData["topNames"];
  note: string;
}) {
  return (
    <Panel title="Most asked names" note={note}>
      {names.length === 0 ? (
        <Empty>No names yet.</Empty>
      ) : (
        <div className="table-scroll">
          <table className="t min-w-[320px]">
            <thead>
              <tr>
                <th>Name</th>
                <th className="num">Count</th>
              </tr>
            </thead>
            <tbody>
              {names.map(({ name, count }) => (
                <tr key={name}>
                  <td>
                    <span className="name">{name}</span>
                  </td>
                  <td className="num">{formatInteger(count)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

function listName({ id, name }: StatisticsList): ReactNode {
  if (id === 0) return "Own rules";
  if (id === -1) return "Safe Search";
  if (id === -2) return "Frozen devices";
  if (id === -3) return "DNS stays here";
  return name || <span className="text-muted">removed list</span>;
}

function BlocksPerList({
  lists,
  note,
}: {
  lists: StatisticsList[];
  note: string;
}) {
  return (
    <Panel title="Blocks per list" note={note}>
      {lists.length === 0 ? (
        <Empty>Nothing blocked yet.</Empty>
      ) : (
        <div className="table-scroll">
          <table className="t min-w-[320px]">
            <thead>
              <tr>
                <th>List</th>
                <th>Class</th>
                <th className="num">Count</th>
              </tr>
            </thead>
            <tbody>
              {lists.map((list) => {
                const threat = list.class === "threat";
                return (
                  // The own rules can stand in both classes.
                  <tr key={`${list.class} ${list.id}`}>
                    <td className="name">{listName(list)}</td>
                    <td>
                      {threat ? (
                        <Pill variant="bad" dot>
                          Threat
                        </Pill>
                      ) : (
                        <Pill variant="muted">Ads &amp; tracking</Pill>
                      )}
                    </td>
                    <td className={threat ? "num text-danger-ink" : "num"}>
                      {formatInteger(list.count)}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

function Upstreams({
  upstreams,
  late,
}: {
  upstreams: StatisticsUpstream[];
  late: string | undefined;
}) {
  return (
    <Section title="Upstreams" more={<Late>{late}</Late>}>
      <Panel>
        {upstreams.length === 0 ? (
          <Empty>No upstream was asked yet.</Empty>
        ) : (
          <ul className="rows">
            {upstreams.map((upstream) => (
              <li key={upstream.address}>
                <span className="flex min-w-0 flex-[1_1_220px] flex-wrap items-center gap-x-2.5 gap-y-1">
                  <span className="mono name min-w-0">{upstream.address}</span>
                  <Pill variant={upstream.encrypted ? "plain" : "muted"}>
                    {upstream.encrypted ? "encrypted" : "unencrypted"}
                  </Pill>
                </span>
                <span className="flex flex-wrap gap-x-[18px] gap-y-0.5 text-[13px] text-muted tabular-nums">
                  <span>
                    <span className="text-ink">
                      {formatInteger(upstream.queries)}
                    </span>{" "}
                    {upstream.queries === 1 ? "query" : "queries"}
                  </span>
                  <span
                    className={upstream.failed > 0 ? "text-ochre" : undefined}
                  >
                    <span
                      className={upstream.failed > 0 ? undefined : "text-ink"}
                    >
                      {formatInteger(upstream.failed)}
                    </span>{" "}
                    failed
                  </span>
                  <span>
                    <span className="text-ink">
                      {formatTimeClass(upstream.medianMs)}
                    </span>{" "}
                    median
                  </span>
                </span>
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </Section>
  );
}

function RateLimit({
  rateLimit: { dropped, top },
  chart,
  late,
}: {
  rateLimit: StatisticsData["rateLimit"];
  chart: Chart;
  late: string | undefined;
}) {
  const hit = chart.buckets.filter((bucket) => bucket.limited > 0).length;
  return (
    <Section title="Rate limit" more={<Late>{late}</Late>}>
      <Panel padded={dropped > 0}>
        {dropped === 0 ? (
          <Empty>No queries dropped.</Empty>
        ) : (
          <div className="grid grid-cols-1 items-center gap-5 lg:grid-cols-[minmax(0,1.7fr)_minmax(0,1fr)]">
            <LimitedChart {...chart} />
            <div className="min-w-0">
              <p className="text-ink-dim">
                {counted(dropped, "query", "queries")} dropped, in{" "}
                {formatInteger(hit)} of{" "}
                {counted(chart.buckets.length, chart.step)}
              </p>
              {top && (
                <dl className="mt-3.5 grid grid-cols-2 gap-x-5 gap-y-3.5 tabular-nums">
                  <Figure label="Dropped most">
                    <dd className="name">{top.address}</dd>
                  </Figure>
                  <Figure label="Its share">
                    <dd>
                      {formatInteger(top.count)} of {formatInteger(dropped)}
                    </dd>
                  </Figure>
                </dl>
              )}
            </div>
          </div>
        )}
      </Panel>
    </Section>
  );
}
