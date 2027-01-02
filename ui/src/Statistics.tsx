import { useState, type FormEvent, type ReactNode } from "react";

import {
  errorMessage,
  getStatistics,
  hideName,
  showName,
  type Statistics as StatisticsData,
  type StatisticsBucket,
  type StatisticsList,
  type StatisticsRange,
  type StatisticsUpstream,
  type TimeClassCount,
  type TimeClassMs,
} from "./api";
import {
  AnswersChart,
  classAt,
  HourMap,
  LimitedChart,
  UpstreamTimeChart,
  UsageChart,
} from "./charts";
import { BarList, Legend, StatTile, Tiles } from "./figures";
import {
  counted,
  formatDateTime,
  formatInteger,
  formatPercent,
  formatStep,
  formatTimeClass,
  timeClassMeasure,
} from "./format";
import { exactly, navigate, queriesPath, useQueryParam } from "./router";
import { BusiestDevices, MostBlocked } from "./top";
import {
  Button,
  ErrorBox,
  PageHead,
  Panel,
  Pill,
  Problem,
  Section,
  Seg,
  TextField,
  useAction,
  usePoll,
} from "./ui";

const ranges: readonly { value: StatisticsRange; label: string }[] = [
  { value: "24h", label: "24 hours" },
  { value: "7d", label: "7 days" },
  { value: "30d", label: "30 days" },
];

const rangeKey = "statistics-range";

// A browser that keeps nothing throws: then it is 24 hours each time.
function lastRange(): string | null {
  try {
    return window.localStorage.getItem(rangeKey);
  } catch {
    return null;
  }
}

function keepRange(range: StatisticsRange) {
  try {
    window.localStorage.setItem(rangeKey, range);
  } catch {
    // See lastRange.
  }
}

export function Statistics() {
  const asked = useQueryParam("range");
  const wanted = asked ?? lastRange();
  const { value: range, label: span } =
    ranges.find(({ value }) => value === wanted) ?? ranges[0]!;
  const { data, error, reload } = usePoll(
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
          onChange={(value) => {
            keepRange(value);
            // Going back to an address without a range would change nothing.
            navigate(`/statistics?range=${value}`, { replace: !asked });
          }}
        />
        {/* Beside the switch, which must not move while a range loads. */}
        {!data && !error && <p className="text-sm text-muted">Loading …</p>}
      </div>
      {data && (
        <Sections data={data} range={range} span={span} reload={reload} />
      )}
    </>
  );
}

const sum = (items: { count: number }[]) =>
  items.reduce((total, { count }) => total + count, 0);

function Sections({
  data,
  range,
  span,
  reload,
}: {
  data: StatisticsData;
  range: StatisticsRange;
  span: string;
  reload: () => void;
}) {
  const first = data.buckets[0]?.start;
  /** Says that a source has nothing from the range's beginning. */
  const late = (since: string | null) =>
    since && first && Date.parse(since) > Date.parse(first)
      ? `since ${formatDateTime(since)}`
      : undefined;
  const bundled = range === "30d";
  const chart = {
    buckets: bundled ? inSteps(data.buckets, 24) : data.buckets,
    stepMinutes: bundled ? 24 * 60 : data.stepMinutes,
    span,
  };
  const answersLate = late(data.since.answers);
  const upstreamsLate = late(data.since.upstreams);
  const topsLate = late(data.since.tops);
  const blocked = data.buckets.reduce(
    (total, bucket) => total + bucket.blocked + bucket.threatBlocked,
    0,
  );
  const counted = data.buckets.find(
    (bucket) => bucket.allowed + bucket.blocked + bucket.threatBlocked > 0,
  )?.start;
  // Queries were counted before the top lists were: their counts are no share of all that was blocked.
  const topsMiss =
    data.since.tops &&
    counted &&
    Date.parse(data.since.tops) > Date.parse(counted);
  return (
    // The switch above belongs to the first section as well.
    <div className="[&>.section:first-child]:mt-2">
      <Queries chart={chart} late={answersLate} />
      {bundled && <Hours data={data} span={span} late={answersLate} />}
      <div className="grid grid-cols-1 gap-x-14 lg:grid-cols-2">
        <BusiestDevices
          devices={data.topDevices}
          span={topsLate ? undefined : span}
          more={topsLate && <More late={topsLate} />}
        />
        <MostAsked
          names={data.topNames}
          hidden={data.hiddenNames}
          reload={reload}
          span={span}
          late={late(data.since.names)}
        />
        <MostBlocked
          names={data.topBlocked}
          all={topsMiss ? undefined : blocked}
          span={topsLate ? undefined : span}
          more={topsLate && <More late={topsLate} />}
        />
        <BlocksPerList lists={data.lists} span={span} late={answersLate} />
      </div>
      <Cache data={data} chart={chart} late={answersLate} />
      <ResponseTime
        times={data.responseTime}
        routed={
          data.cache.fromRoutes > 0 || data.upstreams.some(({ route }) => route)
        }
        chart={chart}
        late={answersLate}
      />
      <div className="grid grid-cols-1 gap-x-14 lg:grid-cols-2">
        <Shares
          title="Query types"
          rows={data.types.map(({ type, count }) => ({ name: type, count }))}
          late={answersLate}
        />
        <Shares
          title="Response codes"
          rows={data.codes.map(({ code, count }) => ({ name: code, count }))}
          late={answersLate}
        />
      </div>
      <Upstreams upstreams={data.upstreams} late={upstreamsLate} />
      <RateLimit
        rateLimit={data.rateLimit}
        chart={chart}
        late={upstreamsLate}
      />
    </div>
  );
}

/** The end of a section's title line. */
function More({
  late,
  children,
}: {
  late: string | undefined;
  /** The chart's legend. */
  children?: ReactNode;
}) {
  return (
    <span className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
      {late && <span className="text-muted">{late}</span>}
      {children}
    </span>
  );
}

function Nothing({ children }: { children: string }) {
  return <p className="text-sm text-muted">{children}</p>;
}

/**
 * Bundles hourly buckets from midnight of this browser's time: the server does
 * not know its zone. By the clock, so that a day of 23 or 25 hours fits too.
 */
function inSteps(
  buckets: StatisticsBucket[],
  hours: number,
): StatisticsBucket[] {
  const steps = new Map<string, StatisticsBucket[]>();
  for (const bucket of buckets) {
    const at = new Date(bucket.start);
    const key = `${at.toDateString()} ${Math.floor(at.getHours() / hours)}`;
    const step = steps.get(key);
    if (step) step.push(bucket);
    else steps.set(key, [bucket]);
  }
  return [...steps.values()].map((step) => {
    const upstreamClasses = merged(step);
    return {
      start: step[0]!.start,
      allowed: added(step, (hour) => hour.allowed),
      blocked: added(step, (hour) => hour.blocked),
      threatBlocked: added(step, (hour) => hour.threatBlocked),
      fromCache: added(step, (hour) => hour.fromCache),
      fromUpstream: added(step, (hour) => hour.fromUpstream),
      upstreamClassMs: classAt(upstreamClasses, 50)?.ms ?? null,
      upstreamClasses,
      limited: added(step, (hour) => hour.limited),
    };
  });
}

/** The buckets' answers class by class, fastest first. */
function merged(buckets: StatisticsBucket[]): TimeClassCount[] {
  const counts = new Map<number, number>();
  for (const { upstreamClasses } of buckets)
    for (const { ms, count } of upstreamClasses)
      counts.set(ms, (counts.get(ms) ?? 0) + count);
  return [...counts]
    .map(([ms, count]) => ({ ms, count }))
    .sort((a, b) => a.ms - b.ms);
}

const added = (
  buckets: StatisticsBucket[],
  of: (bucket: StatisticsBucket) => number,
) => buckets.reduce((total, bucket) => total + of(bucket), 0);

const queriesOf = (bucket: StatisticsBucket) =>
  bucket.allowed + bucket.blocked + bucket.threatBlocked;

type Chart = Parameters<typeof AnswersChart>[0];

function Queries({ chart, late }: { chart: Chart; late: string | undefined }) {
  const { buckets, span, stepMinutes } = chart;
  const all = added(buckets, queriesOf);
  const blocked = added(buckets, (bucket) => bucket.blocked);
  const threats = added(buckets, (bucket) => bucket.threatBlocked);
  // Without the running step, which would always end in a drop, and without the
  // day the range begins in, which is cut.
  const full = buckets.slice(stepMinutes === 24 * 60 ? 1 : 0, -1);
  return (
    <Section
      title="Queries"
      lead={`per ${formatStep(stepMinutes)}`}
      more={
        <More late={late}>
          {all > 0 && (
            <Legend
              items={[
                ["bg-other", "Allowed"],
                ["bg-s1", "Blocked"],
                ["bg-danger", "Threats blocked"],
              ]}
            />
          )}
        </More>
      }
    >
      <Tiles label="Query figures">
        <StatTile
          label="Queries"
          value={formatInteger(all)}
          spark={all > 0 ? full.map(queriesOf) : []}
        >
          {late ?? `last ${span}`}
        </StatTile>
        <StatTile
          label="Blocked"
          value={formatInteger(blocked)}
          spark={blocked > 0 ? full.map((bucket) => bucket.blocked) : []}
        >
          {formatPercent(blocked, all)} of all queries
        </StatTile>
        <StatTile
          label="Threats blocked"
          value={formatInteger(threats)}
          threat={threats > 0}
        >
          {late ?? `last ${span}`}
        </StatTile>
      </Tiles>
      <div className="mt-6">
        {all > 0 ? (
          <UsageChart {...chart} />
        ) : (
          <Nothing>No queries yet.</Nothing>
        )}
      </div>
    </Section>
  );
}

/** What the bars of whole days do not show: when in the day. */
function Hours({
  data: { buckets },
  span,
  late,
}: {
  data: StatisticsData;
  span: string;
  late: string | undefined;
}) {
  if (added(buckets, queriesOf) === 0) return null;
  return (
    <Section
      title="Time of day"
      lead="queries per hour"
      more={
        <More late={late}>
          <Legend
            items={[
              ["bg-s1/25", "Few"],
              ["bg-s1", "Many"],
              ["bg-danger", "Threats blocked"],
            ]}
          />
        </More>
      }
    >
      {/* The hour that autumn has twice is one. */}
      <HourMap buckets={inSteps(buckets, 1)} span={span} />
    </Section>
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
  return (
    <Section
      title="Cache"
      more={
        <More late={late}>
          {answers > 0 && (
            <Legend
              items={[
                ["bg-s1", "From cache"],
                ["bg-other", "From upstream"],
              ]}
            />
          )}
        </More>
      }
    >
      <Tiles label="Cache figures">
        <StatTile
          label="Hit rate"
          value={answers > 0 ? formatPercent(cache.fromCache, answers) : "–"}
          // A step without answers has no rate.
          spark={chart.buckets.flatMap(({ fromCache, fromUpstream }) =>
            fromCache + fromUpstream > 0
              ? [fromCache / (fromCache + fromUpstream)]
              : [],
          )}
        >
          {formatInteger(cache.fromCache)} of {counted(answers, "answer")}
        </StatTile>
        <StatTile label="Entries" value={formatInteger(cache.entries)}>
          {formatPercent(cache.entries, cache.size)} of{" "}
          {formatInteger(cache.size)}
        </StatTile>
        <StatTile label="Evicted" value={formatInteger(cache.evicted)}>
          to make room
        </StatTile>
        <StatTile label="Served stale" value={formatInteger(cache.servedStale)}>
          already expired
        </StatTile>
        <StatTile label="Refreshed" value={formatInteger(cache.refreshed)}>
          in the background
        </StatTile>
      </Tiles>
      <p className="note">
        Evicted, served stale and refreshed count since the start,{" "}
        {formatDateTime(startedAt)}, whatever the range.
      </p>
      <div className="mt-6">
        {answers > 0 ? (
          <AnswersChart {...chart} />
        ) : (
          <Nothing>No answers yet.</Nothing>
        )}
      </div>
    </Section>
  );
}

function ResponseTime({
  times: { cache, upstream },
  routed,
  chart,
  late,
}: {
  times: StatisticsData["responseTime"];
  /** There are DNS routes, whose times are left out here. */
  routed: boolean;
  chart: Chart;
  late: string | undefined;
}) {
  const course = chart.buckets
    .map(({ upstreamClassMs }) => upstreamClassMs)
    .filter((ms) => ms !== null);
  const drawn = course.length > 0;
  const tiles: [label: string, ms: TimeClassMs, note: string][] = [
    ["From cache", cache.medianMs, "median"],
    ["Slow from cache", cache.p95Ms, "95th percentile"],
    ["From upstream", upstream.medianMs, "median"],
    ["Slow from upstream", upstream.p95Ms, "95th percentile"],
  ];
  return (
    <Section
      title="Response time"
      lead={`From the question to the answer${routed ? ", without DNS routes" : ""}`}
      more={
        <More late={late}>
          {drawn && (
            <Legend
              items={[
                // Drawn as the mark it stands for.
                ["bg-ink h-[3px] w-3", "Median"],
                ["bg-s1/50", "Spread of all answers from upstream"],
              ]}
            />
          )}
        </More>
      }
    >
      {tiles.every(([, ms]) => ms === null) ? (
        <Nothing>Nothing measured yet.</Nothing>
      ) : (
        <>
          <Tiles label="Response time figures">
            {tiles.map(([label, ms, note]) => (
              <StatTile
                key={label}
                label={label}
                {...timeClassMeasure(ms)}
                spark={label === "From upstream" ? course : undefined}
              >
                {note}
              </StatTile>
            ))}
          </Tiles>
          <div className="mt-6">
            {drawn ? (
              <UpstreamTimeChart {...chart} />
            ) : (
              <Nothing>No upstream was asked yet.</Nothing>
            )}
          </div>
        </>
      )}
    </Section>
  );
}

function Shares({
  title,
  rows,
  late,
}: {
  title: string;
  rows: { name: string; count: number }[];
  late: string | undefined;
}) {
  const all = sum(rows);
  return (
    <Section
      title={title}
      lead="queries, share of all"
      more={late && <More late={late} />}
    >
      {all === 0 ? (
        <Nothing>No queries yet.</Nothing>
      ) : (
        <BarList
          items={rows.map(({ name, count }) => {
            const rest = name === "other";
            return {
              key: name,
              name: rest ? <span className="text-muted">{name}</span> : name,
              count,
              share: formatPercent(count, all),
              parts: [{ value: count, color: rest ? "other" : "blocked" }],
            };
          })}
        />
      )}
    </Section>
  );
}

function MostAsked({
  names,
  hidden,
  reload,
  span,
  late,
}: {
  names: StatisticsData["topNames"];
  hidden: string[];
  reload: () => void;
  span: string;
  late: string | undefined;
}) {
  const action = useAction();
  async function change(fn: () => Promise<void>) {
    const done = await action.run(fn);
    if (done) reload();
    return done;
  }
  return (
    <Section
      title="Most asked names"
      lead={late ? "queries" : `queries, last ${span}`}
      more={late && <More late={late} />}
    >
      {names.length === 0 ? (
        <Nothing>
          {hidden.length > 0 ? "No names but hidden ones." : "No names yet."}
        </Nothing>
      ) : (
        <BarList
          items={names.map(({ name, count }) => ({
            key: name,
            name,
            count,
            parts: [{ value: count, color: "other" }],
            // The root's name is empty, and everything is below it.
            to: name && queriesPath({ q: exactly(name) }),
            action: name && (
              <Button
                variant="plain"
                aria-label={`Hide ${name}`}
                disabled={action.busy}
                onClick={() => void change(() => hideName(name))}
              >
                Hide
              </Button>
            ),
          }))}
        />
      )}
      <Problem of={action} />
      <HiddenNames hidden={hidden} busy={action.busy} change={change} />
    </Section>
  );
}

/** The names left out of the most asked ones, folded away. */
function HiddenNames({
  hidden,
  busy,
  change,
}: {
  hidden: string[];
  busy: boolean;
  /** Resolves to whether fn went through. */
  change: (fn: () => Promise<void>) => Promise<boolean>;
}) {
  const [open, setOpen] = useState(false);
  const [text, setText] = useState("");

  async function submit(event: FormEvent) {
    event.preventDefault();
    const name = text.trim();
    if (name && (await change(() => hideName(name)))) setText("");
  }

  return (
    <div className="mt-3">
      <Button
        variant="plain"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
      >
        {hidden.length > 0
          ? `${counted(hidden.length, "name", "names")} hidden`
          : "Hide a domain"}
      </Button>
      {open && (
        <div className="mt-3">
          {hidden.length > 0 && (
            <ul aria-label="Hidden names" className="mb-4 text-sm">
              {hidden.map((name) => (
                <li
                  key={name}
                  className="flex items-baseline justify-between gap-3 py-1"
                >
                  <span className="min-w-0 wrap-anywhere">{name}</span>
                  <Button
                    variant="plain"
                    aria-label={`Show ${name} again`}
                    disabled={busy}
                    onClick={() => void change(() => showName(name))}
                  >
                    Show again
                  </Button>
                </li>
              ))}
            </ul>
          )}
          <form
            noValidate
            className="form"
            onSubmit={(event) => void submit(event)}
          >
            <TextField
              label="Domain"
              value={text}
              onChange={setText}
              placeholder="noise.example"
            />
            <Button type="submit" disabled={busy}>
              Hide
            </Button>
          </form>
          <p className="note">
            Covers everything below it too. Only this list leaves the names out:
            they still count, and the query log has them.
          </p>
        </div>
      )}
    </div>
  );
}

function listName({ id, name }: StatisticsList): string {
  if (id === 0) return "Own rules";
  if (id === -1) return "Safe Search";
  if (id === -2) return "Frozen devices";
  if (id === -3) return "DNS stays here";
  if (id === -4) return "Blocked services";
  if (id === -5) return "Lists no longer in use";
  if (id === -6) return "Banned devices";
  if (id === -7) return "Names pointing into the home";
  return name;
}

function BlocksPerList({
  lists,
  span,
  late,
}: {
  lists: StatisticsList[];
  span: string;
  late: string | undefined;
}) {
  const all = sum(lists);
  return (
    <Section
      title="Blocks per list"
      lead={late ? "share of blocked" : `share of blocked, last ${span}`}
      more={late && <More late={late} />}
    >
      {lists.length === 0 ? (
        <Nothing>Nothing blocked yet.</Nothing>
      ) : (
        <BarList
          items={lists.map((list) => {
            const threat = list.class === "threat";
            const name = listName(list);
            return {
              // The own rules can stand in both classes.
              key: `${list.class} ${list.id}`,
              name: threat ? (
                <span className="text-danger-ink">{name} (threats)</span>
              ) : (
                name
              ),
              count: list.count,
              share: formatPercent(list.count, all),
              parts: [
                { value: list.count, color: threat ? "threat" : "blocked" },
              ],
            };
          })}
        />
      )}
    </Section>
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
    <Section title="Upstreams" more={late && <More late={late} />}>
      {upstreams.length === 0 ? (
        <Nothing>No upstream was asked yet.</Nothing>
      ) : (
        <Panel>
          <ul className="rows">
            {upstreams.map((upstream) => (
              <li key={`${upstream.route ?? ""} ${upstream.address}`}>
                <span className="flex min-w-0 flex-[1_1_220px] flex-wrap items-center gap-x-2.5 gap-y-1">
                  <span className="mono name min-w-0">{upstream.address}</span>
                  {upstream.route && (
                    <span className="name min-w-0 text-[13px] text-muted">
                      {upstream.route}
                    </span>
                  )}
                  <Pill variant={upstream.encrypted ? "plain" : "muted"}>
                    {upstream.encrypted ? "Encrypted" : "Unencrypted"}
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
        </Panel>
      )}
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
  const steps = chart.buckets.length;
  const step = formatStep(chart.stepMinutes);
  return (
    <Section
      title="Rate limit"
      lead={
        dropped > 0 &&
        `${counted(dropped, "query", "queries")} dropped, in ${formatInteger(hit)} of ` +
          (chart.stepMinutes >= 60
            ? counted(steps, step)
            : `${formatInteger(steps)} steps of ${step}`)
      }
      more={
        <More late={late}>
          {dropped > 0 && (
            <Legend items={[["bg-ochre", `Dropped per ${step}`]]} />
          )}
        </More>
      }
    >
      {dropped === 0 ? (
        <Nothing>No queries dropped.</Nothing>
      ) : (
        <>
          <LimitedChart {...chart} />
          {top && (
            <p className="note">
              Dropped most: <span className="name text-ink">{top.address}</span>
              , {formatInteger(top.count)} of {formatInteger(dropped)}
            </p>
          )}
        </>
      )}
    </Section>
  );
}
