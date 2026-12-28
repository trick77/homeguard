import { useEffect, useState } from "react";

import {
  errorMessage,
  getDevices,
  getQueries,
  type Query,
  type QueryFilter,
  type QueryNote,
  type Result,
} from "./api";
import {
  deviceLabel,
  formatDateTime,
  formatDuration,
  formatTime,
} from "./format";
import { Link } from "./router";
import {
  Button,
  Empty,
  ErrorBox,
  PageHead,
  Panel,
  Pill,
  Seg,
  usePoll,
} from "./ui";

const typingPause = 300;

const results = [
  { value: "all", label: "All" },
  { value: "allowed", label: "Allowed" },
  { value: "ad_blocked", label: "Ads blocked" },
  { value: "threat_blocked", label: "Threat blocked" },
] as const satisfies { value: Result | "all"; label: string }[];

interface Loaded {
  /** What was asked for: the page is current while it is the view's filter. */
  filter: QueryFilter;
  queries?: Query[];
  next: string | null;
  problem?: string;
}

const sameFilter = (a: QueryFilter, b: QueryFilter) =>
  a.result === b.result && a.device === b.device && a.q === b.q;

export function Queries() {
  // A new object asks again, an equal one included: that is the refresh.
  const [filter, setFilter] = useState<QueryFilter>({});
  const [text, setText] = useState("");
  const [loaded, setLoaded] = useState<Loaded>();
  const [loadingMore, setLoadingMore] = useState(false);
  const { data: devices, error: devicesError } = usePoll(getDevices, 60_000);

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    getQueries(filter, signal).then(
      (page) => {
        if (!signal.aborted) setLoaded({ filter, ...page });
      },
      (error: unknown) => {
        if (signal.aborted) return;
        const problem = errorMessage(error);
        // Rows of another filter would pass for the answer to this one.
        setLoaded((before) =>
          before && sameFilter(before.filter, filter)
            ? { ...before, filter, problem }
            : { filter, next: null, problem },
        );
      },
    );
    return () => controller.abort();
  }, [filter]);

  function search(typed: string) {
    const q = typed.trim() || undefined;
    setFilter((before) => (before.q === q ? before : { ...before, q }));
  }

  useEffect(() => {
    const timer = window.setTimeout(() => search(text), typingPause);
    return () => window.clearTimeout(timer);
  }, [text]);

  async function loadMore(page: Loaded) {
    setLoadingMore(true);
    // Whatever replaced the page meanwhile stays as it is.
    const update = (change: (page: Loaded) => Loaded) =>
      setLoaded((now) => (now === page ? change(now) : now));
    try {
      const more = await getQueries({
        ...page.filter,
        before: page.next ?? undefined,
      });
      update(({ filter, queries = [] }) => ({
        filter,
        queries: [...queries, ...more.queries],
        next: more.next,
      }));
    } catch (error) {
      update((now) => ({ ...now, problem: errorMessage(error) }));
    }
    setLoadingMore(false);
  }

  const busy = loaded?.filter !== filter;
  const queries = loaded?.queries;
  const problem =
    loaded?.problem ?? (devicesError && errorMessage(devicesError));
  return (
    <>
      {problem && <ErrorBox>{problem}</ErrorBox>}
      <PageHead title="Queries" sub={!loaded && "Loading …"} />
      <div className="filters">
        <input
          type="search"
          className="field grow"
          placeholder="Search name"
          aria-label="Search name"
          value={text}
          onChange={(event) => setText(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === "Enter") search(text);
          }}
        />
        <Seg
          label="Result"
          options={results}
          value={filter.result ?? "all"}
          onChange={(value) =>
            setFilter({
              ...filter,
              result: value === "all" ? undefined : value,
            })
          }
        />
        <select
          className="field"
          aria-label="Device"
          value={filter.device ?? ""}
          onChange={(event) =>
            setFilter({
              ...filter,
              device: event.target.value
                ? Number(event.target.value)
                : undefined,
            })
          }
        >
          <option value="">All devices</option>
          {devices?.map((device) => (
            <option key={device.id} value={device.id}>
              {deviceLabel(device.name, device.addresses[0])}
            </option>
          ))}
        </select>
        <Button onClick={() => setFilter({ ...filter })}>Refresh</Button>
      </div>
      {queries && (
        <>
          <Panel className={busy ? "opacity-60" : undefined}>
            {queries.length === 0 ? (
              <Empty>
                {sameFilter(loaded!.filter, {})
                  ? "No queries yet."
                  : "No queries match."}
              </Empty>
            ) : (
              <QueryTable queries={queries} />
            )}
          </Panel>
          {loaded!.next !== null && (
            <Button
              className="mt-4"
              disabled={busy || loadingMore}
              onClick={() => void loadMore(loaded!)}
            >
              Load more
            </Button>
          )}
          <p className="note">
            How long queries are kept is set in the{" "}
            <Link to="/settings?tab=system">settings</Link>.
          </p>
        </>
      )}
    </>
  );
}

function QueryTable({ queries }: { queries: Query[] }) {
  return (
    <div className="table-scroll">
      <table className="t min-w-[960px]">
        <thead>
          <tr>
            <th>Time</th>
            <th>Device</th>
            <th>Name</th>
            <th>Type</th>
            <th>Result</th>
            <th>Answer</th>
            <th className="num">Duration</th>
          </tr>
        </thead>
        <tbody>
          {queries.map((query) => (
            <tr key={query.id}>
              <td>
                <LogTime ts={query.ts} />
              </td>
              <td>
                {deviceLabel(query.deviceName, query.clientIp)}
                {query.deviceName && (
                  <small className="mono">{query.clientIp}</small>
                )}
              </td>
              <td>
                <span className="name">{query.name}</span>
              </td>
              <td>{query.qtype}</td>
              <td>
                <ResultPill
                  result={query.result}
                  cached={query.cached}
                  note={query.note}
                />
                {(query.result !== "allowed" || query.note === "paused") &&
                  (query.list || query.rule) && (
                    <small className="name">
                      {[query.list, query.rule].filter(Boolean).join(": ")}
                    </small>
                  )}
              </td>
              <td>
                <Answer ip={query.answerIp} rcode={query.rcode} />
              </td>
              <td className="num">{formatDuration(query.durationMs)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** The time to the second, with the day below it when it is not today. */
export function LogTime({ ts }: { ts: string }) {
  // eslint-disable-next-line react-hooks/purity -- each render asks which day it is, a kept one would be stale after midnight
  const today = new Date().toDateString() === new Date(ts).toDateString();
  return (
    <span className="whitespace-nowrap text-muted tabular-nums">
      {formatTime(ts)}
      {!today && <small>{formatDateTime(ts).slice(0, -" 21:14".length)}</small>}
    </span>
  );
}

export function ResultPill({
  result,
  cached,
  note,
}: {
  result: Result;
  cached: boolean;
  note: QueryNote;
}) {
  switch (result) {
    case "allowed":
      return (
        <>
          {note === "paused" ? (
            <span title="A list would have blocked this; blocking was paused.">
              <Pill>allowed, paused</Pill>
            </span>
          ) : (
            <Pill>{note === "rewritten" ? "rewritten" : "allowed"}</Pill>
          )}
          {cached && <span className="ml-2 text-xs text-muted">cached</span>}
        </>
      );
    case "ad_blocked":
      return <Pill variant="muted">ad blocked</Pill>;
    case "threat_blocked":
      return (
        <Pill variant="bad" dot>
          threat blocked
        </Pill>
      );
  }
}

/** The address, or why there is none. */
export function Answer({ ip, rcode = "" }: { ip: string; rcode?: string }) {
  if (ip) return <span className="mono name">{ip}</span>;
  return (
    <span className="text-muted">
      {rcode && rcode !== "NOERROR" ? rcode : "none"}
    </span>
  );
}
