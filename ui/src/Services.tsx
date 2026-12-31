import { type FormEvent, Fragment, useId, useRef, useState } from "react";

import {
  ApiError,
  type FreeTime,
  getPolicies,
  type Policy,
  type Service,
  type ServiceCatalogue,
  type ServiceGroup,
  setPolicyServices,
} from "./api";
import { counted, formatUntil } from "./format";
import { Button, Problem, SaveOrCancel, TextField, useAction } from "./ui";

const groupNames: Record<ServiceGroup, string> = {
  social: "Social media",
  messenger: "Messengers",
  dating: "Dating",
  streaming: "Video and music",
  gaming: "Games",
  shopping: "Shopping",
  gambling: "Gambling",
  ai: "AI assistants",
  other: "Other",
};

const weekdays = [
  { day: 1, short: "Mon", long: "Monday" },
  { day: 2, short: "Tue", long: "Tuesday" },
  { day: 3, short: "Wed", long: "Wednesday" },
  { day: 4, short: "Thu", long: "Thursday" },
  { day: 5, short: "Fri", long: "Friday" },
  { day: 6, short: "Sat", long: "Saturday" },
  { day: 7, short: "Sun", long: "Sunday" },
];

/** The same time on several days, as the owner enters it. */
interface Span {
  days: number[];
  from: string;
  /** "00:00" is the end of the day: a time field has no 24:00. */
  to: string;
}

function toSpans(times: FreeTime[]): Span[] {
  const spans: Span[] = [];
  for (const { weekday, from, to: end } of times) {
    const to = end === "24:00" ? "00:00" : end;
    const same = spans.find((span) => span.from === from && span.to === to);
    if (same) same.days.push(weekday);
    else spans.push({ days: [weekday], from, to });
  }
  return spans;
}

function toFreeTimes(spans: Span[]): FreeTime[] {
  return spans.flatMap(({ days, from, to }) =>
    days.map((weekday) => ({
      weekday,
      from,
      to: to === "00:00" ? "24:00" : to,
    })),
  );
}

/** [1, 2, 3, 6] → "Mon–Wed, Sat" */
function dayNames(days: number[]): string {
  if (days.length === 7) return "Every day";
  const runs: string[][] = [];
  weekdays.forEach(({ day, short }) => {
    if (!days.includes(day)) return;
    if (days.includes(day - 1)) runs[runs.length - 1]!.push(short);
    else runs.push([short]);
  });
  return runs
    .flatMap((run) =>
      run.length > 2 ? `${run[0]}–${run[run.length - 1]}` : run,
    )
    .join(", ");
}

/** "Every day 22:30–24:00; Sat, Sun 14:00–16:00" */
function describe(times: FreeTime[]): string {
  return toSpans(times)
    .map(
      ({ days, from, to }) =>
        `${dayNames(days)} ${from}–${to === "00:00" ? "24:00" : to}`,
    )
    .join("; ");
}

function status({ services, servicesFreeUntil, pausedUntil }: Policy): string {
  if (!services.length) return "None blocked";
  const count = `${services.length} blocked`;
  if (pausedUntil) return `${count}, paused`;
  return servicesFreeUntil
    ? `${count}, allowed now until ${formatUntil(servicesFreeUntil)}`
    : count;
}

const dayMinutes = 24 * 60;

/** "22:30" → 1350 */
function minutesOf(time: string): number {
  const [hours, minutes] = time.split(":").map(Number);
  return hours! * 60 + minutes!;
}

/** The free times as parts of a day, from Monday on: one can go past midnight. */
function freeByDay(times: FreeTime[]): { from: number; to: number }[][] {
  const days = weekdays.map((): { from: number; to: number }[] => []);
  for (const { weekday, ...time } of times) {
    const [from, to] = [minutesOf(time.from), minutesOf(time.to)];
    if (to > from) days[weekday - 1]!.push({ from, to });
    else {
      days[weekday - 1]!.push({ from, to: dayMinutes });
      if (to > 0) days[weekday % 7]!.push({ from: 0, to });
    }
  }
  return days;
}

const share = (minutes: number) => `${(minutes / dayMinutes) * 100}%`;

/** The free times of a week, drawn; the text beside it says the same. */
function FreeWeek({
  times,
  now,
}: {
  times: FreeTime[];
  /** By the server's clock, as the free times; undefined until it is there. */
  now: string | undefined;
}) {
  // The date as it is written, in no time zone: the browser's is not asked.
  const today =
    now && (new Date(`${now.slice(0, 10)}T00:00Z`).getUTCDay() || 7);
  const clock = now?.slice(11, 16);
  return (
    <div aria-hidden className="week">
      {freeByDay(times).map((free, index) => {
        const { day, short } = weekdays[index]!;
        return (
          <Fragment key={day}>
            <span className={day === today ? "text-ink" : undefined}>
              {short}
            </span>
            <div className="week-day" data-day={short}>
              {free.map(({ from, to }) => (
                <i
                  key={from}
                  style={{ left: share(from), width: share(to - from) }}
                />
              ))}
              {day === today && clock && (
                <b style={{ left: share(minutesOf(clock)) }} />
              )}
            </div>
          </Fragment>
        );
      })}
      <div className="week-hours">
        {["00:00", "06:00", "12:00", "18:00", "24:00"].map((hour) => (
          <span key={hour}>{hour}</span>
        ))}
      </div>
      <div className="week-key">
        <span>
          <i className="bg-ink-dim" />
          Free
        </span>
        <span>
          <i className="bg-active" />
          Blocked
        </span>
        {clock && (
          <span>
            <i className="now" />
            Now, {clock}
          </span>
        )}
      </div>
    </div>
  );
}

/** Of a profile; the editor takes the place of what is chosen. */
export function ServicesGroup({
  policy,
  catalogue,
  onDone,
  onLateProblem,
}: {
  policy: Policy;
  /** undefined until it is there. */
  catalogue: ServiceCatalogue | undefined;
  onDone: () => void;
  /** See useAction. */
  onLateProblem: (problem: string) => void;
}) {
  const [editing, setEditing] = useState(false);
  const button = useRef<HTMLButtonElement>(null);
  const { name, services, freeTimes } = policy;
  const chosen = catalogue?.services.filter(({ id }) => services.includes(id));
  return (
    <div className="part">
      <div className="part-head">
        <h3>Services</h3>
        <span className="part-text">{status(policy)}</span>
        <Button
          ref={button}
          aria-label={`Services of ${name}`}
          aria-expanded={editing}
          disabled={!catalogue}
          onClick={() => setEditing(!editing)}
        >
          {services.length ? "Change" : "Choose"}
        </Button>
      </div>
      {editing && catalogue ? (
        <EditServices
          policy={policy}
          catalogue={catalogue}
          onDone={(changed) => {
            setEditing(false);
            // The button that had the focus is gone.
            button.current?.focus();
            if (changed) onDone();
          }}
          onLateProblem={onLateProblem}
        />
      ) : (
        <>
          {services.length === 0 && (
            <p className="part-text">
              Blocks apps and sites like TikTok or Netflix, except in the free
              times.
            </p>
          )}
          {chosen && chosen.length > 0 && (
            <ul
              aria-label="Blocked services"
              className="mt-3 flex flex-wrap gap-1.5"
            >
              {chosen.map((service) => (
                <li key={service.id} className="pill">
                  {service.name}
                </li>
              ))}
            </ul>
          )}
          {services.length > 0 && freeTimes.length > 0 && (
            <>
              <p className="part-text mt-3">Free: {describe(freeTimes)}</p>
              <FreeWeek times={freeTimes} now={catalogue?.now} />
            </>
          )}
        </>
      )}
    </div>
  );
}

/** The same text for the same times: a day taken out and put back goes last. */
const comparable = (spans: Span[]) =>
  JSON.stringify(
    spans.map((span) => ({ ...span, days: [...span.days].sort() })),
  );

function EditServices({
  policy,
  catalogue,
  onDone,
  onLateProblem,
}: {
  policy: Policy;
  catalogue: ServiceCatalogue;
  onDone: (changed: boolean) => void;
  /** See useAction. */
  onLateProblem: (problem: string) => void;
}) {
  const action = useAction(onLateProblem);
  const [opened] = useState(() => ({
    services: policy.services,
    spans: toSpans(policy.freeTimes),
  }));
  const [chosen, setChosen] = useState(() => new Set(opened.services));
  const [spans, setSpans] = useState(opened.spans);
  const [search, setSearch] = useState("");

  const moved = comparable(spans) !== comparable(opened.spans);
  const added = [...chosen].filter((id) => !opened.services.includes(id));
  const removed = opened.services.filter((id) => !chosen.has(id));
  const dirty = moved || added.length > 0 || removed.length > 0;

  const set = (services: Service[], on: boolean) => {
    const next = new Set(chosen);
    for (const { id } of services) {
      if (on) next.add(id);
      else next.delete(id);
    }
    setChosen(next);
  };

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (spans.some(({ days }) => !days.length))
      return action.fail("Choose at least one day for every free time.");
    if (spans.some(({ from, to }) => !from || !to))
      return action.fail("Enter when every free time starts and ends.");
    // Only what was changed here, on the services as they are now: another
    // change may have come since this was opened.
    const saved = await action.run(async () => {
      const current = (await getPolicies()).find(({ id }) => id === policy.id);
      if (!current) throw new ApiError(404, "This profile no longer exists.");
      const kept = current.services.filter((id) => !removed.includes(id));
      await setPolicyServices(policy.id, {
        ...((added.length || removed.length) && {
          services: [...new Set([...kept, ...added])],
        }),
        ...(moved && { freeTimes: toFreeTimes(spans) }),
      });
    });
    if (saved) onDone(true);
  }

  const wanted = search.trim().toLowerCase();
  const groups = Object.entries(groupNames)
    .map(([group, title]) => ({
      group,
      title,
      services: catalogue.services.filter(
        (service) =>
          service.group === group &&
          service.name.toLowerCase().includes(wanted),
      ),
    }))
    .filter(({ services }) => services.length);

  return (
    <form
      noValidate
      aria-label={`Services of ${policy.name}`}
      className="services-editor"
      onSubmit={(event) => void submit(event)}
    >
      <div
        className="form"
        // It searches while one types: Enter must not save.
        onKeyDown={(event) => {
          if (event.key === "Enter") event.preventDefault();
        }}
      >
        <TextField
          label="Find a service"
          value={search}
          onChange={setSearch}
          placeholder="TikTok"
        />
        <span className="pb-1.5 text-[13px] text-muted">
          {counted(chosen.size, "service")} chosen
        </span>
      </div>
      {!groups.length && (
        <p className="text-sm text-muted">
          No service of that name. A single domain can be blocked under Always
          blocked below.
        </p>
      )}
      {groups.length > 0 && (
        <div className="service-groups">
          {groups.map(({ group, title, services }) => (
            <GroupOfServices
              key={group}
              title={title}
              services={services}
              chosen={chosen}
              searching={wanted !== ""}
              set={set}
            />
          ))}
        </div>
      )}
      <FreeTimes spans={spans} now={catalogue.now} onChange={setSpans} />
      <p className="max-w-[90ch] text-[13px] text-muted">
        A free time never lifts the lists or a threat. When it ends, what is
        already open can go on for a while: only new connections need a name. A
        VPN, encrypted DNS of the device&rsquo;s own and fixed addresses get
        past the block.
      </p>
      <div className="flex flex-wrap gap-2">
        <SaveOrCancel
          name={`Services of ${policy.name}`}
          busy={action.busy}
          dirty={dirty}
          onCancel={() => onDone(false)}
        />
        <Problem of={action} />
      </div>
    </form>
  );
}

/** Closed at first, there are well over a hundred services; a search opens it. */
function GroupOfServices({
  title,
  services,
  chosen,
  searching,
  set,
}: {
  title: string;
  /** Those the search leaves. */
  services: Service[];
  chosen: Set<string>;
  searching: boolean;
  set: (services: Service[], on: boolean) => void;
}) {
  const [unfolded, setUnfolded] = useState(false);
  const listId = useId();
  const open = unfolded || searching;
  const on = services.filter(({ id }) => chosen.has(id)).length;
  const all = on === services.length;
  return (
    <div role="group" aria-label={title}>
      <div className="flex items-center gap-3">
        <button
          type="button"
          className="unfold"
          aria-expanded={open}
          aria-controls={open ? listId : undefined}
          disabled={searching}
          onClick={() => setUnfolded(!unfolded)}
        >
          <span>{title}</span>{" "}
          <span className={on ? "text-ink-dim" : "text-muted"}>
            {on} of {services.length}
          </span>
        </button>
        <Button
          variant="plain"
          aria-label={`${all ? "Clear" : "Choose all"}: ${title}`}
          onClick={() => set(services, !all)}
        >
          {all ? "Clear" : "All"}
        </Button>
      </div>
      {open && (
        <div id={listId} className="flex flex-wrap gap-1.5 pt-1 pb-3">
          {services.map((service) => (
            <button
              key={service.id}
              type="button"
              className="choice"
              aria-pressed={chosen.has(service.id)}
              onClick={() => set([service], !chosen.has(service.id))}
            >
              {service.name}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

function FreeTimes({
  spans,
  now,
  onChange,
}: {
  spans: Span[];
  now: string;
  onChange: (spans: Span[]) => void;
}) {
  const change = (index: number, part: Partial<Span>) =>
    onChange(spans.map((s, i) => (i === index ? { ...s, ...part } : s)));
  return (
    <div role="group" aria-label="Free times" className="grid gap-3">
      <p className="text-[13px] text-muted">
        Free times, when the services are allowed. They go by the server&rsquo;s
        clock, where it is {now.slice(11, 16)}.
      </p>
      {spans.map((span, index) => {
        const label = `free time ${index + 1}`;
        return (
          <div
            key={index}
            role="group"
            aria-label={`Free time ${index + 1}`}
            className="flex flex-wrap items-center gap-x-3 gap-y-2"
          >
            <div className="flex flex-wrap gap-1">
              {weekdays.map(({ day, short, long }) => {
                const on = span.days.includes(day);
                return (
                  <button
                    key={day}
                    type="button"
                    className="choice"
                    aria-label={long}
                    aria-pressed={on}
                    onClick={() =>
                      change(index, {
                        days: on
                          ? span.days.filter((other) => other !== day)
                          : [...span.days, day],
                      })
                    }
                  >
                    {short}
                  </button>
                );
              })}
            </div>
            <span className="flex items-center gap-2 text-[13px] text-muted">
              <input
                type="time"
                className="field"
                aria-label={`Start of ${label}`}
                value={span.from}
                onChange={(event) =>
                  change(index, { from: event.target.value })
                }
              />
              to
              <input
                type="time"
                className="field"
                aria-label={`End of ${label}`}
                value={span.to}
                onChange={(event) => change(index, { to: event.target.value })}
              />
              {span.to !== "00:00" && span.to < span.from && span.to && (
                <span>the next day</span>
              )}
            </span>
            <Button
              variant="plain"
              aria-label={`Remove ${label}`}
              onClick={() => onChange(spans.filter((_, i) => i !== index))}
            >
              Remove
            </Button>
          </div>
        );
      })}
      <div>
        <Button
          onClick={() =>
            onChange([
              ...spans,
              {
                days: weekdays.map(({ day }) => day),
                from: "18:00",
                to: "19:00",
              },
            ])
          }
        >
          Add free time
        </Button>
      </div>
    </div>
  );
}
