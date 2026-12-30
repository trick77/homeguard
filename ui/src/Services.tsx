import { type FormEvent, useState } from "react";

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
import { SaveOrCancel } from "./Lists";
import { Button, Problem, TextField, useAction } from "./ui";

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

/** The row of a profile; its editor opens below. */
export function ServicesRow({
  policy,
  catalogue,
  onDone,
}: {
  policy: Policy;
  /** undefined until it is there. */
  catalogue: ServiceCatalogue | undefined;
  onDone: () => void;
}) {
  const [editing, setEditing] = useState(false);
  const { name, services, freeTimes } = policy;
  return (
    <li>
      <div className="min-w-0 flex-[1_1_220px]">
        <p>Services</p>
        <p className="text-[13px] text-muted">
          Blocks apps and sites like TikTok or Netflix, except in the free
          times.
        </p>
        {services.length > 0 && freeTimes.length > 0 && (
          <p className="text-[13px] text-muted">Free: {describe(freeTimes)}</p>
        )}
      </div>
      <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span className="text-[13px] text-muted">{status(policy)}</span>
        <Button
          aria-label={`Services of ${name}`}
          aria-expanded={editing}
          disabled={!catalogue}
          onClick={() => setEditing(!editing)}
        >
          Choose
        </Button>
      </span>
      {editing && catalogue && (
        <EditServices
          policy={policy}
          catalogue={catalogue}
          onDone={(changed) => {
            setEditing(false);
            if (changed) onDone();
          }}
        />
      )}
    </li>
  );
}

function EditServices({
  policy,
  catalogue,
  onDone,
}: {
  policy: Policy;
  catalogue: ServiceCatalogue;
  onDone: (changed: boolean) => void;
}) {
  const action = useAction();
  const [opened] = useState(() => ({
    services: policy.services,
    spans: toSpans(policy.freeTimes),
  }));
  const [chosen, setChosen] = useState(() => new Set(opened.services));
  const [spans, setSpans] = useState(opened.spans);
  const [search, setSearch] = useState("");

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
    const moved = JSON.stringify(spans) !== JSON.stringify(opened.spans);
    const added = [...chosen].filter((id) => !opened.services.includes(id));
    const removed = opened.services.filter((id) => !chosen.has(id));
    if (!moved && !added.length && !removed.length) return onDone(false);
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
      className="grid min-w-0 basis-full gap-5 border-t border-border-soft pt-4"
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
      {groups.map(({ group, title, services }) => {
        const all = services.every(({ id }) => chosen.has(id));
        return (
          <div key={group} role="group" aria-label={title}>
            <p className="mb-2 flex items-center gap-3 text-[13px] text-muted">
              {title}
              <Button
                variant="plain"
                aria-label={`${all ? "Clear" : "Choose all"}: ${title}`}
                onClick={() => set(services, !all)}
              >
                {all ? "Clear" : "All"}
              </Button>
            </p>
            <div className="flex flex-wrap gap-1.5">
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
          </div>
        );
      })}
      <FreeTimes spans={spans} now={catalogue.now} onChange={setSpans} />
      <p className="max-w-[90ch] text-[13px] text-muted">
        A free time never lifts the lists or a threat. When it ends, what is
        already open can go on for a while: only new connections need a name. A
        VPN, encrypted DNS of the device&rsquo;s own and fixed addresses get
        past the block.
      </p>
      <div className="flex flex-wrap gap-2">
        <SaveOrCancel busy={action.busy} onCancel={() => onDone(false)} />
        <Problem of={action} />
      </div>
    </form>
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
