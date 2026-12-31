import { type FormEvent, useEffect, useRef, useState } from "react";

import {
  addDnsRoute,
  changeDnsRoute,
  deleteDnsRoute,
  type DnsRoute,
  errorMessage,
  getDnsRoutes,
  getLists,
  type NewDnsRoute,
  orderDnsRoutes,
} from "./api";
import { formatDateTime, formatInteger, formatRelative } from "./format";
import {
  Button,
  Empty,
  ErrorBox,
  Panel,
  Pill,
  Problem,
  Remove,
  SaveOrCancel,
  stamped,
  Switch,
  TextArea,
  TextField,
  useAction,
  usePoll,
} from "./ui";

const pollEvery = 10_000;

/** What the template picks: the catalogue's list of adult sites. */
const sensitiveList = "oisd-nsfw";

/** What the form starts with, for one that is not stored yet. */
interface Template {
  name: string;
  /** Of the list that is picked, by its catalogue id. */
  catalogId?: string;
}

/**
 * Names that are asked elsewhere. The order counts: the first route that fits a
 * name is the one it takes.
 */
export function DnsRoutes({
  restored,
}: {
  /** How many restores there were: each has changed the routes. */
  restored: number;
}) {
  const { data, error, reload } = usePoll(
    (signal) => stamped(getDnsRoutes(signal)),
    pollEvery,
  );
  useEffect(() => {
    if (restored) reload();
  }, [restored, reload]);
  const action = useAction();
  // Shown until an answer asked for after it was saved arrives.
  const [sent, setSent] = useState<{ ids: number[]; at: number }>();
  const [open, setOpen] = useState<Template | number>();

  const routes =
    data && sent && data.at < sent.at
      ? [...data.value].sort((a, b) => place(sent.ids, a) - place(sent.ids, b))
      : data?.value;

  async function move(from: number, to: number) {
    const ids = routes!.map(({ id }) => id);
    ids.splice(to, 0, ...ids.splice(from, 1));
    setSent({ ids, at: Infinity });
    const done = await action.run(async () => {
      await orderDnsRoutes(ids);
      const { at } = await stamped(Promise.resolve());
      setSent({ ids, at });
    });
    if (!done) setSent(sent);
    // After a failure too: the routes may have changed elsewhere.
    reload();
  }

  const close = (changed: boolean) => {
    setOpen(undefined);
    if (changed) reload();
  };

  return (
    <>
      {error && <ErrorBox>{errorMessage(error)}</ErrorBox>}
      {routes && (
        <Panel
          title="DNS routes"
          note="Names on these lists are asked elsewhere, so no single resolver sees everything."
        >
          {routes.length > 0 ? (
            <ol className="rows">
              {routes.map((route, index) => (
                <RouteRow
                  key={route.id}
                  route={route}
                  index={index}
                  count={routes.length}
                  busy={action.busy}
                  editing={open === route.id}
                  onEdit={() =>
                    setOpen(open === route.id ? undefined : route.id)
                  }
                  onClose={close}
                  onMove={(to) => void move(index, to)}
                  onRemove={async () => {
                    const done = await action.run(() =>
                      deleteDnsRoute(route.id),
                    );
                    if (done) reload();
                    return done;
                  }}
                />
              ))}
            </ol>
          ) : (
            typeof open !== "object" && (
              <Empty>
                No route yet: every name goes to the upstreams above.
              </Empty>
            )
          )}
          <div className="pad border-t border-border-soft">
            {typeof open === "object" ? (
              <RouteForm template={open} onClose={close} />
            ) : (
              <div className="flex flex-wrap gap-2">
                <Button onClick={() => setOpen({ name: "" })}>Add route</Button>
                {routes.length === 0 && (
                  <Button
                    onClick={() =>
                      setOpen({
                        name: "Sensitive sites",
                        catalogId: sensitiveList,
                      })
                    }
                  >
                    Start with sensitive sites
                  </Button>
                )}
              </div>
            )}
            <p className="note">
              A route counts for every profile, but a name a profile blocks is
              asked nowhere. When none of a route&apos;s resolvers answers, its
              names do not resolve: they never go to the upstreams above. A
              routed name still shows in the query log, and when it raises a
              signal, the registry lookup and the model see it too.
            </p>
          </div>
        </Panel>
      )}
      <Problem of={action} />
    </>
  );
}

/** One that ids does not know yet goes last, as on the server. */
const place = (ids: number[], { id }: DnsRoute) =>
  ids.includes(id) ? ids.indexOf(id) : ids.length;

function RouteRow({
  route,
  index,
  count,
  busy,
  editing,
  onEdit,
  onClose,
  onMove,
  onRemove,
}: {
  route: DnsRoute;
  index: number;
  count: number;
  busy: boolean;
  editing: boolean;
  onEdit: () => void;
  onClose: (changed: boolean) => void;
  onMove: (to: number) => void;
  onRemove: () => Promise<boolean>;
}) {
  const { name, domains, lists, upstreams, failedSince, noEffect } = route;
  const opener = useRef<HTMLButtonElement>(null);
  return (
    <li className="items-start">
      <div className="min-w-0 flex-[1_1_260px]">
        <p className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
          <span className="text-muted tabular-nums">{index + 1}</span>
          <span className="name min-w-0">{name}</span>
          {failedSince && (
            <span title={formatDateTime(failedSince)}>
              <Pill variant="warn">Not answering</Pill>
            </span>
          )}
        </p>
        <p className="name text-[13px] text-muted">
          {[...lists.map((list) => list.name), ...shortened(domains)].join(
            ", ",
          )}
        </p>
        <p className="mono name">
          {upstreams.map(({ address }) => address).join(", ")}
        </p>
        <Hints route={route} />
        {noEffect && (
          <p className="text-[13px] text-ochre">
            Blocked in every profile, this route has no effect.
          </p>
        )}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {count > 1 && (
          <>
            <Button
              variant="plain"
              aria-label={`Move up route ${name}`}
              disabled={busy || index === 0}
              onClick={() => onMove(index - 1)}
            >
              Move up
            </Button>
            <Button
              variant="plain"
              aria-label={`Move down route ${name}`}
              disabled={busy || index === count - 1}
              onClick={() => onMove(index + 1)}
            >
              Move down
            </Button>
          </>
        )}
        <button
          ref={opener}
          type="button"
          className="btn plain"
          aria-label={`Edit route ${name}`}
          aria-expanded={editing}
          onClick={onEdit}
        >
          Edit
        </button>
        <Remove
          name={`route ${name}`}
          question="Remove this route?"
          busy={busy}
          onRemove={onRemove}
        />
      </div>
      {editing && (
        <div className="basis-full pt-3">
          <RouteForm
            route={route}
            onClose={(changed) => {
              onClose(changed);
              // The field that had the focus is gone.
              opener.current?.focus();
            }}
          />
        </div>
      )}
    </li>
  );
}

const shownDomains = 5;

function shortened(domains: string[]): string[] {
  if (domains.length <= shownDomains) return domains;
  return [
    ...domains.slice(0, shownDomains),
    `${formatInteger(domains.length - shownDomains)} more`,
  ];
}

/** What keeps the route from doing what the owner may expect. */
function Hints({
  route: { domains, lists, upstreams, failedSince, noEffect },
}: {
  route: DnsRoute;
}) {
  const usual = upstreams.filter((upstream) => upstream.usual);
  const hints = [
    failedSince &&
      `The resolvers of this route stopped answering ${formatRelative(failedSince)}: its names do not resolve.`,
    domains.length + lists.length === 0 &&
      "Its lists are gone, so it is for no name: all go to the usual upstreams.",
    ...lists
      .filter(({ unfit }) => unfit)
      .map(
        ({ name }) =>
          `${name} is no longer an ads & tracking list: its names go to the usual upstreams.`,
      ),
    ...lists
      .filter(({ loaded, unfit }) => !loaded && !unfit)
      .map(
        ({ name, error }) =>
          `${name} is not loaded yet${error && ` (${error})`}: its names go to the usual upstreams until it is.`,
      ),
    usual.length > 0 &&
      `${usual.map(({ address }) => address).join(", ")} is an upstream for all other names too, so it sees both.`,
  ].filter(Boolean);
  return (
    <>
      {hints.map((hint) => (
        <p key={String(hint)} className="name text-[13px] text-ochre">
          {hint}
        </p>
      ))}
      {!noEffect &&
        lists
          .filter(({ blockedIn }) => blockedIn.length > 0)
          .map(({ id, name, blockedIn }) => (
            <p key={id} className="name text-[13px] text-muted">
              {name} is blocked in: {blockedIn.join(", ")}
            </p>
          ))}
    </>
  );
}

type FormUpstream = NewDnsRoute["upstreams"][number] & { shown: string };

function RouteForm({
  route,
  template,
  onClose,
}: {
  /** The one to change; without it a new one is added. */
  route?: DnsRoute;
  template?: Template;
  onClose: (changed: boolean) => void;
}) {
  const action = useAction();
  const { data: all, error } = usePoll(getLists, pollEvery);
  // No threats or exceptions, unless one became that: it has to be taken out.
  const lists = all?.filter(
    (list) =>
      list.class === "nuisance" ||
      route?.lists.some(({ id }) => id === list.id),
  );
  const [name, setName] = useState(route?.name ?? template?.name ?? "");
  const [domains, setDomains] = useState(route?.domains.join("\n") ?? "");
  // undefined: not touched, so the template's list still counts.
  const [picked, setPicked] = useState<number[] | undefined>(
    route?.lists.map(({ id }) => id),
  );
  const [upstreams, setUpstreams] = useState<FormUpstream[]>(
    route?.upstreams.map(({ id, address }) => ({ id, shown: address })) ?? [],
  );
  const [address, setAddress] = useState("");
  const [touched, setTouched] = useState(false);

  const chosen =
    picked ??
    lists
      ?.filter((list) => list.catalogId === template?.catalogId)
      .map(({ id }) => id) ??
    [];

  const edit = <T,>(set: (value: T) => void) => {
    return (value: T) => {
      setTouched(true);
      action.fail(undefined);
      set(value);
    };
  };

  /** With what is typed but not added yet: it would be lost silently. */
  const withTyped = (): FormUpstream[] => {
    const typed = address.trim();
    return typed ? [...upstreams, { address: typed, shown: typed }] : upstreams;
  };

  async function submit(event: FormEvent) {
    event.preventDefault();
    const names = domains.split(/[\s,]+/).filter(Boolean);
    const asked = withTyped();
    if (!name.trim()) return action.fail("Enter a name.");
    if (!names.length && !chosen.length)
      return action.fail("Choose a list or enter a domain.");
    if (!asked.length) return action.fail("Enter a resolver.");
    const wanted: NewDnsRoute = {
      name: name.trim(),
      domains: names,
      lists: chosen,
      upstreams: asked.map((upstream) =>
        "id" in upstream ? { id: upstream.id } : { address: upstream.address },
      ),
    };
    const done = await action.run(() =>
      route ? changeDnsRoute(route.id, wanted) : addDnsRoute(wanted),
    );
    if (done) onClose(true);
  }

  return (
    <form
      noValidate
      className="grid gap-4"
      aria-label={route ? `Route ${route.name}` : "New route"}
      onSubmit={(event) => void submit(event)}
    >
      <div className="form">
        <TextField
          label="Route name"
          autoFocus
          value={name}
          onChange={edit(setName)}
        />
      </div>
      <fieldset className="min-w-0">
        <legend className="text-[13px] text-muted">Lists</legend>
        {error && <ErrorBox>{errorMessage(error)}</ErrorBox>}
        {!lists && !error && <p className="text-muted">Loading …</p>}
        <ul className="mt-1.5 grid gap-2 sm:grid-cols-2">
          {lists?.map(({ id, name: listName }) => (
            <li key={id} className="flex min-w-0 items-center gap-2.5">
              <Switch
                label={`Route ${listName}`}
                checked={chosen.includes(id)}
                onChange={edit((on: boolean) =>
                  setPicked(
                    on ? [...chosen, id] : chosen.filter((c) => c !== id),
                  ),
                )}
              />
              <span className="name min-w-0">{listName}</span>
            </li>
          ))}
        </ul>
        <p className="note">
          A list need not block in any profile. One of your own is added under
          Lists, in the class Ads &amp; tracking.
        </p>
      </fieldset>
      <label className="field-label">
        Domains, one per line, each with everything below it
        <TextArea
          rows={3}
          placeholder="clinic.example"
          value={domains}
          onChange={edit(setDomains)}
        />
      </label>
      <fieldset className="min-w-0">
        <legend className="text-[13px] text-muted">
          Resolvers, asked in this order
        </legend>
        {upstreams.length > 0 && (
          <ol className="mt-1.5 grid gap-1.5">
            {upstreams.map((upstream, index) => (
              <li
                key={"id" in upstream ? upstream.id : upstream.address}
                className="flex flex-wrap items-center gap-x-3 gap-y-1"
              >
                <span className="text-muted tabular-nums">{index + 1}</span>
                <span className="mono name min-w-0">{upstream.shown}</span>
                {index > 0 && (
                  <Button
                    variant="plain"
                    aria-label={`Move up resolver ${index + 1}, ${upstream.shown}`}
                    onClick={() =>
                      edit(setUpstreams)([
                        ...upstreams.slice(0, index - 1),
                        upstream,
                        upstreams[index - 1]!,
                        ...upstreams.slice(index + 1),
                      ])
                    }
                  >
                    Move up
                  </Button>
                )}
                <Button
                  variant="plain"
                  aria-label={`Take out resolver ${index + 1}, ${upstream.shown}`}
                  onClick={() =>
                    edit(setUpstreams)(upstreams.filter((u) => u !== upstream))
                  }
                >
                  Take out
                </Button>
              </li>
            ))}
          </ol>
        )}
        <div className="form mt-2">
          <TextField
            label="Resolver address"
            placeholder="tls://192.0.2.1"
            value={address}
            onChange={edit(setAddress)}
          />
          <Button
            disabled={
              !address.trim() ||
              // Twice the same is refused by the server too.
              upstreams.some(
                (u) => "address" in u && u.address === address.trim(),
              )
            }
            onClick={() => {
              setUpstreams(withTyped());
              setAddress("");
            }}
          >
            Add another
          </Button>
        </div>
        <p className="note">
          Encrypted only: tls://192.0.2.1 or https://192.0.2.1/dns-query, by IP
          address. A second one keeps the names resolving when the first fails.
          A new one is saved only if it answers.
        </p>
      </fieldset>
      <div className="flex flex-wrap gap-2">
        <SaveOrCancel
          name={route ? `Route ${route.name}` : "Add route"}
          busy={action.busy}
          dirty={touched}
          onCancel={() => onClose(false)}
        />
      </div>
      <Problem of={action} />
    </form>
  );
}
