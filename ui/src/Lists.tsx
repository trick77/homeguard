import { type FormEvent, type ReactNode, useEffect, useState } from "react";

import {
  addList,
  type BlockList,
  deleteList,
  type DomainLookup,
  errorMessage,
  getLists,
  getRules,
  type ListClass,
  lookUpDomain,
  putRules,
  type Rules,
  setListEnabled,
} from "./api";
import {
  formatCompact,
  formatDateTime,
  formatInteger,
  formatRelative,
} from "./format";
import {
  Button,
  Empty,
  ErrorBox,
  PageHead,
  Panel,
  Pill,
  Section,
  Switch,
  usePoll,
} from "./ui";

const pollEvery = 10_000;

const classNames: Record<ListClass, string> = {
  threat: "Threat",
  ads: "Ads & tracking",
};

const count = (n: number, noun: string, format = formatInteger) =>
  `${format(n)} ${noun}${n === 1 ? "" : "s"}`;

export function Lists() {
  const { data, error, reload } = usePoll(
    (signal) => stamped(getLists(signal)),
    pollEvery,
  );
  const enabling = useAction();
  const lists = data?.value;
  const on = lists?.filter((list) => list.enabled) ?? [];
  const recommended = lists?.filter((list) => list.recommended) ?? [];

  async function enableRecommended() {
    await enabling.run(async () => {
      const results = await Promise.allSettled(
        recommended.map((list) => setListEnabled(list.id, true)),
      );
      const failed = results.find((result) => result.status === "rejected");
      if (failed) throw failed.reason;
    });
    // After a failure too: some of them may be on.
    reload();
  }

  const rows = (listClass: ListClass) => {
    const ofClass = lists!.filter((list) => list.class === listClass);
    return (
      <Panel>
        {ofClass.length ? (
          <ul className="rows">
            {ofClass.map((list) => (
              <ListRow
                key={list.id}
                list={list}
                at={data!.at}
                reload={reload}
              />
            ))}
          </ul>
        ) : (
          <Empty>No list here yet.</Empty>
        )}
      </Panel>
    );
  };

  return (
    <>
      {error && <ErrorBox>{errorMessage(error)}</ErrorBox>}
      {!lists ? (
        <PageHead title="Lists" sub={error ? undefined : "Loading …"} />
      ) : on.length ? (
        <PageHead
          title={`${count(on.length, "list")} on, ${count(
            on.reduce((sum, list) => sum + list.rules, 0),
            "rule",
            formatCompact,
          )}.`}
          sub="Lists catch known threats and ads. Ads are blocked silently, threats open an incident."
        />
      ) : (
        <PageHead
          title="No list is on."
          state="warn"
          sub="Nothing is blocked and no threat can be detected."
        />
      )}
      {lists && !on.length && recommended.length > 0 && (
        <Panel padded className="mt-7">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p>Start with the recommended lists.</p>
            <Button
              variant="primary"
              disabled={enabling.busy}
              onClick={() => void enableRecommended()}
            >
              Enable recommended lists
            </Button>
          </div>
        </Panel>
      )}
      <Problem of={enabling} />
      {lists && (
        <>
          <Section title="Threats" lead="A hit opens an incident.">
            {rows("threat")}
          </Section>
          <Section title="Ads & tracking" lead="Blocked silently.">
            {rows("ads")}
          </Section>
        </>
      )}
      <Section title="Own lists" lead="Add a list by URL.">
        <AddList onDone={reload} />
      </Section>
      <Section title="Own domains" lead="Each entry covers its subdomains too.">
        <OwnDomains />
      </Section>
      <Section title="Check a name" lead="See what happens to a domain.">
        <CheckName />
      </Section>
    </>
  );
}

function ListRow({
  list,
  at,
  reload,
}: {
  list: BlockList;
  at: number;
  reload: () => void;
}) {
  const action = useAction();
  const own = list.catalogId === null;
  const name = own ? list.url : list.name;
  const toggle = useSwitch(list.enabled, at, action, {
    send: (enabled) => setListEnabled(list.id, enabled),
    onDone: reload,
  });

  return (
    <li className="items-start">
      <Switch label={`Enable ${name}`} {...toggle} />
      <div className="min-w-0 flex-[1_1_220px]">
        <p className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
          <span className={list.class === "ads" ? "name text-muted" : "name"}>
            {name}
          </span>
          {list.recommended && <Pill variant="muted">recommended</Pill>}
        </p>
        {list.description && (
          <p className="text-[13px] text-muted">{list.description}</p>
        )}
        {!own && <p className="mono name">{host(list.url)}</p>}
        {list.error && (
          <p className="name text-[13px] text-ochre">
            Last download failed: {list.error}
            {list.updatedAt && (
              <>
                {/[.!?]$/.test(list.error) ? " " : ". "}
                The copy from {formatDateTime(list.updatedAt)} stays active.
              </>
            )}
          </p>
        )}
        {own && (
          <div className="mt-1.5">
            <Remove
              name={name}
              question="Remove this list?"
              busy={action.busy}
              onRemove={async () => {
                const done = await action.run(() => deleteList(list.id));
                if (done) reload();
                return done;
              }}
            />
          </div>
        )}
      </div>
      {/* On a narrow page a line of its own, under the name. */}
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 pl-[50px] text-[13px] text-muted max-sm:basis-full sm:pl-0">
        <span className="tabular-nums sm:text-right">
          {count(list.rules, "rule")}
        </span>
        <span className="sm:w-44 sm:text-right">
          {list.updatedAt
            ? `Updated ${formatRelative(list.updatedAt)}`
            : "Not loaded yet"}
        </span>
      </div>
      <Problem of={action} />
    </li>
  );
}

function host(url: string): string {
  return URL.parse(url)?.host || url;
}

function AddList({ onDone }: { onDone: () => void }) {
  const action = useAction();
  const [url, setUrl] = useState("");
  const [listClass, setListClass] = useState<ListClass>("threat");

  async function submit(event: FormEvent) {
    event.preventDefault();
    const address = url.trim();
    if (!/^https?:\/\/\S+$/i.test(address))
      return action.fail(
        "Enter an address that starts with http:// or https://.",
      );
    if (!(await action.run(() => addList(address, listClass)))) return;
    setUrl("");
    onDone();
  }

  return (
    <Panel padded>
      <form
        noValidate
        className="form"
        onSubmit={(event) => void submit(event)}
      >
        <TextField
          label="URL"
          value={url}
          onChange={setUrl}
          placeholder="https://lists.example/my-list.txt"
        />
        <label className="field-label">
          Class
          <select
            className="field"
            value={listClass}
            onChange={(event) => setListClass(event.target.value as ListClass)}
          >
            <option value="threat">{classNames.threat}</option>
            <option value="ads">{classNames.ads}</option>
          </select>
        </label>
        <Button type="submit" variant="primary" disabled={action.busy}>
          Add list
        </Button>
      </form>
      <Problem of={action} />
    </Panel>
  );
}

function OwnDomains() {
  const [rules, setRules] = useState<Rules>();
  const [attempt, setAttempt] = useState(0);
  const [loadError, setLoadError] = useState<string>();
  const action = useAction();

  useEffect(() => {
    const controller = new AbortController();
    getRules(controller.signal).then(
      (loaded) => {
        if (controller.signal.aborted) return;
        setRules(loaded);
        setLoadError(undefined);
      },
      (error) => {
        if (!controller.signal.aborted) setLoadError(errorMessage(error));
      },
    );
    return () => controller.abort();
  }, [attempt]);

  if (!rules)
    return loadError ? (
      <div className="grid justify-items-start gap-3">
        <ErrorBox>{loadError}</ErrorBox>
        <Button onClick={() => setAttempt((n) => n + 1)}>Try again</Button>
      </div>
    ) : (
      <p className="text-muted">Loading …</p>
    );

  // Busy until the rules are read back: the next change sends the full body
  // and must build on this one.
  const change = (next: Rules) =>
    action.run(async () => {
      await putRules(next);
      setRules(next);
      setRules(await getRules());
    });

  const panel = (
    title: string,
    verb: string,
    list: keyof Rules,
    other: keyof Rules,
  ) => (
    <DomainPanel
      title={title}
      verb={verb}
      domains={rules[list]}
      busy={action.busy}
      onAdd={async (domain) =>
        rules[list].includes(domain) ||
        change({
          ...rules,
          [list]: [...rules[list], domain],
          [other]: rules[other].filter((entry) => entry !== domain),
        })
      }
      onRemove={(domain) =>
        void change({
          ...rules,
          [list]: rules[list].filter((entry) => entry !== domain),
        })
      }
    />
  );

  return (
    <>
      <div className="grid gap-4 lg:grid-cols-2">
        {panel("Always allowed", "Allow domain", "allow", "block")}
        {panel("Always blocked", "Block domain", "block", "allow")}
      </div>
      <Problem of={action} />
      <p className="note">Allowed domains win over every list.</p>
    </>
  );
}

function DomainPanel({
  title,
  verb,
  domains,
  busy,
  onAdd,
  onRemove,
}: {
  title: string;
  verb: string;
  domains: string[];
  busy: boolean;
  /** Resolves to whether the domain is on the list now. */
  onAdd: (domain: string) => Promise<boolean>;
  onRemove: (domain: string) => void;
}) {
  const [text, setText] = useState("");
  const [problem, setProblem] = useState<string>();

  async function submit(event: FormEvent) {
    event.preventDefault();
    const domain = text.trim().toLowerCase();
    if (/\s/.test(domain) || !domain.includes("."))
      return setProblem("Enter a domain like shop.example.");
    setProblem(undefined);
    if (await onAdd(domain)) setText("");
  }

  return (
    <Panel title={title} padded>
      <div className="grid gap-4">
        {domains.length ? (
          <ul className="flex flex-wrap gap-2">
            {domains.map((domain) => (
              // A pill never wraps; a long domain has to.
              <li key={domain} className="pill max-w-full whitespace-normal">
                <span className="name min-w-0">{domain}</span>
                <button
                  type="button"
                  aria-label={`Remove ${domain}`}
                  disabled={busy}
                  className="-mr-1.5 size-6 flex-none text-base/none text-muted hover:text-ink"
                  onClick={() => onRemove(domain)}
                >
                  ×
                </button>
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-sm text-muted">No domain yet.</p>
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
            placeholder="shop.example"
          />
          <Button type="submit" disabled={busy}>
            {verb}
          </Button>
        </form>
        {problem && <ErrorBox>{problem}</ErrorBox>}
      </div>
    </Panel>
  );
}

function CheckName() {
  const action = useAction();
  const [text, setText] = useState("");
  const [result, setResult] = useState<DomainLookup>();

  async function submit(event: FormEvent) {
    event.preventDefault();
    const domain = text.trim().toLowerCase();
    setResult(undefined);
    if (!domain) return action.fail("Enter a name to check.");
    await action.run(async () => setResult(await lookUpDomain(domain)));
  }

  return (
    <Panel padded>
      <form
        noValidate
        className="form"
        onSubmit={(event) => void submit(event)}
      >
        <TextField
          label="Name"
          value={text}
          onChange={setText}
          placeholder="shop.example"
        />
        <Button type="submit" disabled={action.busy}>
          Check
        </Button>
      </form>
      <div role="status">
        {result && (
          <p className="mt-4 flex flex-wrap items-center gap-x-3 gap-y-1">
            <span className="name min-w-0">{verdict(result)}</span>
            {result.blocked && result.class && (
              <Pill variant={result.class === "threat" ? "bad" : "muted"}>
                {classNames[result.class]}
              </Pill>
            )}
          </p>
        )}
      </div>
      <Problem of={action} />
    </Panel>
  );
}

function verdict({ domain, blocked, rule, source }: DomainLookup): string {
  if (blocked) {
    // The backend calls the owner's own rules "block".
    const by = source === "block" ? "your own domains" : source;
    return `${domain} is blocked by ${by} (rule ${rule})`;
  }
  return rule
    ? `${domain} is always allowed.`
    : `${domain} is not on any list.`;
}

/* Shared with Settings. */

export function TextField({
  label,
  value,
  onChange,
  placeholder,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
}) {
  return (
    <label className="field-label grow">
      {label}
      <input
        type="text"
        className="field"
        autoComplete="off"
        autoCapitalize="none"
        spellCheck={false}
        placeholder={placeholder}
        value={value}
        onChange={(event) => onChange(event.target.value)}
      />
    </label>
  );
}

/** "Remove", then the question with Yes and No in its place. */
export function Remove({
  name,
  question,
  busy,
  onRemove,
}: {
  name: string;
  question: string;
  busy: boolean;
  /** Resolves to whether it is gone. */
  onRemove: () => Promise<boolean>;
}) {
  const [step, setStep] = useState<"idle" | "asking" | "declined" | "gone">(
    "idle",
  );
  if (step === "idle" || step === "declined")
    return (
      <Button
        variant="plain"
        aria-label={`Remove ${name}`}
        // The button that had the focus is gone.
        autoFocus={step === "declined"}
        disabled={busy}
        onClick={() => setStep("asking")}
      >
        Remove
      </Button>
    );
  const disabled = busy || step === "gone";
  return (
    <span className="inline-flex flex-wrap items-center gap-2">
      <span className="text-[13px] text-ink-dim">{question}</span>
      <Button
        variant="plain"
        disabled={disabled}
        onClick={async () => {
          if (await onRemove()) setStep("gone");
        }}
      >
        Yes
      </Button>
      <Button
        variant="plain"
        autoFocus
        disabled={disabled}
        onClick={() => setStep("declined")}
      >
        No
      </Button>
    </span>
  );
}

export interface Action {
  busy: boolean;
  problem: string | undefined;
  /** Shows a problem found before anything was sent. */
  fail: (problem: string) => void;
  /** Resolves to whether fn went through; if not, problem says why. */
  run: (fn: () => Promise<unknown>) => Promise<boolean>;
}

/** One call at a time and what went wrong with the last one. */
export function useAction(): Action {
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string>();
  return {
    busy,
    problem,
    fail: setProblem,
    run: async (fn) => {
      setBusy(true);
      setProblem(undefined);
      try {
        await fn();
        return true;
      } catch (error) {
        setProblem(errorMessage(error));
        return false;
      } finally {
        setBusy(false);
      }
    },
  };
}

/** On a line of its own, in a row as well. */
export function Problem({ of }: { of: Action }): ReactNode {
  return (
    of.problem && (
      <div className="mt-3 basis-full">
        <ErrorBox>{of.problem}</ErrorBox>
      </div>
    )
  );
}

let ticks = 0;

/** The answer with the moment it was asked for, on useSwitch's clock. */
export async function stamped<T>(
  answer: Promise<T>,
): Promise<{ value: T; at: number }> {
  const at = ++ticks;
  return { value: await answer, at };
}

/**
 * A switch that moves at once and goes back when the call fails. An answer
 * asked for before the call was through still holds the old state: until a
 * later one arrives, the switch shows what was sent.
 */
export function useSwitch(
  enabled: boolean,
  /** Of the answer enabled comes from. */
  at: number,
  action: Action,
  {
    send,
    onDone,
  }: { send: (enabled: boolean) => Promise<void>; onDone: () => void },
) {
  const [sent, setSent] = useState<{ enabled: boolean; doneAt: number }>();
  return {
    checked: sent && at < sent.doneAt ? sent.enabled : enabled,
    disabled: action.busy,
    onChange: async (next: boolean) => {
      setSent({ enabled: next, doneAt: Infinity });
      if (await action.run(() => send(next))) {
        setSent({ enabled: next, doneAt: ++ticks });
        onDone();
      } else setSent(undefined);
    },
  };
}
