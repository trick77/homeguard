import {
  type ChangeEvent,
  type FormEvent,
  useEffect,
  useRef,
  useState,
} from "react";

import {
  addDecoy,
  addList,
  addRewrite,
  type BlockList,
  type Decoy,
  decoys,
  deleteList,
  deleteRewrite,
  type DomainLookup,
  errorMessage,
  getListContent,
  getLists,
  getPolicies,
  getRewrites,
  getRules,
  type ListClass,
  lookUpDomain,
  type Policy,
  putRules,
  refreshList,
  removeDecoy,
  renameList,
  type Rewrite,
  type Rules,
  setListContent,
  setListEnabled,
  setPolicyList,
} from "./api";
import { StatusLine } from "./figures";
import {
  formatCompact,
  formatDateTime,
  formatInteger,
  formatRelative,
  formatUntil,
} from "./format";
import {
  type Action,
  Button,
  Empty,
  ErrorBox,
  PageHead,
  Panel,
  Pill,
  Problem,
  Remove,
  Section,
  Seg,
  stamped,
  Switch,
  TextArea,
  TextField,
  useAction,
  usePoll,
  useSwitch,
} from "./ui";

const pollEvery = 10_000;

const classNames: Record<ListClass, string> = {
  threat: "Threat",
  ads: "Ads & tracking",
  allow: "Exceptions",
  resolvers: "Encrypted DNS",
  engines: "Search engines",
};

/** What the server takes of a pasted list. */
const maxContentBytes = 2 * 1024 * 1024;

/** What is wrong with a pasted list, if anything. */
function contentProblem(content: string): string | undefined {
  if (!content.trim()) return "Paste the list or choose a file.";
  if (new Blob([content.trim()]).size > maxContentBytes)
    return "The list is larger than 2 MiB.";
}

const count = (n: number, noun: string, format = formatInteger) =>
  `${format(n)} ${noun}${n === 1 ? "" : "s"}`;

export function Lists() {
  const { data, error, reload } = usePoll(
    // Together: without the profiles a list's switch would be the wrong one.
    (signal) => stamped(Promise.all([getLists(signal), getPolicies(signal)])),
    pollEvery,
  );
  const enabling = useAction();
  const [lists, policies = []] = data?.value ?? [];
  const on = lists?.filter((list) => list.enabled) ?? [];
  // The other classes only add to a profile's switches or make exceptions.
  const blocking = on.some(
    (list) => list.class === "ads" || list.class === "threat",
  );
  const onlyExceptions =
    on.length > 0 && on.every((list) => list.class === "allow");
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
                policies={policies}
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
      ) : blocking ? (
        <PageHead
          title="Lists"
          lead={`${count(on.length, "list")} on, ${count(
            on.reduce((sum, list) => sum + list.rules, 0),
            "rule",
            formatCompact,
          )}.`}
          sub="Lists catch known threats and ads. Ads are blocked silently, threats open an incident."
        />
      ) : (
        <>
          <PageHead title="Lists" />
          <div className="status">
            <StatusLine
              state="warn"
              title={
                onlyExceptions
                  ? "Only exceptions are on"
                  : on.length
                    ? "No threat or ads list is on"
                    : "No list is on"
              }
            >
              {on.length && !onlyExceptions
                ? "No ads are blocked and no threat can be detected"
                : "Nothing is blocked and no threat can be detected"}
            </StatusLine>
          </div>
        </>
      )}
      {lists && !blocking && recommended.length > 0 && (
        <Panel padded className="mt-4">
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
          <Section
            title="Exceptions"
            lead="Names on these lists are never blocked as ads. Threat lists still apply."
          >
            {rows("allow")}
          </Section>
          <Section
            title="Encrypted DNS"
            lead={
              'Adds resolver names to what profiles with "DNS stays here" refuse; no effect elsewhere, and no signal.'
            }
          >
            {rows("resolvers")}
          </Section>
          <Section
            title="Search engines"
            lead={
              'Adds engines to what profiles with Safe Search block, but never a provider Safe Search redirects: use "Always blocked" for that.'
            }
          >
            {rows("engines")}
          </Section>
        </>
      )}
      <Section title="Own lists" lead="Add a list by URL, or paste one.">
        <AddList onDone={reload} />
      </Section>
      <Section title="Own domains" lead="Each entry covers its subdomains too.">
        <OwnDomains profiles={policies.length > 1} />
      </Section>
      <Section
        title="Rewrites"
        lead="Answer a name yourself. *.name covers everything below it."
      >
        <Rewrites />
      </Section>
      <Section
        title="Decoy names"
        lead="Names nothing should ever ask for. A device that does opens an incident at once."
      >
        <Decoys />
      </Section>
      <Section title="Check a name" lead="See what happens to a domain.">
        <CheckName policies={policies} />
      </Section>
    </>
  );
}

/** With its profile's name beside it, which switches it as well. */
function ProfileSwitch({
  list,
  policy,
  at,
  action,
  reload,
}: {
  list: BlockList;
  policy: Policy;
  at: number;
  action: Action;
  reload: () => void;
}) {
  const toggle = useSwitch(list.policies.includes(policy.id), at, action, {
    send: (enabled) => setPolicyList(policy.id, list.id, enabled),
    onDone: reload,
  });
  return (
    <label className="inline-flex max-w-full min-w-0 items-center gap-2 text-[13px] text-ink-dim">
      <Switch label={`Enable ${list.name} for ${policy.name}`} {...toggle} />
      <span className="name min-w-0">{policy.name}</span>
    </label>
  );
}

/** Most downloads are through by then. */
const firstLook = 2_000;
/** A download that fails as the last one did changes nothing to wait for. */
const giveUpAfter = 30_000;

/** "Update now", pending until the answers of reload show the download. */
function UpdateNow({
  list,
  action,
  reload,
}: {
  list: BlockList;
  action: Action;
  reload: () => void;
}) {
  /** As the list was before the download. */
  const [before, setBefore] =
    useState<Pick<BlockList, "updatedAt" | "error">>();
  if (
    before &&
    (before.updatedAt !== list.updatedAt || before.error !== list.error)
  )
    setBefore(undefined);

  useEffect(() => {
    if (!before) return;
    // After the first look the page's own polling goes on.
    const look = window.setTimeout(reload, firstLook);
    const giveUp = window.setTimeout(() => setBefore(undefined), giveUpAfter);
    return () => {
      window.clearTimeout(look);
      window.clearTimeout(giveUp);
    };
  }, [before, reload]);

  return (
    <Button
      variant="plain"
      aria-label={`${before ? "Updating" : "Update now"}: ${list.name}`}
      disabled={action.busy || before !== undefined}
      onClick={async () => {
        setBefore({ updatedAt: list.updatedAt, error: list.error });
        if (!(await action.run(() => refreshList(list.id))))
          setBefore(undefined);
      }}
    >
      {before ? "Updating …" : "Update now"}
    </Button>
  );
}

function ListRow({
  list,
  policies,
  at,
  reload,
}: {
  list: BlockList;
  policies: Policy[];
  at: number;
  reload: () => void;
}) {
  const action = useAction();
  const own = list.catalogId === null;
  const { name } = list;
  const [editing, setEditing] = useState<"name" | "content">();
  const opener = useRef<HTMLButtonElement>(null);

  const editButton = (what: "name" | "content", label: string) => (
    <Button
      variant="plain"
      aria-label={`${label} ${name}`}
      aria-expanded={editing === what}
      onClick={(event) => {
        opener.current = event.currentTarget;
        setEditing(editing === what ? undefined : what);
      }}
    >
      {label}
    </Button>
  );
  const edited = (changed: boolean) => {
    setEditing(undefined);
    // The field that had the focus is gone.
    opener.current?.focus();
    if (changed) reload();
  };
  const toggle = useSwitch(list.enabled, at, action, {
    send: (enabled) => setListEnabled(list.id, enabled),
    onDone: reload,
  });
  // The server refuses it for a list that is off, so both have to say on.
  const updatable = !list.pasted && list.enabled && toggle.checked;
  // A profile cannot choose lists of the other classes.
  const perProfile =
    (list.class === "ads" || list.class === "allow") && policies.length > 1;

  return (
    <li className="items-start">
      {!perProfile && <Switch label={`Enable ${name}`} {...toggle} />}
      <div className="min-w-0 flex-[1_1_220px]">
        <p className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
          <span
            className={
              list.class === "ads" && !toggle.checked
                ? "name text-muted"
                : "name"
            }
          >
            {name}
          </span>
          {list.recommended && <Pill variant="muted">recommended</Pill>}
        </p>
        {list.description && (
          <p className="text-[13px] text-muted">{list.description}</p>
        )}
        {/* A derived name begins with the host. */}
        {(list.pasted || !own || !name.startsWith(host(list.url))) && (
          <p className="mono name">{list.pasted ? "Pasted" : host(list.url)}</p>
        )}
        {list.error && (
          <p className="name text-[13px] text-ochre">
            {!list.pasted && "Last download failed: "}
            {list.error}
            {!list.pasted && toggle.checked && list.updatedAt && (
              <>
                {/[.!?]$/.test(list.error) ? " " : ". "}
                The copy from {formatDateTime(list.updatedAt)} stays active.
              </>
            )}
          </p>
        )}
        {(own || updatable) && (
          <div className="mt-1.5 flex flex-wrap items-center gap-2">
            {updatable && (
              <UpdateNow list={list} action={action} reload={reload} />
            )}
            {own && (
              <>
                {editButton("name", "Rename")}
                {list.pasted && editButton("content", "Edit")}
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
              </>
            )}
          </div>
        )}
      </div>
      {/* On a narrow page a line of its own, under the name. */}
      <div
        className={`flex flex-wrap items-start gap-x-4 gap-y-1 text-[13px] text-muted max-sm:basis-full ${perProfile ? "" : "max-sm:pl-[50px]"}`}
      >
        <span className="tabular-nums sm:text-right">
          {count(list.rules, "rule")}
        </span>
        <span className="sm:w-52 sm:text-right">
          {list.publishedAt && (
            <span
              className="block text-ink-dim"
              title={formatDateTime(list.publishedAt)}
            >
              Source updated {formatRelative(list.publishedAt)}
            </span>
          )}
          {list.updatedAt ? (
            <span className="block" title={formatDateTime(list.updatedAt)}>
              {list.pasted ? "Changed" : "Downloaded"}{" "}
              {formatRelative(list.updatedAt)}
            </span>
          ) : (
            !list.pasted && "Not loaded yet"
          )}
        </span>
      </div>
      {perProfile && (
        <div
          role="group"
          aria-label={`Profiles that use ${name}`}
          className="flex basis-full flex-wrap gap-x-5 gap-y-2"
        >
          {policies.map((policy) => (
            <ProfileSwitch
              key={policy.id}
              list={list}
              policy={policy}
              at={at}
              action={action}
              reload={reload}
            />
          ))}
        </div>
      )}
      {editing === "name" && <RenameList list={list} onDone={edited} />}
      {editing === "content" && <EditList list={list} onDone={edited} />}
      <Problem of={action} />
    </li>
  );
}

interface EditProps {
  list: BlockList;
  onDone: (changed: boolean) => void;
}

function RenameList({ list, onDone }: EditProps) {
  const action = useAction();
  const [name, setName] = useState(list.name);

  async function submit(event: FormEvent) {
    event.preventDefault();
    const next = name.trim();
    // A derived name must not become a fixed one unasked.
    if (next === list.name) return onDone(false);
    if (await action.run(() => renameList(list.id, next))) onDone(true);
  }

  return (
    <form
      noValidate
      className="form basis-full"
      onSubmit={(event) => void submit(event)}
    >
      <TextField
        label="New name, empty for the automatic one"
        autoFocus
        value={name}
        onChange={setName}
      />
      <SaveOrCancel busy={action.busy} onCancel={() => onDone(false)} />
      <Problem of={action} />
    </form>
  );
}

function EditList({ list, onDone }: EditProps) {
  const action = useAction();
  const [content, setContent] = useState<string>();
  const [loadError, setLoadError] = useState<string>();

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    getListContent(list.id, signal).then(
      (loaded) => {
        if (!signal.aborted) setContent(loaded);
      },
      (error) => {
        if (!signal.aborted) setLoadError(errorMessage(error));
      },
    );
    return () => controller.abort();
  }, [list.id]);

  if (content === undefined)
    return (
      <div className="basis-full">
        {loadError ? (
          <ErrorBox>{loadError}</ErrorBox>
        ) : (
          <p className="text-[13px] text-muted">Loading …</p>
        )}
      </div>
    );

  async function submit(event: FormEvent) {
    event.preventDefault();
    const problem = contentProblem(content!);
    if (problem) return action.fail(problem);
    if (await action.run(() => setListContent(list.id, content!))) onDone(true);
  }

  return (
    <form
      noValidate
      className="form basis-full"
      onSubmit={(event) => void submit(event)}
    >
      <ContentField autoFocus value={content} onChange={setContent} />
      <SaveOrCancel busy={action.busy} onCancel={() => onDone(false)} />
      <Problem of={action} />
    </form>
  );
}

export function SaveOrCancel({
  busy,
  onCancel,
}: {
  busy: boolean;
  onCancel: () => void;
}) {
  return (
    <>
      <Button type="submit" variant="primary" disabled={busy}>
        Save
      </Button>
      <Button disabled={busy} onClick={onCancel}>
        Cancel
      </Button>
    </>
  );
}

/** A pasted list's text, on lines of its own in a form. */
function ContentField({
  value,
  onChange,
  autoFocus,
}: {
  value: string;
  onChange: (value: string) => void;
  autoFocus?: boolean;
}) {
  return (
    <label className="field-label basis-full">
      List, one entry per line
      <TextArea
        rows={8}
        autoFocus={autoFocus}
        placeholder={"ads.example\n||tracker.example^"}
        value={value}
        onChange={onChange}
      />
    </label>
  );
}

function host(url: string): string {
  return URL.parse(url)?.host || url;
}

const sources = [
  { value: "url", label: "From a URL" },
  { value: "content", label: "Paste or upload" },
] as const;

function AddList({ onDone }: { onDone: () => void }) {
  const action = useAction();
  const [source, setSource] = useState<"url" | "content">("url");
  const [url, setUrl] = useState("");
  const [content, setContent] = useState("");
  const [name, setName] = useState("");
  const [listClass, setListClass] = useState<ListClass>("threat");

  async function submit(event: FormEvent) {
    event.preventDefault();
    const address = url.trim();
    const problem =
      source === "content"
        ? contentProblem(content)
        : /^https?:\/\/\S+$/i.test(address)
          ? undefined
          : "Enter an address that starts with http:// or https://.";
    if (problem) return action.fail(problem);
    const added = await action.run(() =>
      addList({
        ...(source === "content" ? { content } : { url: address }),
        class: listClass,
        ...(name.trim() && { name: name.trim() }),
      }),
    );
    if (!added) return;
    setUrl("");
    setContent("");
    setName("");
    onDone();
  }

  async function choose(event: ChangeEvent<HTMLInputElement>) {
    const input = event.currentTarget;
    const file = input.files?.[0];
    if (!file) return;
    if (file.size > maxContentBytes)
      action.fail("The file is larger than 2 MiB.");
    else await action.run(async () => setContent(await file.text()));
    // Else the same file cannot be chosen again.
    input.value = "";
  }

  return (
    <Panel padded>
      <form
        noValidate
        className="form"
        onSubmit={(event) => void submit(event)}
      >
        <div className="basis-full">
          <Seg
            label="Source"
            options={sources}
            value={source}
            onChange={(next) => {
              setSource(next);
              // It was about the field that goes.
              action.fail(undefined);
            }}
          />
        </div>
        {source === "url" ? (
          <TextField
            label="URL"
            value={url}
            onChange={setUrl}
            placeholder="https://lists.example/my-list.txt"
          />
        ) : (
          <>
            <ContentField value={content} onChange={setContent} />
            <div className="flex basis-full flex-wrap items-center gap-x-3 gap-y-1 text-[13px] text-muted">
              <label className="btn relative cursor-pointer text-ink focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-accent-strong">
                Choose file
                <input
                  type="file"
                  className="sr-only"
                  accept=".txt,.list,.hosts,text/plain"
                  onChange={(event) => void choose(event)}
                />
              </label>
              Fills the field above, up to 2 MiB.
            </div>
          </>
        )}
        <TextField label="Name (optional)" value={name} onChange={setName} />
        <label className="field-label">
          Class
          <select
            className="field"
            value={listClass}
            onChange={(event) => setListClass(event.target.value as ListClass)}
          >
            <option value="threat">{classNames.threat}</option>
            <option value="ads">{classNames.ads}</option>
            <option value="allow">{classNames.allow}</option>
            <option value="resolvers">{classNames.resolvers}</option>
            <option value="engines">{classNames.engines}</option>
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

function OwnDomains({
  profiles,
}: {
  /** There are several, each with domains of its own. */
  profiles: boolean;
}) {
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

  // A change sends the full body: it builds on the rules as they are now, or
  // one written elsewhere meanwhile (an incident's "Allow name") is lost.
  const change = (apply: (current: Rules) => Rules) =>
    action.run(async () => {
      const next = apply(await getRules());
      await putRules(next);
      setRules(next);
      setRules(await getRules());
    });

  return (
    <>
      <DomainPanels rules={rules} busy={action.busy} change={change} />
      <Problem of={action} />
      <p className="note">
        Allowed domains win over every list.
        {profiles &&
          " Both count for every profile, but a profile's own domains win over them."}
      </p>
    </>
  );
}

/** What is always allowed and what is always blocked, side by side. */
export function DomainPanels({
  rules,
  busy,
  change,
}: {
  rules: Rules;
  busy: boolean;
  /** Resolves to whether the changed rules were stored. */
  change: (apply: (current: Rules) => Rules) => Promise<boolean>;
}) {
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
      busy={busy}
      onAdd={(domain) =>
        change((current) => ({
          ...current,
          [list]: current[list].includes(domain)
            ? current[list]
            : [...current[list], domain],
          [other]: current[other].filter((entry) => entry !== domain),
        }))
      }
      onRemove={(domain) =>
        void change((current) => ({
          ...current,
          [list]: current[list].filter((entry) => entry !== domain),
        }))
      }
    />
  );

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      {panel("Always allowed", "Allow domain", "allow", "block")}
      {panel("Always blocked", "Block domain", "block", "allow")}
    </div>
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
    // As the backend writes it, or it is not found on the other list and stays
    // on both.
    const domain = text.trim().toLowerCase().replace(/\.$/, "");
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

function Rewrites() {
  const { data, error, reload } = usePoll(getRewrites, pollEvery);
  return (
    <div className="grid gap-4">
      {error && <ErrorBox>{errorMessage(error)}</ErrorBox>}
      {!data && !error && <p className="text-muted">Loading …</p>}
      {data && (
        <Panel>
          {data.length ? (
            <div className="table-scroll">
              <table className="t">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Answer</th>
                    <th aria-label="Remove" />
                  </tr>
                </thead>
                <tbody>
                  {data.map((rewrite) => (
                    <RewriteRow
                      key={rewrite.id}
                      rewrite={rewrite}
                      reload={reload}
                    />
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <Empty>No rewrite yet.</Empty>
          )}
        </Panel>
      )}
      <AddRewrite onDone={reload} />
    </div>
  );
}

function RewriteRow({
  rewrite: { id, domain, answer },
  reload,
}: {
  rewrite: Rewrite;
  reload: () => void;
}) {
  const action = useAction();
  return (
    <tr>
      <td>
        <span className="name">{domain}</span>
      </td>
      <td>
        <span className="name">{answer}</span>
      </td>
      <td className="text-right">
        <Remove
          name={`${domain} to ${answer}`}
          question="Remove this rewrite?"
          busy={action.busy}
          onRemove={async () => {
            const done = await action.run(() => deleteRewrite(id));
            if (done) reload();
            return done;
          }}
        />
        <Problem of={action} />
      </td>
    </tr>
  );
}

function AddRewrite({ onDone }: { onDone: () => void }) {
  const action = useAction();
  const [domain, setDomain] = useState("");
  const [answer, setAnswer] = useState("");

  async function submit(event: FormEvent) {
    event.preventDefault();
    const [from, to] = [domain.trim(), answer.trim()];
    if (!from || !to) return action.fail("Enter a name and an answer.");
    if (!(await action.run(() => addRewrite(from, to)))) return;
    setDomain("");
    setAnswer("");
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
          label="Name"
          value={domain}
          onChange={setDomain}
          placeholder="nas.home.example"
        />
        <TextField
          label="Answer: an IPv4 or IPv6 address, or a name"
          value={answer}
          onChange={setAnswer}
          placeholder="192.168.1.10"
        />
        <Button type="submit" disabled={action.busy}>
          Add rewrite
        </Button>
      </form>
      <Problem of={action} />
      <p className="note">
        A rewritten name answers only what is set here; it wins over every list.
        A name as the answer is still checked against the lists.
      </p>
    </Panel>
  );
}

function Decoys() {
  const { data, error, reload } = usePoll(decoys, pollEvery);
  return (
    <div className="grid gap-4">
      {error && <ErrorBox>{errorMessage(error)}</ErrorBox>}
      {!data && !error && <p className="text-muted">Loading …</p>}
      {data && (
        <Panel>
          {data.length ? (
            <div className="table-scroll">
              <table className="t">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th aria-label="Remove" />
                  </tr>
                </thead>
                <tbody>
                  {data.map((decoy) => (
                    <DecoyRow key={decoy.id} decoy={decoy} reload={reload} />
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <Empty>No decoy name yet.</Empty>
          )}
        </Panel>
      )}
      <AddDecoy onDone={reload} />
    </div>
  );
}

function DecoyRow({
  decoy: { id, name },
  reload,
}: {
  decoy: Decoy;
  reload: () => void;
}) {
  const action = useAction();
  return (
    <tr>
      <td>
        <span className="name">{name}</span>
      </td>
      <td className="text-right">
        <Remove
          name={name}
          question="Remove this decoy name?"
          busy={action.busy}
          onRemove={async () => {
            const done = await action.run(() => removeDecoy(id));
            if (done) reload();
            return done;
          }}
        />
        <Problem of={action} />
      </td>
    </tr>
  );
}

function AddDecoy({ onDone }: { onDone: () => void }) {
  const action = useAction();
  const [text, setText] = useState("");

  async function submit(event: FormEvent) {
    event.preventDefault();
    const name = text.trim();
    if (!name) return action.fail("Enter a name.");
    if (!(await action.run(() => addDecoy(name)))) return;
    setText("");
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
          label="Name"
          value={text}
          onChange={setText}
          placeholder="nas-backup.home.example"
        />
        <Button type="submit" disabled={action.busy}>
          Add decoy name
        </Button>
      </form>
      <Problem of={action} />
      <p className="note">Each entry covers everything below it too.</p>
    </Panel>
  );
}

function CheckName({ policies }: { policies: Policy[] }) {
  const action = useAction();
  const [text, setText] = useState("");
  const [chosen, setChosen] = useState<number>();
  // The chosen one may be gone meanwhile; the first is the default one.
  const policy =
    policies.length > 1
      ? (policies.find(({ id }) => id === chosen) ?? policies[0]!).id
      : undefined;
  const [result, setResult] = useState<DomainLookup>();

  async function submit(event: FormEvent) {
    event.preventDefault();
    const domain = text.trim().toLowerCase();
    setResult(undefined);
    if (!domain) return action.fail("Enter a name to check.");
    await action.run(async () => setResult(await lookUpDomain(domain, policy)));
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
        {policy !== undefined && (
          <label className="field-label">
            Profile
            <select
              className="field"
              value={policy}
              // An answer under way is about the one chosen now.
              disabled={action.busy}
              onChange={(event) => {
                setChosen(Number(event.target.value));
                setResult(undefined);
              }}
            >
              {policies.map(({ id, name }) => (
                <option key={id} value={id}>
                  {name}
                </option>
              ))}
            </select>
          </label>
        )}
        <Button type="submit" disabled={action.busy}>
          Check
        </Button>
      </form>
      <div role="status">
        {result && (
          <p className="mt-4 flex flex-wrap items-center gap-x-3 gap-y-1">
            <span className="name min-w-0">
              {verdict(result, policy !== undefined)}
            </span>
            {!result.decoy &&
              !result.rewrite.length &&
              result.blocked &&
              result.class && (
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

/** With several profiles, a list that another one uses may have the name. */
function verdict(
  {
    domain,
    blocked,
    rule,
    source,
    rewrite,
    rewriteTarget,
    safeSearch,
    decoy,
    keepDns,
    keepDnsName,
    keepDnsList,
    service,
  }: DomainLookup,
  ofProfile: boolean,
): string {
  if (decoy) return `A decoy name (${decoy}): asking for it opens an incident.`;
  // The backend calls the owner's own rules "block".
  const by = (from: string) => (from === "block" ? "your own domains" : from);
  if (rewrite.length) {
    const rewritten = `${domain} is rewritten to ${rewrite.join(", ")}`;
    if (!rewriteTarget) return `${rewritten}. Lists do not apply.`;
    return rewriteTarget.blocked
      ? `${rewritten}, which is blocked by ${by(rewriteTarget.source)} (rule ${rewriteTarget.rule}).`
      : `${rewritten}, which is not blocked.`;
  }
  if (blocked) return `${domain} is blocked by ${by(source)} (rule ${rule})`;
  if (keepDns)
    return `Refused by this profile's "DNS stays here": ${keepDns} is ${
      keepDnsList
        ? `on the list ${keepDnsName}`
        : `${keepDnsName}'s encrypted DNS`
    }.`;
  if (service && !service.freeUntil)
    return `${domain} is blocked by this profile: it belongs to ${service.name}.`;
  const free = service
    ? `${service.name} is in a free time until ${formatUntil(service.freeUntil!)}. `
    : "";
  if (safeSearch?.action === "redirect")
    return `${free}${domain} is answered with ${safeSearch.provider}'s Safe Search address (${safeSearch.target}).`;
  if (safeSearch)
    return `${free}${domain} is blocked by Safe Search: ${
      safeSearch.provider
        ? `it is on the list ${safeSearch.provider}`
        : "this search engine has no safe mode that can be enforced"
    }.`;
  if (!rule)
    return `${free}${domain} is not on any list${ofProfile ? " this profile uses" : ""}.`;
  // An exception of a list; "allow" are the owner's own.
  return source === "allow"
    ? `${domain} is always allowed.`
    : `${free}${domain} is allowed by ${source} (rule ${rule})`;
}
