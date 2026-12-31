import {
  type FormEvent,
  type ReactNode,
  useEffect,
  useEffectEvent,
  useId,
  useRef,
  useState,
} from "react";

import {
  errorMessage,
  getPause,
  lookUpDomain,
  type Policy,
  putRule,
  type Query,
  type Rules,
} from "./api";
import { deviceLabel, formatUntil } from "./format";
import { type OwnRule, previewRule, type RuleAction } from "./ownRules";
import { Link } from "./router";
import { Button, ErrorBox, Problem, useAction, usePoll } from "./ui";

/** What the log offers for a query, whatever the own rules say by now. */
export function ruleActionFor({
  result,
  note,
  list,
}: Pick<Query, "result" | "note" | "list">): RuleAction | undefined {
  // A block wins over Safe Search's redirect; a rewrite answers before any rule.
  if (result === "allowed")
    return note === "" || note === "safesearch" ? "block" : undefined;
  if (result === "ad_blocked" && (note === "rebind" || (note === "" && list)))
    return "allow";
}

/** The query's profile; one removed since gave its devices to the default one. */
export const profileOf = ({ policy }: Query, policies: Policy[] | undefined) =>
  policies?.find(({ id }) => id === policy) ??
  policies?.find((other) => other.default);

/** Where a rule is shown and removed. */
const rulePath = ({ policy }: OwnRule) =>
  policy === 0 ? "/lists" : `/profiles?profile=${policy}`;

const RuleLink = ({ rule }: { rule: OwnRule }) => (
  <Link to={rulePath(rule)}>{rule.domain}</Link>
);

/** The own rule that covers a query's name by now, below its result. */
export function RuleNow({ rule, profile }: { rule: OwnRule; profile: Policy }) {
  return (
    // A long domain wraps instead of taking the other columns' room.
    <small className="name max-w-60">
      <Link to={rulePath(rule)}>
        now {rule.action === "block" ? "blocked" : "allowed"}: {rule.domain} (
        {rule.policy === 0 ? "all profiles" : profile.name})
      </Link>
    </small>
  );
}

const titles = { block: "Block domain", allow: "Allow domain" };

const effects = {
  block:
    "Covers the name and everything below it. Devices may keep the old answer until it expires.",
  allow: "Wins over every list for this name and everything below it.",
};

/** Asks where a query's name is to be blocked or allowed, and stores that. */
export function RuleDialog({
  query,
  action,
  profile,
  rules,
  onClose,
  onWritten,
  onLateProblem,
}: {
  query: Query;
  action: RuleAction;
  profile: Policy;
  /** Those for every profile. */
  rules: Rules;
  onClose: () => void;
  onWritten: () => void;
  /** Told when the rule could not be stored after the dialog was closed. */
  onLateProblem: (problem: string) => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const closed = useRef(false);
  const titleId = useId();
  const [everywhere, setEverywhere] = useState(false);
  const [domain, setDomain] = useState(query.name);
  const looking = useAction();
  const writing = useAction(onLateProblem);
  const [listed, setListed] = useState<"no" | "threat">();

  useEffect(() => dialog.current!.showModal(), []);

  /** Whether a threat list blocks the name; while that is open nothing is allowed. */
  async function lookUp() {
    setListed(undefined);
    const { blocked, class: of } = await lookUpDomain(query.name, profile.id);
    const threat = blocked && of === "threat";
    setListed(threat ? "threat" : "no");
    return threat;
  }
  const onOpen = useEffectEvent(() => {
    if (action === "allow") void looking.run(lookUp);
  });
  useEffect(() => onOpen(), []);

  const close = () => {
    closed.current = true;
    // Gives the focus back, which taking the element away does not.
    dialog.current?.close();
    onClose();
  };

  const rule: OwnRule = { action, domain, policy: everywhere ? 0 : profile.id };
  const { pointless, replaces, wins } = previewRule(
    rule,
    query.name,
    profile,
    rules,
  );

  async function submit(event: FormEvent) {
    event.preventDefault();
    let written = false;
    await writing.run(async () => {
      // A list may have learned of the name since the dialog opened.
      if (action === "allow") {
        const threat = await lookUp().catch((error: unknown) => {
          if (!closed.current) throw error;
        });
        if (threat) return;
      }
      // Cancelled while the answer was on its way.
      if (closed.current) return;
      await putRule(rule.policy, rule.domain, action);
      written = true;
    });
    if (!written) return;
    onWritten();
    if (!closed.current) close();
  }

  return (
    <dialog
      ref={dialog}
      className="dialog"
      aria-labelledby={titleId}
      // Escape.
      onCancel={close}
    >
      <h2 id={titleId}>{titles[action]}</h2>
      <p className="name">{query.name}</p>
      <form
        className="mt-4 grid gap-4 text-sm"
        onSubmit={(event) => void submit(event)}
      >
        <Choice legend="Where it counts">
          <Radio
            name="target"
            checked={!everywhere}
            onChoose={() => setEverywhere(false)}
            note={
              query.deviceId === 0
                ? "No device is known for this entry."
                : `the profile of ${deviceLabel(query.deviceName, query.clientIp)}`
            }
          >
            Profile {profile.name}
          </Radio>
          <Radio
            name="target"
            checked={everywhere}
            onChoose={() => setEverywhere(true)}
          >
            All profiles
          </Radio>
        </Choice>
        {action === "block" && (
          <Choice legend="What is blocked">
            <Radio
              name="domain"
              checked={domain === query.name}
              onChoose={() => setDomain(query.name)}
            >
              {query.name}
            </Radio>
            {query.domain && query.domain !== query.name && (
              <Radio
                name="domain"
                checked={domain === query.domain}
                onChoose={() => setDomain(query.domain!)}
              >
                {query.domain} and everything below it
              </Radio>
            )}
          </Choice>
        )}
        <div className="name grid gap-2 text-ink-dim">
          <p>{effects[action]}</p>
          {action === "block" && (
            <PauseHint of={everywhere ? undefined : profile} />
          )}
          {pointless && (
            <p role="status">
              Your {pointless.action} rule for <RuleLink rule={pointless} />{" "}
              {pointless.action === action
                ? "covers this already."
                : "wins, this one would change nothing."}
            </p>
          )}
          {replaces && (
            <p role="status">
              Replaces your {replaces.action} rule for{" "}
              <RuleLink rule={replaces} />.
            </p>
          )}
          {wins &&
            (wins.policy !== rule.policy ? (
              <p role="status">
                Profile {profile.name} keeps its own rule for{" "}
                <RuleLink rule={wins} />, which wins there.
              </p>
            ) : (
              <p role="status">
                Your {wins.action} rule for <RuleLink rule={wins} /> stays and
                wins for that name.
              </p>
            ))}
        </div>
        {listed === "threat" && (
          <ErrorBox>
            A threat list blocks this name now. It is not allowed from the log.
          </ErrorBox>
        )}
        <Problem of={looking} />
        <Problem of={writing} />
        <div className="flex flex-wrap justify-end gap-2">
          <Button onClick={close}>Cancel</Button>
          {listed !== "threat" && (
            <Button
              type="submit"
              variant="primary"
              disabled={
                writing.busy ||
                pointless !== undefined ||
                (action === "allow" && listed !== "no")
              }
            >
              Add
            </Button>
          )}
        </div>
      </form>
    </dialog>
  );
}

function Choice({ legend, children }: { legend: string; children: ReactNode }) {
  return (
    <fieldset className="min-w-0">
      <legend className="sr-only">{legend}</legend>
      <div className="grid gap-2">{children}</div>
    </fieldset>
  );
}

function Radio({
  name,
  checked,
  onChoose,
  note,
  children,
}: {
  /** The same for the ones the arrow keys go between. */
  name: string;
  checked: boolean;
  onChoose: () => void;
  note?: string;
  children: ReactNode;
}) {
  const noteId = useId();
  return (
    <div>
      <label className="flex items-baseline gap-2">
        <input
          type="radio"
          name={name}
          className="flex-none accent-accent-fill"
          aria-describedby={note ? noteId : undefined}
          checked={checked}
          onChange={onChoose}
        />
        <span className="name min-w-0">{children}</span>
      </label>
      {note && (
        <p id={noteId} className="name pl-5.5 text-xs text-ink-dim">
          {note}
        </p>
      )}
    </div>
  );
}

/** Says when a block counts from while the profile, or everything, is paused. */
function PauseHint({ of }: { of: Policy | undefined }) {
  const { data, error } = usePoll(getPause, 60_000);
  const [until] = [data?.until, of?.pausedUntil]
    .filter((time) => time != null)
    .sort((a, b) => Date.parse(b) - Date.parse(a));
  return (
    <>
      {until && (
        <p className="text-ochre">
          Blocking is paused until {formatUntil(until)}, the rule counts from
          then.
        </p>
      )}
      {error && <ErrorBox>{errorMessage(error)}</ErrorBox>}
    </>
  );
}
