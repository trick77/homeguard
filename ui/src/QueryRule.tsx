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
  type Device,
  errorMessage,
  getDevices,
  getPause,
  lookUpDomain,
  type Policy,
  putRule,
  type Query,
  type Rules,
} from "./api";
import { deviceLabel, formatUntil } from "./format";
import { covers, type OwnRule, previewRule, type RuleAction } from "./ownRules";
import { Link } from "./router";
import {
  announceIncidentsChanged,
  Button,
  ErrorBox,
  Problem,
  useAction,
  usePoll,
} from "./ui";

/** What the log offers for a query, whatever the own rules say by now. */
export function ruleActionFor({
  result,
  note,
  list,
}: Pick<Query, "result" | "note" | "list">): RuleAction | undefined {
  // A block wins over Safe Search's redirect; a rewrite answers before any rule.
  if (result === "allowed")
    return note === "" || note === "safesearch" ? "block" : undefined;
  // A threat too: a list can be wrong about a name.
  if (note === "rebind" || (note === "" && list)) return "allow";
}

/** The id of the query's profile, which may have changed since the log loaded. */
const policyOf = (
  { deviceId, policy }: Query,
  devices: Pick<Device, "id" | "policy">[] | undefined,
) => devices?.find(({ id }) => id === deviceId)?.policy ?? policy;

/** One removed since gave its devices to the default one. */
const profileWith = (policy: number, policies: Policy[] | undefined) =>
  policies?.find(({ id }) => id === policy) ??
  policies?.find((other) => other.default);

export const profileOf = (
  query: Query,
  policies: Policy[] | undefined,
  devices: Device[] | undefined,
) => profileWith(policyOf(query, devices), policies);

/**
 * What to ask the lists about before a query's name is allowed: a rule that
 * does not cover it blocked an alias, which the allow would let through too.
 * With a note the rule is something else, of "rebind" an address.
 */
function namesToCheck({ name, note, rule }: Query): string[] {
  const alias = note === "" && rule !== "" && !covers(rule, name);
  return alias ? [name, rule] : [name];
}

/**
 * The domain above the name that a rule can be for instead. Of a threat the
 * one on the list: an incident is about that, and stays open while only the
 * name below it is allowed.
 */
function widerDomain(
  { name, domain, rule, result }: Query,
  action: RuleAction,
): string | undefined {
  const wider =
    action === "block" ? domain : result === "threat_blocked" ? rule : "";
  return wider && wider !== name && covers(wider, name) ? wider : undefined;
}

/** Where a rule is shown and removed. */
const rulePath = ({ policy }: OwnRule) =>
  policy === 0 ? "/lists" : `/profiles?profile=${policy}`;

const RuleLink = ({ rule }: { rule: OwnRule }) => (
  <Link to={rulePath(rule)}>{rule.domain}</Link>
);

/** The own rule that covers a query's name by now, below its result. */
export function RuleNow({
  rule,
  profile,
  decided,
}: {
  rule: OwnRule;
  profile: Policy;
  /** It is the one that refused the query, so nothing changed since. */
  decided: boolean;
}) {
  const now = rule.action === "block" ? "Now blocked" : "Now allowed";
  return (
    // Wraps in the room its column has: it comes after a click, and the other
    // columns must not move for it.
    <small className="name contain-inline-size">
      <Link to={rulePath(rule)} title={`The rule is for ${rule.domain}`}>
        {decided ? "Own rule" : now} (
        {rule.policy === 0 ? <>all&nbsp;profiles</> : profile.name})
      </Link>
    </small>
  );
}

const titles = { block: "Block domain", allow: "Allow domain" };

const effects = {
  block:
    "Covers the name and everything below it. Devices may keep the old answer until it expires.",
  allow:
    "Wins over every list for this name, everything below it and whatever it points to.",
};

/** Then the device's profile is taken as the page knows it. */
const profileTimeout = 10_000;

/** Asks where a query's name is to be blocked or allowed, and stores that. */
export function RuleDialog({
  query,
  action,
  known,
  policies,
  rules,
  onClose,
  onWritten,
  onLateProblem,
}: {
  query: Query;
  action: RuleAction;
  /** The query's profile as far as the page knows. */
  known: Policy;
  policies: Policy[];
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
  /** The lists were asked and answered; until then nothing is allowed. */
  const [checked, setChecked] = useState(false);
  /** What the warning says; an allow goes through only once it stood there. */
  const [threat, setThreat] = useState<string>();
  /** Undefined until asked for; from then on no poll changes the choice. */
  const [policy, setPolicy] = useState<number>();
  const profile =
    (policy !== undefined && profileWith(policy, policies)) || known;

  useEffect(() => dialog.current!.showModal(), []);

  /** Which threat list blocks the name, or what it is an alias of. */
  async function lookUp(of: number) {
    setChecked(false);
    const names = namesToCheck(query);
    const verdicts = await Promise.all(
      names.map((name) => lookUpDomain(name, of)),
    );
    const at = verdicts.findIndex(
      (verdict) => verdict.blocked && verdict.class === "threat",
    );
    const found =
      at < 0
        ? undefined
        : `${verdicts[at]!.source} lists ${names[at]} as a threat.`;
    setThreat(found);
    setChecked(true);
    return found;
  }
  const onOpen = useEffectEvent(async () => {
    const now = await getDevices(AbortSignal.timeout(profileTimeout)).then(
      (devices) => profileWith(policyOf(query, devices), policies) ?? known,
      () => known,
    );
    if (closed.current) return;
    setPolicy(now.id);
    if (action === "allow") await looking.run(() => lookUp(now.id));
  });
  useEffect(() => void onOpen(), []);

  const close = () => {
    closed.current = true;
    // Gives the focus back, which taking the element away does not.
    dialog.current?.close();
    onClose();
  };

  const wider = widerDomain(query, action);
  const rule: OwnRule = { action, domain, policy: everywhere ? 0 : profile.id };
  const { pointless, replaces, wins } = previewRule(
    rule,
    query.name,
    profile,
    rules,
  );

  // At the click too, then writing has the problem.
  const lookupFailed =
    action === "allow" &&
    !checked &&
    !looking.busy &&
    !writing.busy &&
    (looking.problem ?? writing.problem) !== undefined;

  async function submit(event: FormEvent) {
    event.preventDefault();
    let written = false;
    await writing.run(async () => {
      // A list may have learned of the name since the dialog opened.
      if (action === "allow") {
        const found = await lookUp(profile.id).catch((error: unknown) => {
          if (!closed.current) throw error;
        });
        // The warning is new: it takes another click.
        if (found && found !== threat) return;
      }
      // Cancelled while the answer was on its way.
      if (closed.current) return;
      await putRule(rule.policy, rule.domain, action);
      written = true;
    });
    if (!written) return;
    // The server closed those the allow settles.
    if (action === "allow") announceIncidentsChanged();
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
            checked={!everywhere && policy !== undefined}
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
        {(action === "block" || wider) && (
          <Choice
            legend={action === "block" ? "What is blocked" : "What is allowed"}
          >
            <Radio
              name="domain"
              checked={domain === query.name}
              onChoose={() => setDomain(query.name)}
            >
              {query.name}
            </Radio>
            {wider && (
              <Radio
                name="domain"
                checked={domain === wider}
                onChoose={() => setDomain(wider)}
              >
                {wider} and everything below it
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
        {threat && (
          <ErrorBox>
            {threat} Once allowed it is no longer blocked and opens no incident.
            Allow it only if you are sure the list is wrong.
          </ErrorBox>
        )}
        {action === "allow" &&
          query.result === "threat_blocked" &&
          !covers(domain, query.rule) && (
            <p className="name text-ink-dim">
              An open incident about {query.rule} stays open: other names can be
              behind it.
            </p>
          )}
        <Problem of={looking} />
        <Problem of={writing} />
        <div className="flex flex-wrap justify-end gap-2">
          <Button onClick={close}>Cancel</Button>
          {lookupFailed && (
            <Button
              onClick={() => {
                writing.fail(undefined);
                void looking.run(() => lookUp(profile.id));
              }}
            >
              Try again
            </Button>
          )}
          <Button
            type="submit"
            variant="primary"
            disabled={
              writing.busy ||
              policy === undefined ||
              pointless !== undefined ||
              (action === "allow" && !checked)
            }
          >
            Add
          </Button>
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
