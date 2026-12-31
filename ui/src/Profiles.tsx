import {
  type FormEvent,
  type ReactNode,
  type Ref,
  useEffect,
  useId,
  useRef,
  useState,
} from "react";

import {
  addPolicy,
  deletePolicy,
  errorMessage,
  getPolicies,
  getSafeSearch,
  getServices,
  pausePolicy,
  pauses,
  type Policy,
  renamePolicy,
  resumePolicy,
  type Rules,
  type SafeSearch,
  type ServiceCatalogue,
  setPolicyKeepDns,
  setPolicySafeSearch,
  setPolicyYouTube,
  type YouTubeLevel,
} from "./api";
import { counted, formatUntil } from "./format";
import { type ChangeRules, DomainPanels } from "./Lists";
import { Link, navigate, setShownProfile, useQueryParam } from "./router";
import { ServicesGroup } from "./Services";
import {
  announcePauseChanged,
  Button,
  ErrorBox,
  PageHead,
  Pill,
  Problem,
  Remove,
  SaveOrCancel,
  Seg,
  stamped,
  Switch,
  TextField,
  useAction,
  usePoll,
  useSwitch,
} from "./ui";
import { mayMove, useUnsaved } from "./unsaved";

const pollEvery = 5_000;

const addressOf = (id: number) => `/profiles?profile=${id}`;

/** One that is gone, or not there yet, is the default one. */
const find = (policies: Policy[] | undefined, wanted: string | null) =>
  policies?.find(({ id }) => id === Number(wanted)) ??
  policies?.find((policy) => policy.default);

/** The API and the code call a profile a policy, see api.ts. */
export function Profiles() {
  const {
    data,
    error: policiesError,
    reload,
  } = usePoll((signal) => stamped(getPolicies(signal)), pollEvery);
  const policies = data?.value;
  // It never changes: the later rounds are for a first one that failed.
  const { data: safeSearch, error: safeSearchError } = usePoll(
    getSafeSearch,
    60_000,
  );
  // Again and again for the server's clock in it.
  const { data: services, error: servicesError } = usePoll(getServices, 30_000);
  const error =
    policiesError ??
    (safeSearch ? undefined : safeSearchError) ??
    (services ? undefined : servicesError);

  const selected = find(policies, useQueryParam("profile"));
  useEffect(() => {
    setShownProfile((wanted) => find(policies, wanted)?.id);
    return () => setShownProfile(undefined);
  }, [policies]);

  const title = useRef<HTMLHeadingElement>(null);
  const [lateProblem, setLateProblem] = useState<string>();
  // Counts the choices: the one that is shown already can be chosen as well.
  const [choices, setChoices] = useState(0);
  const selectedId = selected?.id;
  const shown = useRef<string>(undefined);
  useEffect(() => {
    if (selectedId === undefined) return;
    const before = shown.current;
    shown.current = `${selectedId}/${choices}`;
    const heading = title.current;
    if (before === undefined || before === shown.current || !heading) return;
    // On a narrow page the list is above, what was chosen in it out of sight.
    if (heading.getBoundingClientRect().top > window.innerHeight / 2)
      heading.scrollIntoView();
    // What had the focus went with a removed profile or the form of a new one.
    if (document.activeElement === document.body)
      heading.focus({ preventScroll: true });
  }, [selectedId, choices]);

  // A new profile is shown once it is in the list, or the default one would be
  // in its place until then; and only to who has not gone elsewhere since.
  const added = useRef<{ id: number; from: string }>(undefined);
  useEffect(() => {
    const next = added.current;
    if (!next || !policies?.some(({ id }) => id === next.id)) return;
    added.current = undefined;
    // Nor while something is typed or asked: nobody clicked here.
    if (window.location.search === next.from && mayMove())
      navigate(addressOf(next.id));
  }, [policies]);

  return (
    <>
      {error && <ErrorBox>{errorMessage(error)}</ErrorBox>}
      <PageHead
        title="Profiles"
        sub={
          policies
            ? "A profile decides what is blocked for its devices. Threat lists apply to every profile."
            : !policiesError && "Loading …"
        }
      />
      {policies && (
        <div className="profiles">
          <nav className="rail" aria-label="Profiles">
            <ul>
              {policies.map((policy) => (
                <li key={policy.id}>
                  <RailLink
                    policy={policy}
                    selected={policy === selected}
                    onChoose={() => {
                      setLateProblem(undefined);
                      setChoices((n) => n + 1);
                    }}
                  />
                </li>
              ))}
            </ul>
            <AddProfile
              onDone={(id, from) => {
                added.current = { id, from };
                reload();
              }}
            />
          </nav>
          <div className="min-w-0">
            {lateProblem && (
              <div className="mb-4">
                <ErrorBox>{lateProblem}</ErrorBox>
              </div>
            )}
            {selected && (
              <Profile
                // What is open or half typed belongs to one profile.
                key={selected.id}
                title={title}
                policy={selected}
                at={data.at}
                safeSearch={safeSearch}
                services={services}
                reload={reload}
                onLateProblem={(problem) =>
                  setLateProblem(`${selected.name}: ${problem}`)
                }
              />
            )}
          </div>
        </div>
      )}
    </>
  );
}

/** What sets a profile apart, in a few words. */
function summary({ safeSearch, youtube, services, keepDns }: Policy): string {
  const parts = [
    safeSearch && "Safe Search",
    youtube && `YouTube ${youtube}`,
    services.length > 0 && `${counted(services.length, "service")} blocked`,
    keepDns && "DNS stays here",
  ];
  return parts.filter(Boolean).join(", ") || "Lists only";
}

function RailLink({
  policy,
  selected,
  onChoose,
}: {
  policy: Policy;
  selected: boolean;
  onChoose: () => void;
}) {
  return (
    <Link
      to={addressOf(policy.id)}
      onClick={({ metaKey, ctrlKey, shiftKey, altKey }) => {
        // For a new tab nothing changes here, see Link.
        if (!(metaKey || ctrlKey || shiftKey || altKey)) onChoose();
      }}
      // Link itself compares the path only, which is the same for all.
      aria-current={selected ? "page" : undefined}
    >
      <span className="rail-head">
        <span className="rail-name">
          <b>{policy.name}</b> {policy.default && <Pill>Default</Pill>}
        </span>{" "}
        <span>{counted(policy.devices, "device")}</span>
      </span>{" "}
      {policy.pausedUntil === null ? (
        <small>{summary(policy)}</small>
      ) : (
        <small className="text-ochre">
          Paused until {formatUntil(policy.pausedUntil)}
        </small>
      )}
    </Link>
  );
}

const youtubeLevels = [
  { value: "", label: "Off" },
  { value: "moderate", label: "Moderate" },
  { value: "strict", label: "Strict" },
] as const satisfies { value: YouTubeLevel; label: string }[];

/** What a pause leaves on, as a sentence to append; "" for nothing. */
function staysOn({ safeSearch, youtube }: Policy): string {
  if (safeSearch && youtube)
    return " Safe Search and the YouTube setting stay on.";
  if (safeSearch) return " Safe Search stays on.";
  return youtube ? " The YouTube setting stays on." : "";
}

function Profile({
  title,
  policy,
  at,
  safeSearch,
  services,
  reload,
  onLateProblem,
}: {
  title: Ref<HTMLHeadingElement>;
  policy: Policy;
  /** Of the answer policy comes from, see useSwitch. */
  at: number;
  /** undefined until it is there. */
  safeSearch: SafeSearch | undefined;
  /** The same. */
  services: ServiceCatalogue | undefined;
  reload: () => void;
  /** See useAction: another profile was chosen while a call was under way. */
  onLateProblem: (problem: string) => void;
}) {
  const { id, name, pausedUntil } = policy;
  const action = useAction(onLateProblem);
  // Of its own: its problem shows beside the domains, far below the others.
  const domains = useAction(onLateProblem);
  const titleId = useId();
  const [renaming, setRenaming] = useState(false);
  const renameButton = useRef<HTMLButtonElement>(null);
  const [choosing, setChoosing] = useState(false);
  const pauseButton = useRef<HTMLButtonElement>(null);
  const choiceId = useId();
  const paused = pausedUntil !== null;
  // Paused elsewhere: the choice must not come back when that pause ends.
  if (paused && choosing) setChoosing(false);

  const run = async (send: () => Promise<unknown>) => {
    const done = await action.run(send);
    if (done) reload();
    return done;
  };
  const changePause = async (send: () => Promise<unknown>) => {
    // The top bar tells of it.
    if (await run(send)) announcePauseChanged();
  };

  const safeSearchSwitch = useSwitch(policy.safeSearch, at, action, {
    send: (on) => setPolicySafeSearch(id, on),
    onDone: reload,
  });
  const keepDnsSwitch = useSwitch(policy.keepDns ?? false, at, action, {
    send: (on) => setPolicyKeepDns(id, on),
    onDone: reload,
  });

  // As in useSwitch: an answer asked for before a change was through does not
  // have it yet, and a later one may fail to come.
  const [written, setWritten] = useState<
    { apply: (rules: Rules) => Rules; doneAt: number }[]
  >([]);
  const rules = written
    .filter(({ doneAt }) => at < doneAt)
    .reduce<Rules>((before, { apply }) => apply(before), policy);
  const changeRules: ChangeRules = async (send, apply) => {
    const done = await domains.run(async () => {
      await send();
      const { at: doneAt } = await stamped(Promise.resolve());
      setWritten((before) => [
        ...before.filter((change) => at < change.doneAt),
        { apply, doneAt },
      ]);
    });
    if (done) reload();
    return done;
  };

  return (
    <section className="profile" aria-labelledby={titleId}>
      <div className="profile-head">
        <h2 id={titleId} ref={title} tabIndex={-1}>
          {name}
        </h2>
        <Link to="/devices">{counted(policy.devices, "device")}</Link>
        <span className="profile-actions">
          {/* Takes the focus when the choice goes, so it is never disabled. */}
          <Button
            ref={pauseButton}
            aria-label={`${paused ? "Resume" : "Pause"} ${name}`}
            aria-expanded={paused ? undefined : choosing}
            aria-controls={choosing ? choiceId : undefined}
            onClick={() => {
              if (!paused) setChoosing(!choosing);
              else if (!action.busy) void changePause(() => resumePolicy(id));
            }}
          >
            {paused ? "Resume" : "Pause"}
          </Button>
          <Button
            ref={renameButton}
            variant="plain"
            aria-label={`Rename ${name}`}
            aria-expanded={renaming}
            onClick={() => setRenaming(!renaming)}
          >
            Rename
          </Button>
          {!policy.default && (
            <Remove
              name={name}
              question="Remove this profile? Its devices go back to the default profile. Its own allowed and blocked domains are deleted. A list that only this profile used is switched off."
              busy={action.busy}
              onRemove={() => run(() => deletePolicy(id))}
            />
          )}
        </span>
      </div>
      {renaming && (
        <div className="mt-4">
          <RenameProfile
            policy={policy}
            onDone={(changed) => {
              setRenaming(false);
              // The field that had the focus is gone.
              renameButton.current?.focus();
              if (changed) reload();
            }}
            onLateProblem={onLateProblem}
          />
        </div>
      )}
      {choosing && (
        <div
          id={choiceId}
          role="group"
          aria-label={`Pause ${name} for`}
          className="mt-4 flex flex-wrap items-center gap-2"
        >
          <span className="text-[13px] text-muted">Pause for</span>
          {pauses.map(({ minutes, label }) => (
            <Button
              key={minutes}
              disabled={action.busy}
              onClick={() => {
                setChoosing(false);
                pauseButton.current?.focus();
                void changePause(() => pausePolicy(id, minutes));
              }}
            >
              {label}
            </Button>
          ))}
        </div>
      )}
      {pausedUntil !== null && (
        <p role="status" className="mt-3 text-sm text-ochre">
          Paused until {formatUntil(pausedUntil)}. Nothing is blocked for its
          devices, threats are still reported.{staysOn(policy)}
        </p>
      )}
      {policy.default && (
        <p className="note">
          Every new device starts here. So make the default profile the strict
          one, and give your own devices a more permissive one.
        </p>
      )}
      {action.problem && (
        <div className="mt-4">
          <ErrorBox>{action.problem}</ErrorBox>
        </div>
      )}
      <fieldset disabled={action.busy} className="min-w-0">
        <div className="part">
          <h3>Search and video</h3>
          <Setting
            title="Safe Search"
            text={
              safeSearch && (
                <>
                  {safeSearch.enforced.join(", ")} answer with their safe mode.
                  Other search engines{" "}
                  {paused && policy.safeSearch
                    ? "pass while the profile is paused"
                    : "are blocked while it is on"}{" "}
                  ({counted(safeSearch.blocked.length, "domain")}).
                </>
              )
            }
          >
            <Switch label={`Safe Search for ${name}`} {...safeSearchSwitch} />
          </Setting>
          <Setting
            title="YouTube"
            text="Restricted Mode hides videos and comments; Strict hides more."
          >
            <Seg
              label={`YouTube for ${name}`}
              options={youtubeLevels}
              value={policy.youtube}
              onChange={(level) => void run(() => setPolicyYouTube(id, level))}
            />
          </Setting>
        </div>
        <ServicesGroup
          policy={policy}
          catalogue={services}
          onDone={reload}
          onLateProblem={onLateProblem}
        />
        <div className="part">
          <h3>Encrypted DNS</h3>
          <Setting
            title="DNS stays here"
            text="Refuses the names of public encrypted DNS services and of iCloud Private Relay, so its devices keep asking here. A pause lifts it."
          >
            <Switch label={`DNS stays here for ${name}`} {...keepDnsSwitch} />
          </Setting>
        </div>
      </fieldset>
      <div className="part">
        <h3>Own domains</h3>
        <p className="part-text">
          These domains count for this profile only and win over the ones under{" "}
          <Link to="/lists">Lists</Link>, which count for every profile.
        </p>
        <DomainPanels
          policy={id}
          rules={rules}
          busy={domains.busy}
          change={changeRules}
        />
        <Problem of={domains} />
      </div>
      <Limits />
    </section>
  );
}

/** Its name and what it does left, the control right. */
function Setting({
  title,
  text,
  children,
}: {
  title: string;
  text: ReactNode;
  children: ReactNode;
}) {
  return (
    <div className="setting">
      <div>
        <p>{title}</p>
        {text && <p className="part-text">{text}</p>}
      </div>
      {children}
    </div>
  );
}

function Limits() {
  const [open, setOpen] = useState(false);
  const id = useId();
  return (
    <div className="part">
      <button
        type="button"
        className="unfold text-sm text-ink-dim"
        aria-expanded={open}
        aria-controls={open ? id : undefined}
        onClick={() => setOpen(!open)}
      >
        What gets past a profile
      </button>
      {open && (
        <div id={id}>
          <p className="note">
            A device with its own encrypted DNS or a VPN gets past Safe Search,
            the YouTube setting and the blocked services, and so do apps that
            use fixed addresses. &ldquo;DNS stays here&rdquo; refuses encrypted
            DNS by name only. A change shows once the caches of the devices
            expire, within minutes.
          </p>
          <p className="note">
            A device is recognised by its MAC address, or by its IP address
            where the MAC address is not visible. One that shows up with a new
            random MAC address, or there with a new IP address, is a new device
            in the default profile.
          </p>
        </div>
      )}
    </div>
  );
}

function RenameProfile({
  policy,
  onDone,
  onLateProblem,
}: {
  policy: Policy;
  onDone: (changed: boolean) => void;
  /** See useAction. */
  onLateProblem: (problem: string) => void;
}) {
  const action = useAction(onLateProblem);
  // Polling can bring another one while this is open.
  const [opened] = useState(policy.name);
  const [name, setName] = useState(opened);
  const next = name.trim();
  const dirty = next !== opened;

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!next) return action.fail("Enter a name.");
    if (await action.run(() => renamePolicy(policy.id, next))) onDone(true);
  }

  return (
    <form noValidate className="form" onSubmit={(event) => void submit(event)}>
      <TextField label="New name" autoFocus value={name} onChange={setName} />
      <SaveOrCancel
        name={`Rename ${policy.name}`}
        busy={action.busy}
        dirty={dirty}
        onCancel={() => onDone(false)}
      />
      <Problem of={action} />
    </form>
  );
}

/** A button, and the form in its place once it is pressed. */
function AddProfile({
  onDone,
}: {
  /** from is the address's query string of when it was sent. */
  onDone: (id: number, from: string) => void;
}) {
  const action = useAction();
  const [step, setStep] = useState<"idle" | "adding" | "cancelled">("idle");
  const [name, setName] = useState("");
  useUnsaved(name.trim() !== "", "Add profile", "page");

  const close = (next: "idle" | "cancelled") => {
    setStep(next);
    setName("");
    action.fail(undefined);
  };

  async function submit(event: FormEvent) {
    event.preventDefault();
    const next = name.trim();
    if (!next) return action.fail("Enter a name.");
    const from = window.location.search;
    let id: number | undefined;
    await action.run(async () => {
      ({ id } = await addPolicy(next));
    });
    if (id === undefined) return;
    close("idle");
    onDone(id, from);
  }

  if (step !== "adding")
    return (
      <Button
        className="rail-add"
        // The button that had the focus is gone.
        autoFocus={step === "cancelled"}
        onClick={() => setStep("adding")}
      >
        Add profile
      </Button>
    );
  return (
    <form
      noValidate
      aria-label="Add profile"
      className="form rail-form"
      onSubmit={(event) => void submit(event)}
    >
      <TextField
        label="Name"
        autoFocus
        value={name}
        onChange={setName}
        placeholder="Kids"
      />
      <Button type="submit" variant="primary" disabled={action.busy}>
        Add profile
      </Button>
      <Button disabled={action.busy} onClick={() => close("cancelled")}>
        Cancel
      </Button>
      <p className="part-text">
        It starts as a copy of the default profile. Put devices into it under{" "}
        <Link to="/devices">Devices</Link>, and switch its lists under{" "}
        <Link to="/lists">Lists</Link>.
      </p>
      <Problem of={action} />
    </form>
  );
}
