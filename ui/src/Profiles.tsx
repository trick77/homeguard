import { type FormEvent, useId, useRef, useState } from "react";

import {
  addPolicy,
  ApiError,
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
  setPolicyRules,
  setPolicySafeSearch,
  setPolicyYouTube,
  type YouTubeLevel,
} from "./api";
import { counted, formatUntil } from "./format";
import { DomainPanels, SaveOrCancel } from "./Lists";
import { Link } from "./router";
import { ServicesRow } from "./Services";
import {
  announcePauseChanged,
  Button,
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
  TextField,
  useAction,
  usePoll,
  useSwitch,
} from "./ui";

const pollEvery = 5_000;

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
  return (
    <>
      {error && <ErrorBox>{errorMessage(error)}</ErrorBox>}
      <PageHead
        title="Profiles"
        lead={policies && `${counted(policies.length, "profile")}.`}
        sub={
          policies
            ? "A profile decides which ads and exceptions lists count for its devices, and has allowed and blocked domains of its own. Threat lists apply to every profile."
            : !policiesError && "Loading …"
        }
      />
      {data?.value.map((policy) => (
        <Profile
          key={policy.id}
          policy={policy}
          at={data.at}
          safeSearch={safeSearch}
          services={services}
          reload={reload}
        />
      ))}
      {policies && (
        <Section
          title="Add profile"
          lead="It starts as a copy of the default profile."
        >
          <AddProfile onDone={reload} />
          <p className="note">
            Put a device into a profile under <Link to="/devices">Devices</Link>
            , and switch the lists of each profile under{" "}
            <Link to="/lists">Lists</Link>.
          </p>
          <p className="note">
            A device is recognised by its MAC address, or by its IP address
            where the MAC address is not visible. One that shows up with a new
            random MAC address, or there with a new IP address, is a new device
            in the default profile. So make the default profile the strict one,
            and give your own devices a more permissive one.
          </p>
          <p className="note">
            A device with its own encrypted DNS or a VPN gets past Safe Search,
            the YouTube setting and the blocked services, and so do apps that
            use fixed addresses. A change shows once the caches of the devices
            expire, within minutes.
          </p>
        </Section>
      )}
    </>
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
  policy,
  at,
  safeSearch,
  services,
  reload,
}: {
  policy: Policy;
  /** Of the answer policy comes from, see useSwitch. */
  at: number;
  /** undefined until it is there. */
  safeSearch: SafeSearch | undefined;
  /** The same. */
  services: ServiceCatalogue | undefined;
  reload: () => void;
}) {
  const { id, name, pausedUntil } = policy;
  const action = useAction();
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

  // A change sends both lists: it builds on the domains as they are now, or
  // one written elsewhere meanwhile is lost.
  const changeRules = (apply: (current: Rules) => Rules) =>
    run(async () => {
      const current = (await getPolicies()).find((other) => other.id === id);
      if (!current) throw new ApiError(404, "This profile no longer exists.");
      await setPolicyRules(id, apply(current));
    });

  return (
    <Section
      title={<span className="name">{name}</span>}
      lead={
        <>
          {policy.default && (
            <>
              <Pill>Default</Pill>&ensp;
            </>
          )}
          {counted(policy.devices, "device")}
        </>
      }
      more={
        <span className="flex flex-wrap items-center gap-2">
          <Button
            ref={renameButton}
            variant="plain"
            aria-label={`Rename ${name}`}
            aria-expanded={renaming}
            onClick={() => setRenaming(!renaming)}
          >
            Rename
          </Button>
          {/* Takes the focus when the choice goes, so it is never disabled. */}
          <Button
            ref={pauseButton}
            variant="plain"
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
          {!policy.default && (
            <Remove
              name={name}
              question="Remove this profile? Its devices go back to the default profile. Its own allowed and blocked domains are deleted. A list that only this profile used is switched off."
              busy={action.busy}
              onRemove={() => run(() => deletePolicy(id))}
            />
          )}
        </span>
      }
    >
      <div className="grid gap-4">
        {renaming && (
          <RenameProfile
            policy={policy}
            onDone={(changed) => {
              setRenaming(false);
              // The field that had the focus is gone.
              renameButton.current?.focus();
              if (changed) reload();
            }}
          />
        )}
        {choosing && (
          <div
            id={choiceId}
            role="group"
            aria-label={`Pause ${name} for`}
            className="flex flex-wrap items-center gap-2"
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
          <p role="status" className="text-sm text-ochre">
            Paused until {formatUntil(pausedUntil)}. Nothing is blocked for its
            devices, threats are still reported.{staysOn(policy)}
          </p>
        )}
        {action.problem && <ErrorBox>{action.problem}</ErrorBox>}
        <fieldset disabled={action.busy} className="min-w-0">
          <Panel>
            <ul className="rows">
              <li>
                <div className="min-w-0 flex-[1_1_220px]">
                  <p>Safe Search</p>
                  {safeSearch && (
                    <p className="text-[13px] text-muted">
                      {safeSearch.enforced.join(", ")} answer with their safe
                      mode. Other search engines{" "}
                      {paused && policy.safeSearch
                        ? "pass while the profile is paused"
                        : "are blocked while it is on"}{" "}
                      ({counted(safeSearch.blocked.length, "domain")}).
                    </p>
                  )}
                </div>
                <Switch
                  label={`Safe Search for ${name}`}
                  {...safeSearchSwitch}
                />
              </li>
              <li>
                <div className="min-w-0 flex-[1_1_220px]">
                  <p>YouTube</p>
                  <p className="text-[13px] text-muted">
                    Restricted Mode hides videos and comments; Strict hides
                    more.
                  </p>
                </div>
                <Seg
                  label={`YouTube for ${name}`}
                  options={youtubeLevels}
                  value={policy.youtube}
                  onChange={(level) =>
                    void run(() => setPolicyYouTube(id, level))
                  }
                />
              </li>
              <li>
                <div className="min-w-0 flex-[1_1_220px]">
                  <p>DNS stays here</p>
                  <p className="text-[13px] text-muted">
                    Refuses the names of public encrypted DNS services and of
                    iCloud Private Relay, so its devices keep asking here. Fixed
                    addresses and VPNs get past it; a pause lifts it.
                  </p>
                </div>
                <Switch
                  label={`DNS stays here for ${name}`}
                  {...keepDnsSwitch}
                />
              </li>
              <ServicesRow
                policy={policy}
                catalogue={services}
                onDone={reload}
              />
            </ul>
          </Panel>
        </fieldset>
        <DomainPanels rules={policy} busy={action.busy} change={changeRules} />
      </div>
      <p className="note">
        These domains count for this profile only and win over the ones under
        Lists, which count for every profile.
      </p>
    </Section>
  );
}

function RenameProfile({
  policy,
  onDone,
}: {
  policy: Policy;
  onDone: (changed: boolean) => void;
}) {
  const action = useAction();
  const [name, setName] = useState(policy.name);

  async function submit(event: FormEvent) {
    event.preventDefault();
    const next = name.trim();
    if (!next) return action.fail("Enter a name.");
    if (next === policy.name) return onDone(false);
    if (await action.run(() => renamePolicy(policy.id, next))) onDone(true);
  }

  return (
    <form noValidate className="form" onSubmit={(event) => void submit(event)}>
      <TextField label="New name" autoFocus value={name} onChange={setName} />
      <SaveOrCancel busy={action.busy} onCancel={() => onDone(false)} />
      <Problem of={action} />
    </form>
  );
}

function AddProfile({ onDone }: { onDone: () => void }) {
  const action = useAction();
  const [name, setName] = useState("");

  async function submit(event: FormEvent) {
    event.preventDefault();
    const next = name.trim();
    if (!next) return action.fail("Enter a name.");
    if (!(await action.run(() => addPolicy(next)))) return;
    setName("");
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
          value={name}
          onChange={setName}
          placeholder="Kids"
        />
        <Button type="submit" variant="primary" disabled={action.busy}>
          Add profile
        </Button>
      </form>
      <Problem of={action} />
    </Panel>
  );
}
