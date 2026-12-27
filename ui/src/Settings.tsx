import { type FormEvent, useState } from "react";

import {
  addChannel,
  changePassword,
  type Channel,
  type ChannelTest,
  deleteChannel,
  errorMessage,
  getChannels,
  setChannelEnabled,
  testChannel,
} from "./api";
import { formatRelative } from "./format";
import {
  Problem,
  Remove,
  stamped,
  TextField,
  useAction,
  useSwitch,
} from "./Lists";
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
const minLength = 10;

const reported = [
  "A device asks for a known threat: at once.",
  "The same device and name again: at most once in 6 hours.",
  "A list has not updated for 3 days: once.",
  "Ads: never.",
];

const addressShapes = [
  "ntfy://ntfy.sh/your-topic",
  "smtp://user:password@host:587/?from=a@example.com&to=b@example.com",
  "pushover://shoutrrr:token@userkey",
  "telegram://token@telegram?chats=id",
  "generic+https://example.com/hook",
];

export function Settings() {
  return (
    <>
      <PageHead title="Settings" />
      <Section
        title="Notification channels"
        lead="Threats are reported to every channel that is on. Ads are never reported."
      >
        <Channels />
      </Section>
      <Section title="What is reported">
        <Panel>
          <ul className="rows">
            {reported.map((sentence) => (
              <li key={sentence}>{sentence}</li>
            ))}
          </ul>
        </Panel>
      </Section>
      <Section title="Password">
        <ChangePassword />
      </Section>
      <Section title="Retention">
        <Panel padded>
          <p>
            Queries are kept for 7 days, hourly counters for 90 days. Incidents
            are kept.
          </p>
        </Panel>
      </Section>
    </>
  );
}

function Channels() {
  const { data, error, reload } = usePoll(
    (signal) => stamped(getChannels(signal)),
    pollEvery,
  );
  return (
    <div className="grid gap-4">
      {error && <ErrorBox>{errorMessage(error)}</ErrorBox>}
      {!data && !error && <p className="text-muted">Loading …</p>}
      {data && (
        <Panel>
          {data.value.length ? (
            <ul className="rows">
              {data.value.map((channel) => (
                <ChannelRow
                  key={channel.id}
                  channel={channel}
                  at={data.at}
                  reload={reload}
                />
              ))}
            </ul>
          ) : (
            <Empty>
              No channel yet. Without one, threats only show up here.
            </Empty>
          )}
        </Panel>
      )}
      <AddChannel onDone={reload} />
    </div>
  );
}

function ChannelRow({
  channel,
  at,
  reload,
}: {
  channel: Channel;
  at: number;
  reload: () => void;
}) {
  const action = useAction();
  // Apart from action: a slow test must not hold the switch.
  const test = useAction();
  const [result, setResult] = useState<ChannelTest>();
  const { id, name } = channel;
  const toggle = useSwitch(channel.enabled, at, action, {
    send: (enabled) => setChannelEnabled(id, enabled),
    onDone: reload,
  });
  const failure = result && !result.ok && (result.error || "Not sent.");

  async function sendTest() {
    setResult(undefined);
    if (await test.run(async () => setResult(await testChannel(id)))) reload();
  }

  return (
    <li>
      <div className="min-w-0 flex-[1_1_220px]">
        <p className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
          <span className="name">{name}</span>
          <span className="mono">{channel.service}</span>
          <ChannelState channel={channel} enabled={toggle.checked} />
        </p>
        {channel.lastAt && (
          <p className="text-[13px] text-muted">
            Last message {formatRelative(channel.lastAt)}
          </p>
        )}
        {toggle.checked &&
          channel.lastResult === "failed" &&
          channel.lastError &&
          // The test's own line says the same.
          channel.lastError !== failure && (
            <p className="name text-[13px] text-ochre">{channel.lastError}</p>
          )}
      </div>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <Button disabled={test.busy} onClick={() => void sendTest()}>
          Send test message
        </Button>
        <Remove
          name={name}
          question="Remove this channel?"
          busy={action.busy}
          onRemove={async () => {
            const done = await action.run(() => deleteChannel(id));
            if (done) reload();
            return done;
          }}
        />
        <Switch label={`Enable ${name}`} {...toggle} />
      </div>
      {result?.ok && (
        <p role="status" className="basis-full text-[13px] text-muted">
          Sent.
        </p>
      )}
      {failure && (
        <div className="basis-full">
          <ErrorBox>{failure}</ErrorBox>
        </div>
      )}
      <Problem of={test} />
      <Problem of={action} />
    </li>
  );
}

function ChannelState({
  channel: { lastResult },
  enabled,
}: {
  channel: Channel;
  enabled: boolean;
}) {
  if (!enabled) return <Pill variant="muted">switched off</Pill>;
  if (lastResult === "ok")
    return (
      <Pill variant="ok" dot>
        works
      </Pill>
    );
  if (lastResult === "failed")
    return (
      <Pill variant="warn" dot>
        failed
      </Pill>
    );
  return <Pill variant="muted">not tested</Pill>;
}

function AddChannel({ onDone }: { onDone: () => void }) {
  const action = useAction();
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!name.trim() || !url.trim())
      return action.fail("Enter a name and an address.");
    if (!(await action.run(() => addChannel(name.trim(), url.trim())))) return;
    setName("");
    setUrl("");
    onDone();
  }

  return (
    <Panel title="Add channel" padded>
      <form
        noValidate
        className="form"
        onSubmit={(event) => void submit(event)}
      >
        <TextField label="Name" value={name} onChange={setName} />
        <TextField label="URL" value={url} onChange={setUrl} />
        <Button type="submit" variant="primary" disabled={action.busy}>
          Add channel
        </Button>
      </form>
      <Problem of={action} />
      <p className="note">
        The address is stored encrypted and never shown again. It looks like one
        of these:
      </p>
      <ul className="mt-1.5 grid gap-1">
        {addressShapes.map((shape) => (
          <li key={shape} className="mono name">
            {shape}
          </li>
        ))}
      </ul>
    </Panel>
  );
}

function ChangePassword() {
  const action = useAction();
  const [current, setCurrent] = useState("");
  const [password, setPassword] = useState("");
  const [repeated, setRepeated] = useState("");
  const [changed, setChanged] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setChanged(false);
    if (!current) return action.fail("Enter the current password.");
    // Characters, not UTF-16 units, like the first password.
    if ([...password].length < minLength)
      return action.fail(`Use at least ${minLength} characters.`);
    if (password !== repeated)
      return action.fail("The two passwords do not match.");
    if (!(await action.run(() => changePassword(current, password)))) return;
    setCurrent("");
    setPassword("");
    setRepeated("");
    setChanged(true);
  }

  return (
    <Panel padded>
      <form
        noValidate
        className="form"
        onSubmit={(event) => void submit(event)}
      >
        <PasswordField
          label="Current password"
          autoComplete="current-password"
          value={current}
          onChange={setCurrent}
        />
        <PasswordField
          label={`New password, at least ${minLength} characters`}
          autoComplete="new-password"
          value={password}
          onChange={setPassword}
        />
        <PasswordField
          label="Repeat new password"
          autoComplete="new-password"
          value={repeated}
          onChange={setRepeated}
        />
        <Button type="submit" disabled={action.busy}>
          Change password
        </Button>
      </form>
      <Problem of={action} />
      <div role="status">
        {changed && <p className="mt-3 text-sm">Password changed.</p>}
      </div>
    </Panel>
  );
}

function PasswordField({
  label,
  autoComplete,
  value,
  onChange,
}: {
  label: string;
  autoComplete: "current-password" | "new-password";
  value: string;
  onChange: (value: string) => void;
}) {
  return (
    <label className="field-label grow">
      {label}
      <input
        type="password"
        className="field"
        autoComplete={autoComplete}
        value={value}
        onChange={(event) => onChange(event.target.value)}
      />
    </label>
  );
}
