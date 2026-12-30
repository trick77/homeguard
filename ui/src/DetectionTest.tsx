import { useRef, useState } from "react";

import {
  type DetectionState,
  type DetectionTest as Test,
  errorMessage,
  getDetectionTest,
  startDetectionTest,
} from "./api";
import { Command } from "./Command";
import {
  Button,
  ErrorBox,
  Panel,
  Pill,
  Problem,
  useAction,
  usePoll,
} from "./ui";

/** Somebody waits in front of it. */
const pollEvery = 2_000;

/** Nothing changes any more. */
const isOver = ({ state, reported, channels }: Test) =>
  state === "missed" ||
  (reported && channels.every((channel) => channel.state !== "pending"));

/** Whether a threat would be noticed, from the device to the owner's phone. */
export function DetectionTest() {
  const action = useAction();
  const [test, setTest] = useState<Test>();

  const start = () =>
    void action.run(async () => setTest(await startDetectionTest()));

  return (
    <Panel>
      <ul className="rows">
        <li>
          <div className="min-w-0 flex-[1_1_220px]">
            <p>Would you hear of a threat?</p>
            <p className="text-[13px] text-muted">
              A device asks for a harmless name made for this test. Homeguard
              treats it like one on a threat list and sends a message marked as
              a test. No incident is opened. It does not tell how good the lists
              are.
            </p>
          </div>
          <Button
            variant={test ? "default" : "primary"}
            disabled={action.busy}
            onClick={start}
          >
            {test ? "Start again" : "Start test"}
          </Button>
          <Problem of={action} />
        </li>
        {test && <Running key={test.id} started={test} />}
      </ul>
    </Panel>
  );
}

function Running({ started }: { started: Test }) {
  // Nothing changes any more once it is over, and later the server forgets it.
  const last = useRef(started);
  const { data = started, error } = usePoll(async (signal) => {
    if (!isOver(last.current))
      last.current = await getDetectionTest(started.id, signal);
    return last.current;
  }, pollEvery);
  const { state, reported, lost, device, muted, channels } = data;
  const recognised = state === "blocked" || state === "passed";
  return (
    <>
      {((!recognised && state !== "missed") || lost) && (
        <li>
          <div className="min-w-0 grow">
            <p>
              Run this on a computer in the home network, in a terminal or in
              PowerShell, with any VPN off
            </p>
            {/* The dot at the end keeps the device's search domain out. */}
            <Command text={`nslookup ${started.name}.`} />
            {!lost && (
              <p role="status" className="mt-2 text-[13px] text-muted">
                Waiting for its query. If the command is done and this stays,
                the computer does not use Homeguard as its resolver.
              </p>
            )}
          </div>
        </li>
      )}
      {error && (
        <li>
          <ErrorBox>
            {errorMessage(error)} A test ends after 15 minutes, then start
            again.
          </ErrorBox>
        </li>
      )}
      {state !== "waiting" && <Step {...arrival(state, device)} />}
      {(recognised || state === "missed") && <Step {...recognition[state]} />}
      {lost && (
        <Step
          title="Message"
          text="Homeguard could not process it, a real threat would have been lost too. Its log says why. Run the command again to try once more."
          variant="warn"
          label="Lost"
        />
      )}
      {recognised && !reported && !lost && (
        <Step
          title="Message"
          text="Homeguard is about to send it."
          variant="muted"
          label="Pending"
        />
      )}
      {reported && !channels.length && (
        <Step
          title="Message"
          text="No channel is switched on, so a threat only shows up here."
          variant="warn"
          label="Not sent"
        />
      )}
      {reported &&
        channels.map(({ name, state, error }) => (
          <Step
            key={name}
            title={`Message to ${name}`}
            {...sending[state]}
            text={error || sending[state].text}
          />
        ))}
      {reported && muted && (
        <Step
          title="This device is muted"
          text="The test message is sent all the same. A real threat on this device would not send one."
          variant="warn"
          label="Muted"
        />
      )}
    </>
  );
}

interface Outcome {
  title: string;
  text: string;
  variant: "ok" | "warn" | "muted";
  label: string;
}

function arrival(state: DetectionState, device: string): Outcome {
  const title = "Query";
  if (state === "refused")
    return {
      title,
      text: "It arrived, but Homeguard does not answer this device's address. Add the network's prefix to BACKEND_CLIENTS and restart Homeguard.",
      variant: "warn",
      label: "Refused",
    };
  if (state === "arrived")
    return {
      title,
      text: "It arrived and has no answer yet. If this stays, the rate limit dropped it: wait a moment and run the command again.",
      variant: "warn",
      label: "No answer yet",
    };
  return {
    title,
    text: device
      ? `It arrived from ${device}.`
      : "It arrived from a device in the home network.",
    variant: "ok",
    label: "Arrived",
  };
}

const recognition: Record<"blocked" | "passed" | "missed", Outcome> = {
  blocked: {
    title: "Detection",
    text: "It was treated as a threat and blocked.",
    variant: "ok",
    label: "Blocked",
  },
  passed: {
    title: "Detection",
    text: "It was treated as a threat, but let through: blocking is paused.",
    variant: "warn",
    label: "Not blocked",
  },
  missed: {
    title: "Detection",
    text: "It was not treated as a threat. A rewrite or a local domain of yours covers its name.",
    variant: "warn",
    label: "Missed",
  },
};

const sending: Record<
  Test["channels"][number]["state"],
  Omit<Outcome, "title">
> = {
  pending: { text: "Being sent.", variant: "muted", label: "Pending" },
  sent: {
    text: "The service took it. Look whether it shows up on your device.",
    variant: "ok",
    label: "Sent",
  },
  failed: { text: "It was not sent.", variant: "warn", label: "Failed" },
};

function Step({ title, text, variant, label }: Outcome) {
  return (
    <li>
      <div className="min-w-0 flex-[1_1_220px]">
        <p className="name">{title}</p>
        <p className="name text-[13px] text-muted">{text}</p>
      </div>
      <Pill variant={variant} dot={variant !== "muted"}>
        {label}
      </Pill>
    </li>
  );
}
