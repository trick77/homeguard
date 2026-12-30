import { useEffect, useRef, useState } from "react";

import {
  type Arrival,
  errorMessage,
  getRedirectCheck,
  type RedirectCheck as Check,
  startRedirectCheck,
} from "./api";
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

const guide =
  "https://github.com/trick77/homeguard/blob/master/docs/opnsense.md#redirecting-queries-for-other-resolvers";

/**
 * A query without an answer is asked again, by which the server knows it.
 * Windows does not repeat by itself.
 */
const options = "-retry=3 -timeout=2";

/**
 * One line for a POSIX shell and PowerShell. The usual resolver comes last: its
 * query proves that the others were sent. The dot at the end keeps the device's
 * search domain out.
 */
const commandOf = ({ names }: Check) =>
  [
    `nslookup ${options} ${names.ipv4}. 1.1.1.1`,
    `nslookup ${options} ${names.ipv6}. 2606:4700:4700::1111`,
    `nslookup ${options} ${names.direct}.`,
  ].join("; ");

/** Whether the router sends queries for other resolvers here. */
export function RedirectCheck() {
  const action = useAction();
  const [check, setCheck] = useState<Check>();

  const start = () =>
    void action.run(async () => setCheck(await startRedirectCheck()));

  return (
    <div className="grid gap-4">
      <Panel>
        <ul className="rows">
          <li>
            <div className="min-w-0 flex-[1_1_220px]">
              <p>Do queries for other resolvers arrive here?</p>
              <p className="text-[13px] text-muted">
                Only a device in the home network can find out, so the check is
                a command to run on one. It holds for the network that device is
                in.
              </p>
            </div>
            <Button
              variant={check ? "default" : "primary"}
              disabled={action.busy}
              onClick={start}
            >
              {check ? "Start again" : "Start check"}
            </Button>
            <Problem of={action} />
          </li>
          {check && <Running key={check.id} started={check} />}
        </ul>
      </Panel>
    </div>
  );
}

function Running({ started }: { started: Check }) {
  // Nothing changes any more once it is finished, and later the server forgets it.
  const last = useRef(started);
  const { data = started, error } = usePoll(async (signal) => {
    if (!last.current.finished)
      last.current = await getRedirectCheck(started.id, signal);
    return last.current;
  }, pollEvery);
  const { ipv4, ipv6, finished } = data;
  return (
    <>
      {!finished && (
        <li>
          <div className="min-w-0 grow">
            <p>
              Run this on a computer in the home network, in a terminal or in
              PowerShell, with any VPN off
            </p>
            <Command text={commandOf(started)} />
            <p role="status" className="mt-2 text-[13px] text-muted">
              Waiting for its last query. If the command is done and this stays,
              the computer does not use Homeguard as its resolver.
            </p>
          </div>
          {error && (
            <ErrorBox>
              {errorMessage(error)} A check ends after 15 minutes, then start
              again.
            </ErrorBox>
          )}
        </li>
      )}
      {(finished || ipv4 !== "missing") && (
        <Result version="IPv4" arrival={ipv4} />
      )}
      {(finished || ipv6 !== "missing") && (
        <Result version="IPv6" arrival={ipv6} />
      )}
      {finished && (ipv4 === "missing" || ipv6 === "missing") && (
        <Guide
          versions={[
            ...(ipv4 === "missing" ? (["IPv4"] as const) : []),
            ...(ipv6 === "missing" ? (["IPv6"] as const) : []),
          ]}
        />
      )}
    </>
  );
}

/** A command with a button that copies it. */
function Command({ text }: { text: string }) {
  const code = useRef<HTMLElement>(null);
  const [copied, setCopied] = useState<boolean>();
  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopied(undefined), 2_000);
    return () => clearTimeout(timer);
  }, [copied]);

  // Browsers hide navigator.clipboard from a page over plain http, which is how
  // Homeguard is usually opened. What is selected can be copied there too, and
  // stays selected for the keyboard when that is refused.
  const copy = () => {
    getSelection()?.selectAllChildren(code.current!);
    setCopied(document.execCommand("copy"));
  };

  return (
    <>
      <div className="mt-2 flex items-start gap-2 rounded-ui border border-border bg-bg p-2 pl-3">
        <code
          ref={code}
          className="name min-w-0 grow py-1 font-mono text-[13px] select-all"
        >
          {text}
        </code>
        <Button
          variant="plain"
          className="flex-none px-1.5 py-1.5"
          aria-label="Copy command"
          title="Copy command"
          onClick={copy}
        >
          <svg
            viewBox="0 0 16 16"
            className="size-4 fill-none stroke-current stroke-[1.5]"
            aria-hidden="true"
          >
            {copied ? (
              <path d="M3 8.5l3.5 3.5L13 4.5" />
            ) : (
              <>
                <rect x="5.5" y="5.5" width="8" height="8" rx="1.5" />
                <path d="M10.5 5.5V4A1.5 1.5 0 0 0 9 2.5H4A1.5 1.5 0 0 0 2.5 4v5A1.5 1.5 0 0 0 4 10.5h1.5" />
              </>
            )}
          </svg>
        </Button>
      </div>
      <p
        role="status"
        className={copied === false ? "mt-2 text-[13px]" : "sr-only"}
      >
        {copied && "Copied."}
        {copied === false &&
          "The browser did not copy it. It is selected: copy it with the keyboard."}
      </p>
    </>
  );
}

type Version = "IPv4" | "IPv6";

const results: Record<
  Arrival,
  { variant: "ok" | "warn"; label: string; text: string }
> = {
  redirected: {
    variant: "ok",
    label: "Redirected",
    text: "A query for another resolver arrived here and was answered.",
  },
  unanswered: {
    variant: "warn",
    label: "No answer gets back",
    text: "The query arrived here, but more than once: the device seems to get no answer. The guide says why that happens.",
  },
  refused: {
    variant: "warn",
    label: "Refused",
    text: "The redirect works, but Homeguard does not answer this device's address. Add the network's prefix to BACKEND_CLIENTS and restart Homeguard.",
  },
  missing: {
    variant: "warn",
    label: "Not redirected",
    text: "A query for another resolver did not arrive here. It went past Homeguard, or something on the way blocked it.",
  },
};

function Result({ version, arrival }: { version: Version; arrival: Arrival }) {
  const { variant, label, text } = results[arrival];
  // Without IPv6 on the device its query was never sent: no reason to warn.
  const unsure = version === "IPv6" && arrival === "missing";
  return (
    <li>
      <div className="min-w-0 flex-[1_1_220px]">
        <p>{version}</p>
        <p className="text-[13px] text-muted">
          {unsure
            ? "No query arrived. Either it is not redirected, or this device has no IPv6: then there is nothing to do."
            : text}
          {arrival === "unanswered" && (
            <>
              {" "}
              <GuideLink />
            </>
          )}
        </p>
      </div>
      <Pill variant={unsure ? "muted" : variant} dot={!unsure}>
        {unsure ? "Did not arrive" : label}
      </Pill>
    </li>
  );
}

const GuideLink = () => (
  <a href={guide} target="_blank" rel="noreferrer">
    Guide
  </a>
);

function Guide({ versions }: { versions: Version[] }) {
  const fields = [
    ["Interface", "the home network's, for example LAN"],
    ["Version", versions.join(", and a second rule for ")],
    ["Protocol", "TCP/UDP"],
    ["Invert Destination", "on"],
    ["Destination Address", "This Firewall"],
    ["Destination Port", "53"],
    [
      "Redirect Target IP",
      `the router's own ${versions.join(" or ")} address in that network`,
    ],
    ["Redirect Target Port", "53"],
    ["Firewall rule", "Pass"],
  ];
  return (
    <li>
      <div className="min-w-0 grow">
        <p>
          {versions.includes("IPv4")
            ? "Redirect them on OPNsense"
            : "If this network has IPv6, redirect it on OPNsense too"}
        </p>
        <p className="text-[13px] text-muted">
          With Homeguard on the router: Firewall &gt; NAT &gt; Destination NAT,
          add a rule, save and apply. Every further network, a guest network for
          example, needs one of its own.
        </p>
        <dl className="mt-3 grid gap-y-1 text-[13px]">
          {fields.map(([name, value]) => (
            <div key={name} className="flex flex-wrap gap-x-3">
              <dt className="w-[170px] flex-none text-muted">{name}</dt>
              <dd className="min-w-0">{value}</dd>
            </div>
          ))}
        </dl>
        <p className="mt-3 text-[13px] text-muted">
          Then start the check again. With Homeguard on another machine the rule
          needs more, or DNS stops working: <GuideLink />. Encrypted DNS is not
          caught by a redirect; &quot;DNS stays here&quot; in a profile refuses
          the known resolvers by name.
        </p>
      </div>
    </li>
  );
}
