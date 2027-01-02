import {
  type FormEvent,
  type ReactNode,
  useEffect,
  useId,
  useRef,
  useState,
} from "react";

import {
  addChannel,
  type AddrInfoState,
  type AddrInfoStatus,
  addUpstream,
  backupUrl,
  type BehaviourSettings,
  type CacheEntry,
  type CacheSearch,
  changePassword,
  type Channel,
  type ChannelTest,
  checkForUpdate,
  clearCache,
  deleteChannel,
  deleteUpstream,
  type Dns,
  type DnsSettings,
  type DnsUpstream,
  errorMessage,
  type Feature,
  getAddrInfo,
  getBehaviour,
  getChannels,
  getDns,
  getFeatures,
  getModel,
  getAutoIdentify,
  getUpdate,
  getUpstreams,
  installUpdate,
  type ModelStatus,
  orderUpstreams,
  removeAddrInfoKey,
  removeCacheEntry,
  removeCacheMatches,
  restoreBackup,
  type RestoreReport,
  searchCache,
  setAddrInfoKey,
  setBehaviour,
  setChannelEnabled,
  setDns,
  setAutoIdentify,
  setUpdateCheck,
  testChannel,
  type UpdateState,
} from "./api";
import { DetectionTest } from "./DetectionTest";
import { DnsRoutes } from "./DnsRoutes";
import {
  counted,
  formatDateTime,
  formatInteger,
  formatRelative,
} from "./format";
import { CheckedAddresses } from "./PublicAddress";
import { RedirectCheck } from "./RedirectCheck";
import { Link, navigate, useQueryParam } from "./router";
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
import { useUnsaved } from "./unsaved";

const pollEvery = 10_000;
/** By then the first DNSSEC probe of a new upstream is mostly through. */
const probeTime = 3_000;
const minLength = 10;

const reported = [
  "A device asks for a known threat: at once.",
  "The same device and name again: at most once in 6 hours.",
  "Several unusual signals on one device, or one on a freshly registered domain: at once.",
  "A single unusual signal: once a day, in a summary.",
  "A list has not updated for 3 days: once.",
  "Nuisances such as trackers: never.",
];

const addressShapes = [
  "ntfy://ntfy.sh/your-topic",
  "smtp://user:password@host:587/?from=a@example.com&to=b@example.com",
  "pushover://shoutrrr:token@userkey",
  "telegram://token@telegram?chats=id",
  "generic+https://example.com/hook",
];

const tabs = [
  { value: "system", label: "System" },
  { value: "dns", label: "DNS" },
  { value: "detection", label: "Detection" },
  { value: "notifications", label: "Notifications" },
] as const;

type Tab = (typeof tabs)[number]["value"];

/** The tab in the address; none or an unknown one is the first. */
function useTab(): Tab {
  const wanted = useQueryParam("tab");
  return (tabs.find(({ value }) => value === wanted) ?? tabs[0]).value;
}

/**
 * usePoll that also asks at once after a restore. What it has stays until the
 * answer is there: the page must not jump away from the restore's result.
 */
function useSettingsPoll<T>(
  fn: (signal: AbortSignal) => Promise<T>,
  /** How many restores there were. */
  restored: number,
) {
  const poll = usePoll(fn, pollEvery);
  const { reload } = poll;
  useEffect(() => {
    if (restored) reload();
  }, [restored, reload]);
  return poll;
}

export function Settings() {
  const tab = useTab();
  const [restored, setRestored] = useState(0);
  /** How often a feature was switched on the system tab. */
  const [changed, setChanged] = useState(0);
  // Here, not in a tab: what one tab saves, the other shows.
  const dns = useDns(restored);
  return (
    <>
      <PageHead title="Settings" />
      <div className="filters">
        <Seg
          label="Settings"
          options={tabs}
          value={tab}
          onChange={(next) => navigate(`/settings?tab=${next}`)}
        />
      </div>
      <TabPanel open={tab === "notifications"}>
        <Section
          title="Notification channels"
          lead="Threats and unusual behaviour are reported to every channel that is on. Nuisances such as trackers are never reported."
        >
          <Channels restored={restored} />
        </Section>
        <Section
          title="Detection test"
          lead="Checks the whole way, from a query on a device to the message about it."
        >
          <DetectionTest />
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
      </TabPanel>
      <TabPanel open={tab === "detection"}>
        <Section
          title="Behaviour"
          lead="Homeguard learns what is normal for each device and signals what is not."
        >
          <Behaviour restored={restored} />
        </Section>
        <Section
          title="Unknown devices"
          lead="What a device without a name of yours probably is. Only shown, never used to recognise or rate it."
        >
          <AutoIdentify restored={restored} />
        </Section>
        <Section
          title="Model"
          lead="A language model rates signals and writes explanations. It is set up through the environment."
        >
          <Model />
        </Section>
        <Section
          title="Address details"
          lead="Whose network an answer is in, and whether your own public addresses are on threat lists."
        >
          <AddressDetails />
        </Section>
      </TabPanel>
      <TabPanel open={tab === "dns"}>
        <Section
          title="DNS"
          lead="Who is asked, how much a client may ask and how long answers are reused."
        >
          <div className="grid gap-4">
            <Upstreams restored={restored} />
            <DnsRoutes restored={restored} />
            <DnsLoaded of={dns}>
              {(stored) => (
                <>
                  {/* The keys: a restore drops what was edited before it. */}
                  <RateLimit
                    key={`limit ${restored}`}
                    stored={stored}
                    dns={dns}
                  />
                  <Cache key={`cache ${restored}`} stored={stored} dns={dns} />
                  <Answers stored={stored} dns={dns} />
                  <CachedAnswers
                    count={stored.cacheEntries}
                    onChanged={dns.reload}
                  />
                </>
              )}
            </DnsLoaded>
          </div>
        </Section>
        <Section
          title="Redirect"
          lead="Some devices ask a resolver of their own choice. A rule on the router sends those queries here."
        >
          <RedirectCheck />
        </Section>
      </TabPanel>
      <TabPanel open={tab === "system"}>
        <Section
          title="Features"
          lead="What is switched on, and where to change it."
        >
          <Features
            restored={restored}
            open={tab === "system"}
            changed={changed}
          />
        </Section>
        <Section
          title="Updates"
          lead="Once a day Homeguard asks GitHub for its latest release. It never installs one by itself."
        >
          <Updates onChanged={() => setChanged((n) => n + 1)} />
        </Section>
        <Section title="Password">
          <ChangePassword />
        </Section>
        <Section title="Retention">
          <DnsLoaded of={dns}>
            {(stored) => <Retention key={restored} stored={stored} dns={dns} />}
          </DnsLoaded>
        </Section>
        <Section title="Backup" lead="The configuration as one file.">
          <Backup onRestored={() => setRestored((n) => n + 1)} />
        </Section>
      </TabPanel>
    </>
  );
}

/**
 * What a tab shows. Once opened it stays mounted, or what was typed and not
 * saved would be lost; before that it asks the server nothing.
 */
function TabPanel({ open, children }: { open: boolean; children: ReactNode }) {
  const [opened, setOpened] = useState(open);
  if (open && !opened) setOpened(true);
  return opened && <div hidden={!open}>{children}</div>;
}

const upstreamShapes = [
  "192.0.2.1",
  "tls://192.0.2.1",
  "https://192.0.2.1/dns-query",
];

function Upstreams({ restored }: { restored: number }) {
  const { data, error, reload } = useSettingsPoll(
    (signal) => stamped(getUpstreams(signal)),
    restored,
  );
  // One for all rows: moving and removing both change the order.
  const action = useAction();
  // Shown until an answer asked for after it was saved arrives, like useSwitch.
  const [sent, setSent] = useState<{ ids: number[]; at: number }>();
  const [added, setAdded] = useState(0);

  useEffect(() => {
    if (!added) return;
    const timer = window.setTimeout(reload, probeTime);
    return () => window.clearTimeout(timer);
  }, [added, reload]);

  const upstreams =
    data && sent && data.at < sent.at
      ? inOrder(data.value, sent.ids)
      : data?.value;

  async function move(from: number, to: number) {
    const ids = upstreams!.map(({ id }) => id);
    ids.splice(to, 0, ...ids.splice(from, 1));
    setSent({ ids, at: Infinity });
    const done = await action.run(async () => {
      await orderUpstreams(ids);
      const { at } = await stamped(Promise.resolve());
      setSent({ ids, at });
    });
    if (!done) setSent(sent);
    // After a failure too: the list may have changed elsewhere.
    reload();
  }

  return (
    <>
      {error && <ErrorBox>{errorMessage(error)}</ErrorBox>}
      {!upstreams && !error && <p className="text-muted">Loading …</p>}
      {upstreams && (
        <Panel
          title="Upstreams"
          note="Asked in this order: the next one stands in for one that fails. One that is not encrypted, behind one that is, then sends queries in clear text."
        >
          <ol className="rows">
            {upstreams.map((upstream, index) => (
              <UpstreamRow
                key={upstream.id}
                upstream={upstream}
                index={index}
                count={upstreams.length}
                busy={action.busy}
                onMove={(to) => void move(index, to)}
                onRemove={async () => {
                  const done = await action.run(() =>
                    deleteUpstream(upstream.id),
                  );
                  if (done) reload();
                  return done;
                }}
              />
            ))}
          </ol>
        </Panel>
      )}
      <Problem of={action} />
      <AddUpstream
        onDone={() => {
          reload();
          setAdded((n) => n + 1);
        }}
      />
    </>
  );
}

/** One that ids does not know yet goes last, as on the server. */
function inOrder(upstreams: DnsUpstream[], ids: number[]): DnsUpstream[] {
  const place = ({ id }: DnsUpstream) =>
    ids.includes(id) ? ids.indexOf(id) : ids.length;
  return [...upstreams].sort((a, b) => place(a) - place(b));
}

const dnssecStates: Record<DnsUpstream["dnssec"], string> = {
  validates: "Validates DNSSEC",
  does_not: "Does not validate DNSSEC",
  unknown: "DNSSEC unknown",
};

function UpstreamRow({
  upstream: { address, encrypted, dnssec, checkedAt },
  index,
  count,
  busy,
  onMove,
  onRemove,
}: {
  upstream: DnsUpstream;
  index: number;
  count: number;
  busy: boolean;
  onMove: (to: number) => void;
  onRemove: () => Promise<boolean>;
}) {
  // With its position: two can show the same address.
  const name = `upstream ${index + 1}, ${address}`;
  return (
    <li>
      <div className="min-w-0 flex-[1_1_220px]">
        <p className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
          <span className="text-muted tabular-nums">{index + 1}</span>
          <span className="name min-w-0 font-mono text-[13px]">{address}</span>
          <Pill variant={encrypted ? "plain" : "warn"}>
            {encrypted ? "Encrypted" : "Not encrypted"}
          </Pill>
        </p>
        <p className="text-[13px] text-muted">
          {dnssecStates[dnssec]} ·{" "}
          {checkedAt
            ? `checked ${formatRelative(checkedAt)}`
            : "not checked yet"}
        </p>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Button
          variant="plain"
          aria-label={`Move up ${name}`}
          disabled={busy || index === 0}
          onClick={() => onMove(index - 1)}
        >
          Move up
        </Button>
        <Button
          variant="plain"
          aria-label={`Move down ${name}`}
          disabled={busy || index === count - 1}
          onClick={() => onMove(index + 1)}
        >
          Move down
        </Button>
        {count > 1 && (
          <Remove
            name={name}
            question="Remove this upstream?"
            busy={busy}
            onRemove={onRemove}
          />
        )}
      </div>
    </li>
  );
}

function AddUpstream({ onDone }: { onDone: () => void }) {
  const action = useAction();
  const [address, setAddress] = useState("");
  useUnsaved(address.trim() !== "", "Add upstream");

  async function submit(event: FormEvent) {
    event.preventDefault();
    const typed = address.trim();
    if (!typed) return action.fail("Enter an address.");
    if (!(await action.run(() => addUpstream(typed)))) return;
    // What was typed meanwhile stays.
    setAddress((now) => (now === address ? "" : now));
    onDone();
  }

  return (
    <Panel title="Add upstream" padded>
      <form
        noValidate
        className="form"
        onSubmit={(event) => void submit(event)}
      >
        <TextField
          label="Address"
          placeholder={upstreamShapes[1]}
          value={address}
          onChange={setAddress}
        />
        <Button type="submit" variant="primary" disabled={action.busy}>
          {action.busy ? "Checking …" : "Add upstream"}
        </Button>
      </form>
      <Problem of={action} />
      <p className="note">
        IP addresses only, no names. It is saved only if it answers. It looks
        like one of these:
      </p>
      <ul className="mt-1.5 grid gap-1">
        {upstreamShapes.map((shape) => (
          <li key={shape} className="mono name">
            {shape}
          </li>
        ))}
      </ul>
    </Panel>
  );
}

interface DnsState {
  /** The last good answer or, if that is newer, what was saved. */
  stored: Dns | undefined;
  /** Of stored, see useSwitch. */
  at: number;
  error: Error | undefined;
  /** One of the forms or switches is being saved: each sends all settings. */
  busy: boolean;
  /** Sends all settings: the others as they are on the server now. */
  save: (part: Partial<DnsSettings>) => Promise<void>;
  /** Asks the server now. */
  reload: () => void;
}

/** One for the DNS settings and the retention: they are stored together. */
function useDns(restored: number): DnsState {
  const { data, error, reload } = useSettingsPoll(
    (signal) => stamped(getDns(signal)),
    restored,
  );
  const [saved, setSaved] = useState<{ value: Dns; at: number }>();
  const [busy, setBusy] = useState(false);
  const last = saved && !(data && data.at > saved.at) ? saved : data;
  return {
    stored: last?.value,
    at: last?.at ?? 0,
    error,
    busy,
    reload,
    save: async (part) => {
      setBusy(true);
      try {
        const value = await setDns({ ...(await getDns()), ...part });
        setSaved(await stamped(Promise.resolve(value)));
      } finally {
        setBusy(false);
      }
    },
  };
}

function DnsLoaded({
  of: { stored, error },
  children,
}: {
  of: DnsState;
  children: (stored: Dns) => ReactNode;
}) {
  const problem = error && <ErrorBox>{errorMessage(error)}</ErrorBox>;
  if (!stored) return problem || <p className="text-muted">Loading …</p>;
  return (
    <div className="grid gap-4">
      {problem}
      {children(stored)}
    </div>
  );
}

type NumberSetting = {
  [K in keyof DnsSettings]: DnsSettings[K] extends number ? K : never;
}[keyof DnsSettings];

/** The server's ranges, and what each is called when it is not kept. */
const ranges: Record<NumberSetting, [name: string, lo: number, hi: number]> = {
  rateLimit: ["The rate limit", 0, 10_000],
  cacheSize: ["The cache size", 0, 1_000_000],
  cacheMinTtl: ["The minimum TTL", 0, 3_600],
  cacheMaxTtl: ["The maximum TTL", 60, 604_800],
  keepQueriesDays: ["The days queries are kept", 1, 365],
  keepHistoryDays: ["The days counters and signals are kept", 14, 730],
};

const maxExempt = 64;

const isBetween = (text: string, lo: number, hi: number) =>
  /^\d+$/.test(text.trim()) && Number(text) >= lo && Number(text) <= hi;

/**
 * A form for some of the settings. What is not edited follows the server;
 * an edit stays until it is saved.
 */
function useDnsForm<T extends object>(
  /** See useUnsaved. */
  name: string,
  dns: DnsState,
  values: T,
  /** What to send, or what is wrong. */
  read: (values: T) => Partial<DnsSettings> | string,
) {
  const action = useAction();
  const [edits, setEdits] = useState<Partial<T>>({});
  const [saved, setSaved] = useState(false);
  const form = { ...values, ...edits };
  // Not whether there are any: the server may have caught up with them.
  const dirty = (Object.keys(edits) as (keyof T)[]).some(
    (key) => edits[key] !== values[key],
  );
  useUnsaved(dirty, name);
  return {
    form,
    row: {
      busy: dns.busy,
      saved,
      dirty,
      action,
      onDiscard: () => {
        setEdits({});
        action.fail(undefined);
      },
    },
    edit: (part: Partial<T>) => {
      setSaved(false);
      // It was about what is no longer there.
      action.fail(undefined);
      // What is typed back follows the server again.
      setEdits(
        (before) =>
          Object.fromEntries(
            Object.entries({ ...before, ...part }).filter(
              // During a save values are the old ones: this is typed anew.
              ([key, value]) => dns.busy || value !== values[key as keyof T],
            ),
          ) as Partial<T>,
      );
    },
    submit: async (event: FormEvent) => {
      event.preventDefault();
      setSaved(false);
      const part = read(form);
      if (typeof part === "string") return action.fail(part);
      if (!(await action.run(() => dns.save(part)))) return;
      // What was typed meanwhile is not saved yet.
      setEdits((now) => (now === edits ? {} : now));
      setSaved(true);
    },
  };
}

/** Reads the fields that hold numbers, or says which one is wrong. */
function readNumbers<K extends NumberSetting>(
  form: Record<K, string>,
  keys: readonly K[],
): Record<K, number> | string {
  for (const key of keys) {
    const [name, lo, hi] = ranges[key];
    if (!isBetween(form[key], lo, hi))
      return `${name} must be a whole number from ${formatInteger(lo)} to ${formatInteger(hi)}.`;
  }
  return Object.fromEntries(
    keys.map((key) => [key, Number(form[key])]),
  ) as Record<K, number>;
}

function RateLimit({ stored, dns }: { stored: Dns; dns: DnsState }) {
  const { row, form, edit, submit } = useDnsForm(
    "Rate limit",
    dns,
    {
      rateLimit: String(stored.rateLimit),
      rateLimitExempt: stored.rateLimitExempt.join("\n"),
    },
    ({ rateLimitExempt, ...texts }) => {
      const numbers = readNumbers(texts, ["rateLimit"]);
      if (typeof numbers === "string") return numbers;
      const exempt = rateLimitExempt.split(/[\s,]+/).filter(Boolean);
      if (exempt.length > maxExempt)
        return `At most ${maxExempt} addresses or networks can be exempt.`;
      return { ...numbers, rateLimitExempt: exempt };
    },
  );

  return (
    <Panel title="Rate limit">
      <form noValidate onSubmit={(event) => void submit(event)}>
        <ul className="rows">
          <NumberRow
            label="Rate limit per client"
            hint="0 switches it off. Bursts up to three times that pass."
            unit="queries per second"
            value={form.rateLimit}
            onChange={(rateLimit) => edit({ rateLimit })}
          />
          <li className="items-start">
            <div className="min-w-0 flex-[1_1_220px]">
              <label htmlFor="rate-limit-exempt">Never limited</label>
              <p className="text-[13px] text-muted">
                One address or network per line, for example 192.168.1.0/24.
              </p>
            </div>
            <TextArea
              id="rate-limit-exempt"
              // As wide as a number with its unit.
              className="w-[250px]"
              rows={3}
              value={form.rateLimitExempt}
              onChange={(rateLimitExempt) => edit({ rateLimitExempt })}
            />
          </li>
          <SaveRow {...row} />
        </ul>
      </form>
    </Panel>
  );
}

function Cache({ stored, dns }: { stored: Dns; dns: DnsState }) {
  const { row, form, edit, submit } = useDnsForm(
    "Cache",
    dns,
    {
      cacheSize: String(stored.cacheSize),
      cacheMinTtl: String(stored.cacheMinTtl),
      cacheMaxTtl: String(stored.cacheMaxTtl),
    },
    (texts) => {
      const numbers = readNumbers(texts, [
        "cacheSize",
        "cacheMinTtl",
        "cacheMaxTtl",
      ]);
      if (typeof numbers === "string") return numbers;
      if (numbers.cacheMinTtl > numbers.cacheMaxTtl)
        return "The minimum TTL must not be above the maximum TTL.";
      return numbers;
    },
  );

  return (
    <Panel title="Cache">
      <form noValidate onSubmit={(event) => void submit(event)}>
        <ul className="rows">
          <NumberRow
            label="Cache size"
            hint="0 switches the cache off."
            unit="entries"
            value={form.cacheSize}
            onChange={(cacheSize) => edit({ cacheSize })}
          />
          <NumberRow
            label="Minimum TTL"
            hint="Answers are kept at least this long."
            unit="seconds"
            value={form.cacheMinTtl}
            onChange={(cacheMinTtl) => edit({ cacheMinTtl })}
          />
          <NumberRow
            label="Maximum TTL"
            hint="Answers are kept at most this long."
            unit="seconds"
            value={form.cacheMaxTtl}
            onChange={(cacheMaxTtl) => edit({ cacheMaxTtl })}
          />
          <SaveRow {...row} />
        </ul>
      </form>
    </Panel>
  );
}

function Answers({ stored, dns }: { stored: Dns; dns: DnsState }) {
  return (
    <Panel title="Answers">
      <ul className="rows">
        <DnsSwitchRow
          name="cacheOptimistic"
          label="Serve expired answers while refreshing them"
          hint="Names stay fast, and resolve during a short outage of the upstream."
          stored={stored}
          dns={dns}
        />
        <DnsSwitchRow
          name="rebindProtection"
          label="Refuse public names that point into the home"
          hint="Keeps a web page from reaching the router or a NAS through a browser. A public domain of your own for a device at home then has to be allowed under Lists."
          stored={stored}
          dns={dns}
        />
      </ul>
    </Panel>
  );
}

function DnsSwitchRow({
  name,
  label,
  hint,
  stored,
  dns,
}: {
  name: "cacheOptimistic" | "rebindProtection";
  label: string;
  hint: string;
  stored: Dns;
  dns: DnsState;
}) {
  const action = useAction();
  const toggle = useSwitch(stored[name], dns.at, action, {
    send: (on) => dns.save({ [name]: on }),
    onDone: dns.reload,
  });
  return (
    <li>
      <div className="min-w-0 flex-[1_1_220px]">
        <p>{label}</p>
        <p className="text-[13px] text-muted">{hint}</p>
      </div>
      <Switch label={label} {...toggle} disabled={dns.busy} />
      <Problem of={action} />
    </li>
  );
}

/** 40 → "40 s", 250 → "4 min", 7300 → "2 h", 200000 → "2 d" */
function shortTime(seconds: number): string {
  if (seconds < 60) return `${seconds} s`;
  if (seconds < 3_600) return `${Math.floor(seconds / 60)} min`;
  if (seconds < 86_400) return `${Math.floor(seconds / 3_600)} h`;
  return `${Math.floor(seconds / 86_400)} d`;
}

const entryKey = ({ name, type }: CacheEntry) => `${name} ${type}`;

function CachedAnswers({
  count,
  onChanged,
}: {
  /** All that are cached now. */
  count: number;
  /** Answers are gone, count is wrong now. */
  onChanged: () => void;
}) {
  const [text, setText] = useState("");
  /** Of the last search; undefined before one. */
  const [found, setFound] = useState<CacheSearch & { search: string }>();
  const lookup = useAction();
  // Not lookup.busy: that one ends with a search that a newer one aborted.
  const [searching, setSearching] = useState(false);
  const running = useRef<AbortController>(undefined);
  useEffect(() => () => running.current?.abort(), []);

  const removal = useAction();
  // What the last removal was about, its problem shows there: an entry's key,
  // "all" or "cache". No key is like these, a key has a space.
  const [target, setTarget] = useState("");
  const [removed, setRemoved] = useState("");
  const [cleared, setCleared] = useState(false);
  // One at a time: a search under way would bring back what is removed now.
  const busy = searching || removal.busy;

  function forgetLast() {
    setRemoved("");
    setCleared(false);
    removal.fail(undefined);
  }

  async function look(search: string) {
    running.current?.abort();
    const controller = new AbortController();
    running.current = controller;
    const { signal } = controller;
    setSearching(true);
    const done = await lookup.run(async () => {
      try {
        const answer = await searchCache(search, signal);
        if (!signal.aborted) setFound({ ...answer, search });
      } catch (error) {
        if (!signal.aborted) throw error;
      }
    });
    if (signal.aborted) return;
    setSearching(false);
    if (!done) setFound(undefined);
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    forgetLast();
    const search = text.trim();
    if (search) return void look(search);
    running.current?.abort();
    setSearching(false);
    setFound(undefined);
    lookup.fail(undefined);
  }

  async function remove(about: string, send: () => Promise<unknown>) {
    forgetLast();
    setTarget(about);
    const done = await removal.run(send);
    if (done) onChanged();
    return done;
  }

  async function removeEntry(entry: CacheEntry) {
    const { name, type } = entry;
    if (!(await remove(entryKey(entry), () => removeCacheEntry(name, type))))
      return;
    setRemoved(`Removed ${name} ${type}.`);
    if (!found) return;
    const entries = found.entries.filter((other) => other !== entry);
    const matches = Math.max(found.matches - 1, entries.length);
    setFound({ ...found, entries, matches });
    // The last one shown, but the search had cut off others.
    if (!entries.length && matches) await look(found.search);
  }

  const emptyList = () =>
    setFound((now) => now && { ...now, matches: 0, entries: [] });

  async function removeAll(search: string) {
    const done = await remove("all", async () => {
      const answer = await removeCacheMatches(search);
      setRemoved(`Removed ${counted(answer.removed, "answer")}.`);
    });
    if (done) emptyList();
    return done;
  }

  async function clear() {
    if (!(await remove("cache", clearCache))) return;
    setCleared(true);
    emptyList();
  }

  const matches = found && counted(found.matches, "match", "matches");
  return (
    <Panel title="Cached answers">
      <div className="pad">
        <form noValidate className="form" onSubmit={submit}>
          <TextField label="Search a name" value={text} onChange={setText} />
          <Button type="submit" disabled={removal.busy}>
            Search
          </Button>
        </form>
        <Problem of={lookup} />
        {!found && (
          <p className="mt-2.5 text-[13px] text-muted">
            {counted(count, "answer is", "answers are")} cached. Search a name
            to see or remove its entries.
          </p>
        )}
        <p
          role="status"
          className="name text-[13px] text-muted not-empty:mt-2.5"
        >
          {removed}
        </p>
      </div>
      {found && (
        <div className="border-t border-border-soft">
          {found.entries.length ? (
            <ul className="rows">
              {found.entries.map((entry) => {
                const key = entryKey(entry);
                return (
                  <CacheRow
                    key={key}
                    entry={entry}
                    busy={busy}
                    onRemove={() => void removeEntry(entry)}
                  >
                    {target === key && <Problem of={removal} />}
                  </CacheRow>
                );
              })}
              <li>
                {found.matches > found.entries.length && (
                  <p className="min-w-0 flex-[1_1_220px] text-[13px] text-muted">
                    {`Showing ${formatInteger(found.entries.length)} of ${formatInteger(found.matches)}. Narrow the search.`}
                  </p>
                )}
                {/* At the right edge without the text beside it too. */}
                <div className="ml-auto">
                  <Remove
                    // Another search takes the question back.
                    key={found.search}
                    name={`all ${matches}`}
                    label={`Remove all ${matches}`}
                    question={`Remove all ${matches}?`}
                    busy={busy}
                    onRemove={() => removeAll(found.search)}
                  />
                </div>
                {target === "all" && <Problem of={removal} />}
              </li>
            </ul>
          ) : (
            <Empty>No cached answer matches.</Empty>
          )}
        </div>
      )}
      <div className="rows border-t border-border-soft">
        <div>
          <div className="min-w-0 flex-[1_1_220px]">
            <p>Stored answers</p>
            <p className="text-[13px] text-muted">
              Once cleared, every name is asked of the upstream again.
            </p>
          </div>
          <div>
            <span
              role="status"
              className="text-[13px] text-muted not-empty:mr-3"
            >
              {cleared && "Cache cleared."}
            </span>
            <Button disabled={busy} onClick={() => void clear()}>
              Clear cache
            </Button>
          </div>
          {target === "cache" && <Problem of={removal} />}
        </div>
      </div>
    </Panel>
  );
}

function CacheRow({
  entry: { name, type, answer, more, state, seconds },
  busy,
  onRemove,
  children,
}: {
  entry: CacheEntry;
  busy: boolean;
  onRemove: () => void;
  /** On a line of its own. */
  children: ReactNode;
}) {
  // An expired one without an answer says the same as no_data did.
  const noData = state === "no_data" || (state === "stale" && answer === "");
  const negative = state === "no_name" || noData;
  const time = shortTime(seconds);
  return (
    <li>
      <div className="min-w-0 flex-[1_1_220px]">
        <p className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
          <span className="name font-mono text-[13px]">{name}</span>
          <Pill>{type}</Pill>
          {negative && <Pill variant="muted">Negative</Pill>}
          {state === "stale" && <Pill variant="muted">Stale</Pill>}
        </p>
        <p className="text-[13px] text-muted">
          {state === "no_name" && "no such name"}
          {noData && "no record of this type"}
          {!negative && <span className="mono name">{answer}</span>}
          {more > 0 && ` +${formatInteger(more)}`},{" "}
          {state === "stale" ? `expired ${time} ago` : `${time} left`}
        </p>
      </div>
      <Button
        variant="plain"
        aria-label={`Remove ${name} ${type}`}
        disabled={busy}
        onClick={onRemove}
      >
        Remove
      </Button>
      {children}
    </li>
  );
}

function Retention({ stored, dns }: { stored: Dns; dns: DnsState }) {
  const { row, form, edit, submit } = useDnsForm(
    "Retention",
    dns,
    {
      keepQueriesDays: String(stored.keepQueriesDays),
      keepHistoryDays: String(stored.keepHistoryDays),
    },
    (texts) => readNumbers(texts, ["keepQueriesDays", "keepHistoryDays"]),
  );
  return (
    <div>
      <Panel>
        <form noValidate onSubmit={(event) => void submit(event)}>
          <ul className="rows">
            <NumberRow
              label="Keep queries for"
              hint="The names asked stay in the statistics, without the device, for up to 30 days."
              unit="days"
              value={form.keepQueriesDays}
              onChange={(keepQueriesDays) => edit({ keepQueriesDays })}
            />
            <NumberRow
              label="Keep hourly counters and closed signals for"
              unit="days"
              value={form.keepHistoryDays}
              onChange={(keepHistoryDays) => edit({ keepHistoryDays })}
            />
            <SaveRow {...row} />
          </ul>
        </form>
      </Panel>
      <p className="note">
        The query log holds about {counted(stored.queryRows, "row")}. Incidents
        are kept.
      </p>
    </div>
  );
}

/** The text of a file that holds JSON; undefined for any other. */
async function readJson(file: File): Promise<string | undefined> {
  try {
    const text = await file.text();
    JSON.parse(text);
    return text;
  } catch {
    return undefined;
  }
}

function Backup({ onRestored }: { onRestored: () => void }) {
  const action = useAction();
  const fileId = useId();
  const [picked, setPicked] = useState<{ name: string; contents: string }>();
  // The buttons that had the focus are gone, the file field takes it.
  const [asked, setAsked] = useState(false);
  const [report, setReport] = useState<RestoreReport>();

  async function pick(file: File) {
    setReport(undefined);
    action.fail(undefined);
    const contents = await readJson(file);
    if (contents === undefined)
      return action.fail(`${file.name} is not a backup: it holds no JSON.`);
    setPicked({ name: file.name, contents });
    setAsked(true);
  }

  async function restore(contents: string) {
    const done = await action.run(async () =>
      setReport(await restoreBackup(contents)),
    );
    setPicked(undefined);
    if (done) onRestored();
  }

  return (
    <Panel>
      <div className="rows">
        <div>
          <div className="min-w-0 max-w-[90ch] flex-[1_1_220px]">
            <p>Save the configuration</p>
            <p className="text-[13px] text-muted">
              Holds the lists, own domains, profiles with their devices,
              rewrites, settings, upstreams and notification channels. Not the
              password, the query log, incidents or what was learned.
            </p>
            <p className="mt-1 text-[13px] text-ochre">
              Keep the file private, it contains keys: the addresses of lists
              and upstreams in full, those of channels encrypted.
            </p>
          </div>
          <a
            href={backupUrl}
            download
            className="btn inline-block text-ink hover:no-underline"
          >
            Download backup
          </a>
        </div>
        <div>
          <div className="min-w-0 max-w-[90ch] flex-[1_1_220px]">
            <label htmlFor={picked ? undefined : fileId}>
              Restore from a backup
            </label>
            <p className="text-[13px] text-muted">
              Choose a file downloaded here. Nothing changes before you confirm.
            </p>
          </div>
          {picked ? (
            <div
              role="group"
              aria-label="Confirm the restore"
              className="basis-full"
            >
              <p className="name max-w-[90ch] text-sm">
                Replace the current configuration with {picked.name}? Lists,
                domains, profiles, rewrites, settings, upstreams and channels
                that are not in the file are removed. The query log, incidents
                and the password stay.
              </p>
              <div className="mt-3 flex flex-wrap gap-2">
                <Button
                  variant="primary"
                  disabled={action.busy}
                  onClick={() => void restore(picked.contents)}
                >
                  {action.busy ? "Restoring …" : "Restore"}
                </Button>
                <Button
                  autoFocus
                  disabled={action.busy}
                  onClick={() => setPicked(undefined)}
                >
                  Cancel
                </Button>
              </div>
            </div>
          ) : (
            <input
              id={fileId}
              type="file"
              accept=".json,application/json"
              className="field"
              autoFocus={asked}
              onChange={({ target }) => {
                const file = target.files?.[0];
                if (file) void pick(file);
                // The same file, corrected, has to count as a new choice.
                target.value = "";
              }}
            />
          )}
          <Problem of={action} />
          <div role="status" className="basis-full empty:absolute">
            {report && <Restored report={report} />}
          </div>
        </div>
      </div>
    </Panel>
  );
}

const parts: Record<RestoreReport["notReloaded"][number], string> = {
  lists: "lists, domains and profiles",
  devices: "the profiles of devices",
  dns: "DNS settings, upstreams and rewrites",
};

function Restored({
  report: {
    skippedChannels,
    skippedLists,
    skippedServices,
    skippedDevices,
    notReloaded,
  },
}: {
  report: RestoreReport;
}) {
  return (
    <div className="name grid max-w-[90ch] gap-2 text-sm">
      <p>Configuration restored.</p>
      {skippedChannels.length > 0 && (
        <p className="error-box">
          These channels could not be read, because the file comes from an
          instance with another secret key: {skippedChannels.join(", ")}. Add
          them again. The channels from before the restore are gone: if none is
          left, no notification goes out until you add one.
        </p>
      )}
      {notReloaded.length > 0 && (
        <p className="text-ochre">
          Restart Homeguard: until then it still runs on the old configuration
          for {notReloaded.map((part) => parts[part]).join("; ")}.
        </p>
      )}
      {skippedLists.length > 0 && (
        <p className="text-muted">
          Left out, because this version does not know these lists of the
          catalogue: {skippedLists.join(", ")}.
        </p>
      )}
      {skippedServices.length > 0 && (
        <p className="text-ochre">
          No longer blocked, because this version does not know these services:{" "}
          {skippedServices.join(", ")}.
        </p>
      )}
      {skippedDevices.length > 0 && (
        <p className="text-muted">
          These may not have their name and profile, because another device here
          has their address: {skippedDevices.join(", ")}.
        </p>
      )}
    </div>
  );
}

function NumberRow({
  label,
  hint,
  unit,
  value,
  onChange,
}: {
  label: string;
  hint?: string;
  unit: string;
  value: string;
  onChange: (value: string) => void;
}) {
  const id = useId();
  return (
    <li>
      <div className="min-w-0 flex-[1_1_220px]">
        <label htmlFor={id}>{label}</label>
        {hint && <p className="text-[13px] text-muted">{hint}</p>}
      </div>
      {/* The units take the same width, so that the fields line up. */}
      <div className="flex items-center gap-2.5">
        <input
          id={id}
          type="text"
          inputMode="numeric"
          autoComplete="off"
          className="field w-28 text-right tabular-nums"
          value={value}
          onChange={(event) => onChange(event.target.value)}
        />
        <span className="w-32 text-[13px] text-muted">{unit}</span>
      </div>
    </li>
  );
}

function SaveRow({
  busy,
  saved,
  dirty,
  action,
  onDiscard,
}: {
  busy: boolean;
  saved: boolean;
  /** Something is not as it is stored. */
  dirty: boolean;
  action: Action;
  onDiscard: () => void;
}) {
  return (
    <li className="justify-end">
      <span
        role="status"
        className={`text-[13px] ${dirty ? "text-ochre" : "text-muted"}`}
      >
        {dirty ? "Unsaved changes" : saved && "Saved."}
      </span>
      {dirty && (
        <Button
          disabled={busy}
          onClick={({ currentTarget }) => {
            // The button that has the focus goes.
            currentTarget.form?.querySelector("input")?.focus();
            onDiscard();
          }}
        >
          Discard
        </Button>
      )}
      <Button type="submit" variant="primary" disabled={busy || !dirty}>
        Save
      </Button>
      <Problem of={action} />
    </li>
  );
}

function Channels({ restored }: { restored: number }) {
  const { data, error, reload } = useSettingsPoll(
    (signal) => stamped(getChannels(signal)),
    restored,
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
              No channel yet. Without one, threats and unusual behaviour only
              show up here.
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
  if (!enabled) return <Pill variant="muted">Switched off</Pill>;
  if (lastResult === "ok")
    return (
      <Pill variant="ok" dot>
        Works
      </Pill>
    );
  if (lastResult === "failed")
    return (
      <Pill variant="warn" dot>
        Failed
      </Pill>
    );
  return <Pill variant="muted">Not tested</Pill>;
}

function AddChannel({ onDone }: { onDone: () => void }) {
  const action = useAction();
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  useUnsaved(
    [name, url].some((text) => text.trim()),
    "Add channel",
  );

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

const sensitivities = [
  { value: "low", label: "Low" },
  { value: "normal", label: "Normal" },
  { value: "high", label: "High" },
] as const;

const hours = Array.from(
  { length: 24 },
  (_, hour) => `${String(hour).padStart(2, "0")}:00`,
);

const registration = "Look up the registration date of suspicious domains";

function Behaviour({ restored }: { restored: number }) {
  const { data, error } = useSettingsPoll(
    (signal) => stamped(getBehaviour(signal)),
    restored,
  );
  const action = useAction();
  // Shown until an answer asked for after it was saved arrives, like useSwitch.
  const [sent, setSent] = useState<{ value: BehaviourSettings; at: number }>();
  const problem = error && <ErrorBox>{errorMessage(error)}</ErrorBox>;
  if (!data) return problem || <p className="text-muted">Loading …</p>;
  const settings = sent && data.at < sent.at ? sent.value : data.value;

  async function change(part: Partial<BehaviourSettings>) {
    const next = { ...settings, ...part };
    setSent({ value: next, at: Infinity });
    const done = await action.run(async () => {
      const stored = await setBehaviour(next);
      setSent(await stamped(Promise.resolve(stored)));
    });
    if (!done) setSent(sent);
  }

  return (
    <div className="grid gap-4">
      {problem}
      {/* Each change sends all of them: one at a time. */}
      <fieldset disabled={action.busy} className="min-w-0">
        <Panel>
          <ul className="rows">
            <li>
              <div className="min-w-0 flex-[1_1_220px]">
                <p>Sensitivity</p>
                <p className="text-[13px] text-muted">
                  High signals more and is wrong more often, Low signals only
                  what stands out clearly.
                </p>
              </div>
              <Seg
                label="Sensitivity"
                options={sensitivities}
                value={settings.sensitivity}
                onChange={(sensitivity) => void change({ sensitivity })}
              />
            </li>
            <li>
              <div className="min-w-0 flex-[1_1_220px]">
                <label htmlFor="digest-hour">Daily summary</label>
                <p className="text-[13px] text-muted">
                  New signals are reported once a day at this hour, local time
                  of the server.
                </p>
              </div>
              <select
                id="digest-hour"
                className="field"
                value={settings.digestHour}
                onChange={(event) =>
                  void change({ digestHour: Number(event.target.value) })
                }
              >
                {hours.map((label, hour) => (
                  <option key={label} value={hour}>
                    {label}
                  </option>
                ))}
              </select>
            </li>
            <li>
              <div className="min-w-0 flex-[1_1_220px]">
                <p>Weekly summary</p>
                <p className="text-[13px] text-muted">
                  Sent on Mondays at the hour of the daily summary.
                </p>
              </div>
              <Switch
                label="Weekly summary"
                checked={settings.weeklySummary}
                onChange={(weeklySummary) => void change({ weeklySummary })}
              />
            </li>
            <li>
              <div className="min-w-0 flex-[1_1_220px]">
                <p>{registration}</p>
                <p className="text-[13px] text-muted">
                  The registry then sees those domain names. Without it the
                  model's verdict never damps a signal.
                </p>
              </div>
              <Switch
                label={registration}
                checked={settings.rdap}
                onChange={(rdap) => void change({ rdap })}
              />
            </li>
          </ul>
        </Panel>
      </fieldset>
      <Problem of={action} />
    </div>
  );
}

const autoIdentify = "Identify unknown devices";

function AutoIdentify({ restored }: { restored: number }) {
  const { data, error, reload } = useSettingsPoll(
    (signal) => stamped(getAutoIdentify(signal)),
    restored,
  );
  const action = useAction();
  const toggle = useSwitch(
    data?.value.enabled ?? false,
    data?.at ?? 0,
    action,
    {
      send: setAutoIdentify,
      onDone: reload,
    },
  );
  const problem = error && <ErrorBox>{errorMessage(error)}</ErrorBox>;
  if (!data) return problem || <p className="text-muted">Loading …</p>;
  return (
    <div className="grid gap-4">
      {problem}
      <Panel>
        <ul className="rows">
          <li>
            <div className="min-w-0 flex-[1_1_220px]">
              <p>{autoIdentify}</p>
              <p className="text-[13px] text-muted">
                Asks them over the network, tries about 60 ports and listens to
                their DHCP requests. An intrusion detection may report that as a
                port scan. What they answer can go to the language model.
              </p>
            </div>
            <Switch label={autoIdentify} {...toggle} />
            <Problem of={action} />
          </li>
        </ul>
      </Panel>
    </div>
  );
}

const modelStatus: Record<
  ModelStatus,
  { variant: "ok" | "warn" | "muted"; label: string }
> = {
  ok: { variant: "ok", label: "Working" },
  missing: { variant: "muted", label: "Not set up" },
  failing: { variant: "warn", label: "Not answering" },
  budget: { variant: "warn", label: "Daily budget used up" },
};

function Model() {
  const { data, error } = usePoll(getModel, pollEvery);
  const problem = error && <ErrorBox>{errorMessage(error)}</ErrorBox>;
  if (!data) return problem || <p className="text-muted">Loading …</p>;
  return (
    <div className="grid gap-4">
      {problem}
      <Panel>
        <ul className="rows">
          <ModelRow
            task="Rates signals, guesses what a device is"
            model={data.model}
            status={data.status}
          />
          <ModelRow
            task="Writes explanations and the weekly summary"
            model={data.textModel}
            status={data.textStatus}
          />
          <li>
            <div className="min-w-0">
              <p>
                {formatInteger(data.callsToday)} of{" "}
                {formatInteger(data.dailyCalls)} calls today
              </p>
              {data.lastOkAt && (
                <p className="text-[13px] text-muted">
                  Last good answer {formatRelative(data.lastOkAt)}
                </p>
              )}
              {data.lastError && (
                <p className="name text-[13px] text-ochre">
                  Last error: {data.lastError}
                </p>
              )}
            </div>
          </li>
        </ul>
      </Panel>
      {data.status === "missing" ? (
        <p className="name max-w-[90ch] text-ochre">
          No model is set up, so signals are not rated. Set BACKEND_LLM_MODEL
          and the key of its provider (LLMWIRE_&lt;PROVIDER&gt;_API_KEY) in
          /usr/local/etc/homeguard/homeguard.env, then run service homeguard
          restart.
        </p>
      ) : (
        data.textStatus === "missing" && (
          <p className="max-w-[90ch] text-muted">
            No text model is set up: incidents get no explanation and the weekly
            summary only its figures.
          </p>
        )
      )}
    </div>
  );
}

function ModelRow({
  task,
  model,
  status,
}: {
  task: string;
  model: string;
  status: ModelStatus;
}) {
  const { variant, label } = modelStatus[status];
  return (
    <li>
      <div className="min-w-0 flex-[1_1_220px]">
        <p>{task}</p>
        {model && <p className="mono name">{model}</p>}
      </div>
      <Pill variant={variant} dot={variant !== "muted"}>
        {label}
      </Pill>
    </li>
  );
}

/** How current the downloaded networks are. */
function NetworkData({
  state: { networksAt, networksError },
}: {
  state: AddrInfoState;
}) {
  const from = networksAt && `From ${formatDateTime(networksAt)}.`;
  const failed = networksError && `The last download failed: ${networksError}.`;
  return (
    <li>
      <div className="min-w-0 flex-[1_1_220px]">
        <p>Networks by ipverse</p>
        <p className="name text-[13px] text-muted">
          {[from, failed].filter(Boolean).join(" ") ||
            "They are being downloaded."}
        </p>
      </div>
      {failed ? (
        <Pill variant="warn" dot>
          Not updated
        </Pill>
      ) : (
        <Pill variant={from ? "ok" : "muted"} dot={from !== null}>
          {from ? "Ready" : "Loading"}
        </Pill>
      )}
    </li>
  );
}

const addrInfoStatus: Record<
  AddrInfoStatus,
  {
    variant: "ok" | "warn" | "muted";
    label: string;
    text: (state: AddrInfoState) => string;
  }
> = {
  off: {
    variant: "muted",
    label: "Not set up",
    text: () =>
      "No key is set, so your public addresses are not checked against threat lists.",
  },
  ready: {
    variant: "ok",
    label: "Ready",
    text: () => "Checks your public addresses against threat lists.",
  },
  key_refused: {
    variant: "warn",
    label: "Key refused",
    text: ({ lastError }) =>
      lastError ||
      "The gateway refused the key. Nothing is looked up until it is changed.",
  },
  quota: {
    variant: "warn",
    label: "Lookups used up",
    text: ({ quotaResetAt }) =>
      quotaResetAt
        ? `This month's lookups are used up. New ones from ${formatDateTime(quotaResetAt)}.`
        : "This month's lookups are used up.",
  },
  failing: {
    variant: "warn",
    label: "Not answering",
    text: ({ lastError }) =>
      lastError
        ? `The last lookup failed: ${lastError}`
        : "The last lookup failed.",
  },
};

function AddressDetails() {
  const { data, error, reload } = usePoll(getAddrInfo, pollEvery);
  const action = useAction();
  const [key, setKey] = useState("");
  /** What went through last. */
  const [done, setDone] = useState("");
  // A new Remove for a new key: the last one is done with its own.
  const [saves, setSaves] = useState(0);
  const sent = key.trim();
  const dirty = sent !== "";
  useUnsaved(dirty, "API key");

  async function submit(event: FormEvent) {
    event.preventDefault();
    setDone("");
    if (!(await action.run(() => setAddrInfoKey(sent)))) return;
    // What was typed meanwhile is not saved yet.
    setKey((now) => (now === key ? "" : now));
    setSaves((n) => n + 1);
    setDone("Key saved.");
    reload();
  }

  async function remove() {
    setDone("");
    const removed = await action.run(removeAddrInfoKey);
    if (removed) {
      setDone("Key removed.");
      reload();
    }
    return removed;
  }

  const problem = error && <ErrorBox>{errorMessage(error)}</ErrorBox>;
  if (!data) return problem || <p className="text-muted">Loading …</p>;
  const { variant, label, text } = addrInfoStatus[data.status];
  return (
    <div className="grid gap-4">
      {problem}
      <Panel>
        <ul className="rows">
          <NetworkData state={data} />
          <li>
            <div className="min-w-0 flex-[1_1_220px]">
              <p>Lens by ipverse</p>
              <p className="name text-[13px] text-muted">{text(data)}</p>
            </div>
            <Pill variant={variant} dot={variant !== "muted"}>
              {label}
            </Pill>
          </li>
          {data.keySet && <CheckedAddresses />}
          <li>
            <form
              noValidate
              className="form grow"
              onSubmit={(event) => void submit(event)}
            >
              <PasswordField
                label={data.keySet ? "New API key" : "API key"}
                // Browsers ignore "off" and fill in the login password.
                autoComplete="new-password"
                value={key}
                onChange={(typed) => {
                  setDone("");
                  setKey(typed);
                }}
              />
              <Button
                type="submit"
                variant="primary"
                disabled={action.busy || !dirty}
              >
                Save
              </Button>
              {data.keySet && (
                <Remove
                  key={saves}
                  name="API key"
                  label="Remove key"
                  question="Remove the key?"
                  busy={action.busy}
                  onRemove={remove}
                />
              )}
            </form>
            {(!data.keySet || data.status === "key_refused") && (
              <p className="basis-full text-[13px] text-muted">
                Get a key at{" "}
                <a
                  href="https://console.ipverse.net"
                  target="_blank"
                  rel="noreferrer"
                  className="font-medium"
                >
                  console.ipverse.net
                  {/* inline-block: the underline on hover stops before it. */}
                  <span
                    aria-hidden="true"
                    className="relative -top-[0.45em] ml-px inline-block text-[0.65em]"
                  >
                    ↗
                  </span>
                </a>{" "}
                (free for 1,000 lookups a month).
              </p>
            )}
            <Problem of={action} />
            <span
              role="status"
              className="basis-full text-[13px] text-muted empty:hidden"
            >
              {done}
            </span>
          </li>
        </ul>
      </Panel>
      <p className="note mt-0">
        Only your own public addresses and your IPv6 network go to
        gateway.ipverse.net, once a day or when they change. ipv4.o11.net and
        ipv6.o11.net tell every hour which addresses are your own, or
        icanhazip.com when they fail. Without a key none of them is asked. The
        networks are a file from github.com, downloaded once a week: no address
        leaves for them.
      </p>
    </div>
  );
}

const updateGuide =
  "https://github.com/trick77/homeguard/blob/master/docs/opnsense.md#update";

const features: Record<
  string,
  {
    name: string;
    /** Where it is switched. */
    to?: string;
    /** What to do when it is off. */
    hint?: ReactNode;
  }
> = {
  model: {
    name: "Model",
    to: "/settings?tab=detection",
    hint: "Set up through the environment",
  },
  addrinfo: { name: "Address details", to: "/settings?tab=detection" },
  rdap: { name: "Registry lookup", to: "/settings?tab=detection" },
  weekly_summary: { name: "Weekly summary", to: "/settings?tab=detection" },
  auto_identify: {
    name: "Identifying unknown devices",
    to: "/settings?tab=detection",
  },
  rebind: { name: "Rebinding protection", to: "/settings?tab=dns" },
  channels: { name: "Notifications", to: "/settings?tab=notifications" },
  update_check: { name: "Update check" },
  api: {
    name: "API access",
    hint: (
      <>
        Set <span className="mono name">BACKEND_API_TOKEN</span> to switch it on
      </>
    ),
  },
};

const featureState: Record<Feature["state"], { label: string; dot: string }> = {
  on: { label: "On", dot: "" },
  off: { label: "Off", dot: "bg-faint" },
  failing: { label: "Not working", dot: "warn" },
};

function Features({
  restored,
  open,
  changed,
}: {
  restored: number;
  /** Whether its tab is the one shown. */
  open: boolean;
  /** How often a feature was switched on this tab. */
  changed: number;
}) {
  // Both only grow, so either one asks again.
  const { data, error, reload } = useSettingsPoll(
    getFeatures,
    restored + changed,
  );
  const wasOpen = useRef(open);
  useEffect(() => {
    // The other tabs switch features too.
    if (open && !wasOpen.current) reload();
    wasOpen.current = open;
  }, [open, reload]);
  const problem = error && <ErrorBox>{errorMessage(error)}</ErrorBox>;
  if (!data) return problem || <p className="text-muted">Loading …</p>;
  return (
    <div className="grid gap-4">
      {problem}
      <Panel>
        <ul className="features">
          {data.map((feature) => (
            <FeatureRow key={feature.id} feature={feature} />
          ))}
        </ul>
      </Panel>
    </div>
  );
}

function FeatureRow({ feature: { id, state, detail } }: { feature: Feature }) {
  // A newer server may know more of them.
  const { name, to, hint } = features[id] ?? { name: id };
  const { label, dot } = featureState[state];
  return (
    <li>
      <div className="flex min-w-0 flex-1 items-start gap-3">
        <span className={`dot mt-[7px] ${dot}`} aria-hidden />
        <div className="min-w-0">
          <p className="name">{name}</p>
          <p
            className={`name text-[13px] ${state === "failing" ? "text-ochre" : "text-muted"}`}
          >
            {detail ? `${label}, ${detail}` : label}
          </p>
          {state === "off" && hint && (
            <p className="text-[13px] text-muted">{hint}</p>
          )}
        </div>
      </div>
      {to && (
        // Not the current page: it leads to another tab of it.
        <Link to={to} aria-label={`Change ${name}`} aria-current={undefined}>
          Change
        </Link>
      )}
    </li>
  );
}

function Updates({ onChanged }: { onChanged?: () => void }) {
  const { data, error, reload } = usePoll(
    (signal) => stamped(getUpdate(signal)),
    pollEvery,
  );
  // While it installs, no answer is what to expect.
  const problem = error && !data?.value.installing && (
    <ErrorBox>{errorMessage(error)}</ErrorBox>
  );
  if (!data) return problem || <p className="text-muted">Loading …</p>;
  return (
    <div className="grid gap-4">
      {problem}
      <UpdateRows
        state={data.value}
        at={data.at}
        reload={reload}
        onChanged={onChanged}
      />
    </div>
  );
}

function UpdateRows({
  state,
  at,
  reload,
  onChanged,
}: {
  state: UpdateState;
  at: number;
  reload: () => void;
  /** The switch was saved. */
  onChanged?: () => void;
}) {
  const action = useAction();
  const toggle = useSwitch(state.enabled, at, action, {
    send: setUpdateCheck,
    onDone: () => {
      reload();
      onChanged?.();
    },
  });
  const checking = useAction();
  const { version, supported, latest, shown, available, checkedAt, lastError } =
    state;
  // The page is still the one the old version delivered.
  const [loaded] = useState(version);
  if (!supported)
    return (
      <p className="text-muted">
        Version {version} is not a release, so there is nothing to compare.
      </p>
    );
  return (
    <Panel>
      <ul className="rows">
        <li>
          <div className="min-w-0 flex-[1_1_220px]">
            <p>
              {available
                ? `Homeguard ${latest} is available`
                : `Homeguard ${version}`}
            </p>
            <p className="text-[13px] text-muted">
              {available && `Version ${version} is running. `}
              {checkedAt
                ? `Last checked ${formatRelative(checkedAt)}.`
                : "Not checked yet."}
            </p>
            {shown && lastError && (
              <p className="name text-[13px] text-ochre">
                The last check failed: {lastError}.
              </p>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
            {available ? (
              <a href={state.notesUrl} target="_blank" rel="noreferrer">
                Release notes
              </a>
            ) : (
              shown &&
              checkedAt &&
              !lastError && (
                <Pill variant="ok" dot>
                  Up to date
                </Pill>
              )
            )}
            <Button
              variant="plain"
              disabled={checking.busy}
              onClick={async () => {
                if (await checking.run(checkForUpdate)) reload();
              }}
            >
              {checking.busy ? "Checking …" : "Check now"}
            </Button>
          </div>
          <Problem of={checking} />
        </li>
        {version !== loaded && (
          <li>
            <p role="status" className="min-w-0 flex-[1_1_220px]">
              Updated from {loaded} to {version}
            </p>
            <Button variant="primary" onClick={() => window.location.reload()}>
              Reload the page
            </Button>
          </li>
        )}
        {available && state.installable && (
          <Install key={latest} state={state} reload={reload} />
        )}
        {/* The restart of an update forgets what the last check found. */}
        {!available && (state.installing || state.installProblem) && (
          <li>
            {state.installing ? (
              <p>Updating …</p>
            ) : (
              <p className="name text-[13px] text-ochre">
                The last update failed: {state.installProblem}.
              </p>
            )}
          </li>
        )}
        {available && !state.installable && (
          <li>
            <div className="min-w-0 flex-[1_1_220px]">
              <p>How to update</p>
              <p className="text-[13px] text-muted">
                Run the command from the{" "}
                <a href={updateGuide} target="_blank" rel="noreferrer">
                  guide
                </a>{" "}
                in the router's shell. DNS is down for a moment while it
                restarts.
              </p>
            </div>
          </li>
        )}
        <li>
          <p className="min-w-0 flex-[1_1_220px]">Check for updates</p>
          <Switch label="Check for updates" {...toggle} />
          <Problem of={action} />
        </li>
      </ul>
    </Panel>
  );
}

function Install({
  state: { version, latest, installing, installProblem },
  reload,
}: {
  state: UpdateState;
  reload: () => void;
}) {
  const action = useAction();
  const [asked, setAsked] = useState(false);
  return (
    <li>
      <div className="min-w-0 flex-[1_1_220px]">
        <p>{installing ? `Updating to ${latest} …` : `Update to ${latest}`}</p>
        <p className="text-[13px] text-muted">
          DNS is down for a moment while it restarts. If {latest} does not
          start, {version} comes back by itself; that can take a few minutes.
        </p>
        {!installing && installProblem && (
          <p className="name text-[13px] text-ochre">
            The last update failed: {installProblem}.
          </p>
        )}
      </div>
      {!installing &&
        (asked ? (
          <div
            role="group"
            aria-label="Confirm the update"
            className="flex flex-wrap gap-2"
          >
            <Button
              variant="primary"
              disabled={action.busy}
              onClick={async () => {
                if (await action.run(() => installUpdate(latest))) {
                  setAsked(false);
                  reload();
                }
              }}
            >
              Update and restart
            </Button>
            <Button
              autoFocus
              disabled={action.busy}
              onClick={() => setAsked(false)}
            >
              Cancel
            </Button>
          </div>
        ) : (
          <Button variant="primary" onClick={() => setAsked(true)}>
            Update now
          </Button>
        ))}
      <Problem of={action} />
    </li>
  );
}

function ChangePassword() {
  const action = useAction();
  const [current, setCurrent] = useState("");
  const [password, setPassword] = useState("");
  const [repeated, setRepeated] = useState("");
  const [changed, setChanged] = useState(false);
  // Not the current one: browsers fill that in by themselves.
  useUnsaved([password, repeated].some(Boolean), "Password");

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
