export type Result = "allowed" | "blocked" | "threat_blocked";
/**
 * allow: exceptions from the nuisance lists, never from those of threats.
 * resolvers: more names for "DNS stays here". engines: more search engines for
 * Safe Search to block.
 */
export type ListClass =
  "nuisance" | "threat" | "allow" | "resolvers" | "engines";
/**
 * Why a query got another answer than usual. paused: a list would have blocked
 * it. rewritten: the owner's own answer. safesearch: answered with the safe
 * address of a search engine, or blocked as one that has none. frozen: refused,
 * outside what the frozen device may ask for. bypass: refused, the name of
 * another encrypted resolver or relay. service: refused, of a service the
 * profile blocks. banned: refused, as is all the device asks for. rebind:
 * refused, a public name that led to an address at home, which is then the rule.
 */
export type QueryNote =
  | ""
  | "paused"
  | "rewritten"
  | "safesearch"
  | "frozen"
  | "bypass"
  | "service"
  | "banned"
  | "rebind";

export interface OwnAddress {
  address: string;
  /** How many threat feeds name it. */
  feedCount: number;
  threat: "clean" | "suspicious" | "malicious" | "unknown";
}

export interface PublicAddressState {
  /** Without a key nothing can be checked. */
  keySet: boolean;
  /** A check ended and addresses is not all there should be. */
  failing: boolean;
  /** IPv4 before IPv6; a home without one has only the other. IPv6 is Homeguard's own. */
  addresses: OwnAddress[];
  /** The home's IPv6 network, null without one or while it is not checked. */
  network: OwnNetwork | null;
  /** A check ended and the network is not checked, also when the gateway did not look into it. No part of failing. */
  networkFailing: boolean;
  /** Of the oldest of addresses and network. */
  checkedAt: string | null;
}

/** What threat feeds name in the home's IPv6 network, but for Homeguard's own address. */
export interface OwnNetwork {
  prefix: string;
  /** Of all, listed may be cut off. */
  count: number;
  /** device is the name of the one that has it, "" for unknown. */
  listed: (OwnAddress & { device: string })[];
}

export interface AuthState {
  /** A password exists. */
  setup: boolean;
  loggedIn: boolean;
}

export interface Check {
  id: "blocking" | "names" | "lists" | "upstream" | "rate_limit" | "behaviour";
  state: "ok" | "warn" | "bad";
  text: string;
}

export interface StepCounts {
  start: string;
  allowed: number;
  blocked: number;
  threatBlocked: number;
  /** Part of allowed. */
  cached: number;
  /** Holds a part of the hour's count, spread over its steps. */
  estimated: boolean;
}

export interface Totals {
  queries: number;
  blocked: number;
  threatBlocked: number;
  cached: number;
}

export interface TopDevice {
  id: number;
  name: string;
  ip: string;
  queries: number;
  blocked: number;
}

export interface TopBlocked {
  name: string;
  class: Extract<ListClass, "nuisance" | "threat">;
  count: number;
}

export interface Upstream {
  address: string;
  encrypted: boolean;
}

/** Counted by Homeguard, never by the model. */
export interface SummaryFacts {
  queries: number;
  blocked: number;
  threatBlocked: number;
  incidentsOpened: number;
  incidentsResolved: number;
  signals: number;
  /** Part of signals. */
  dampedSignals: number;
  newDevices: number;
}

export interface Summary {
  /** The Monday the week began, YYYY-MM-DD. */
  week: string;
  /** The model's paragraph; "" without one. */
  text: string;
  facts: SummaryFacts;
}

export interface Overview {
  state: "calm" | "paused" | "degraded" | "notice" | "alarm";
  /** null: blocking is on. */
  pausedUntil: string | null;
  /** Those with a running pause of their own; it does not show in state. */
  pausedPolicies: { id: number; name: string; pausedUntil: string }[];
  checks: Check[];
  /** Why detection is limited, in the alarm state too. */
  reasons: string[];
  /** The latest 20. */
  openIncidents: Incident[];
  openIncidentCount: number;
  /** Those of kind behaviour. */
  openBehaviourIncidentCount: number;
  /** Devices with an open incident. */
  openDeviceCount: number;
  /** Without damped ones; so are the two below. */
  openSignalCount: number;
  /** Devices with an open signal. */
  signalDeviceCount: number;
  latestSignal: Signal | null;
  /** Open, but rated likely harmless in time. */
  dampedSignalCount: number;
  /** Of the last full week; null before the first one. */
  summary: Summary | null;
  learningDevices: number;
  watchedDevices: number;
  /** Oldest first, from a full hour to the running step. */
  steps: StepCounts[];
  stepMinutes: number;
  totals: Totals;
  /** The latest 3 devices that may well be another one. */
  suggestions: Suggestion[];
  suggestionCount: number;
  topDevices: TopDevice[];
  topBlocked: TopBlocked[];
  upstreams: Upstream[];
  publicAddress: PublicAddressState;
  /** rules: how many names and patterns the lists switched on hold. */
  lists: { total: number; current: number; failed: number; rules: number };
  engine: Engine;
  /** Of the last 24 hours, oldest first. */
  marks: Mark[];
  dropped: number;
  lastThreatAt: string | null;
  version: string;
  /** "" when none is known. */
  newVersion: string;
  startedAt: string;
}

export interface Feature {
  id: string;
  state: "on" | "off" | "failing";
  /** A short phrase without a full stop, "" without one. */
  detail: string;
}

export interface UpdateState {
  /** The running one. */
  version: string;
  /** false: this build is no release and never asks. */
  supported: boolean;
  enabled: boolean;
  /** "" before the first answer. */
  latest: string;
  notesUrl: string;
  /** The last check counts: enabled, or asked by hand since the switch was set. */
  shown: boolean;
  /** latest is newer, and shown. */
  available: boolean;
  checkedAt: string | null;
  lastError: string;
  /** This homeguard can install a release itself. */
  installable: boolean;
  installing: boolean;
  /** Why the last installation failed, "" when it did not. */
  installProblem: string;
}

/** Every series is oldest first and may be empty right after a start. */
export interface Engine {
  /** Queries in each of the last full minutes. */
  perMinute: number[];
  cacheEntries: number;
  cacheSize: number;
  /** An estimate, and so is its history. */
  cacheBytes: number;
  cacheHistory: number[];
  upstreamMedianMs: TimeClassMs;
  upstreamP95Ms: TimeClassMs;
  /** The median of each hour. */
  upstreamHours: TimeClassMs[];
  /** Queries in the log, and since when. */
  logQueries: number;
  logSince: string | null;
  logDays: number[];
  databaseBytes: number;
}

/** Something that stood out: a known threat, unusual behaviour, a signal. */
export interface Mark {
  at: string;
  kind: "threat" | "behaviour" | "signal";
  deviceId: number;
  deviceName: string;
  deviceIp: string;
  text: string;
  /** A threat of which nothing got through. */
  blocked: boolean;
}

export interface Incident {
  id: number;
  /** behaviour: several signals on one device, no list behind it. */
  kind: "list" | "behaviour";
  deviceId: number;
  deviceName: string;
  deviceIp: string;
  indicator: string;
  listId: number;
  listName: string;
  class: "threat";
  state: "open" | "resolved";
  count: number;
  firstSeen: string;
  lastSeen: string;
  /** A pause let a lookup through; never for kind behaviour. */
  passed: boolean;
  muted: boolean;
  /**
   * lookback: asked for before a list knew the name. "" for a live hit on a
   * list.
   */
  origin?: "" | "lookback";
  /** When the device last asked, for origin lookback. */
  askedAt?: string;
}

export type IncidentFilter = "open" | "resolved" | "all";

export interface IncidentPage {
  /** The latest 200. */
  incidents: Incident[];
  /** Of the filter, those cut off included. */
  total: number;
}

/** What the gateway knows about an address; a field it left out is "" or 0. */
export interface AddressInfo {
  address: string;
  checkedAt: string;
  /** false: no network is known for it. */
  routed: boolean;
  asn: number;
  organization: string;
  asCountry: string;
  category: string;
  networkRole: string;
  prefix: string;
  prefixCountry: string;
  ipClass: string;
  hostname: string;
  threat: "clean" | "suspicious" | "malicious" | "unknown";
  /** Threat feeds that name the address. */
  feedCount: number;
  /** Of the network. */
  reputation:
    "" | "pristine" | "good" | "fair" | "shady" | "poor" | "dirty" | "evil";
  flaggedPercent: number;
}

/** off: no key. quota: the month's lookups are used up. */
export type AddrInfoStatus =
  "off" | "ready" | "key_refused" | "quota" | "failing";

export interface AddrInfoState {
  keySet: boolean;
  status: AddrInfoStatus;
  lastError: string;
  quotaResetAt: string | null;
  /** When the networks were downloaded, null while there are none. */
  networksAt: string | null;
  /** Of their last download, "" when it went well. */
  networksError: string;
}

/** Whose an address is; a name or country that is not known is "". */
export interface Network {
  asn: number;
  name: string;
  country: string;
  /** Other networks announce the same block. */
  shared: boolean;
}

/** All about the network of an address; what is not known is "" or 0. */
export interface NetworkDetails extends Network {
  prefix: string;
  handle: string;
  countryName: string;
  category: string;
  role: string;
  /** 2006-01-02 */
  registered: string;
  /** Addresses. */
  ipv4: number;
  ipv4Blocks: number;
  ipv6Blocks: number;
  /** false: nothing is known about the figures below. */
  connected: boolean;
  /** The first few of providerNum. */
  providers: { asn: number; name: string }[];
  providerNum: number;
  customers: number;
  peers: number;
}

/** How a row says what is known about the address it answered. */
export interface AnswerDetails {
  /** As stored, however old; null: never looked up. */
  answerInfo: AddressInfo | null;
  /** Only public addresses can be looked up. */
  answerPublic: boolean;
  /** null: none is known. */
  answerNetwork: Network | null;
}

export interface IncidentLookup extends AnswerDetails {
  ts: string;
  name: string;
  qtype: string;
  result: Result;
  cached: boolean;
  answerIp: string;
  note: QueryNote;
}

export interface Delivery {
  channel: string;
  state: "pending" | "sent" | "failed";
  attempts: number;
  error: string;
  at: string | null;
}

export interface IncidentDetail extends Incident {
  /** Empty for kind behaviour. */
  lookups: IncidentLookup[];
  /** Empty for kind list. */
  signals: Signal[];
  /** What a behaviour incident could mean, written by a model. */
  explanation: string | null;
  deliveries: Delivery[];
  /** Waits to be reported together with the device's other threats. */
  held: boolean;
  /** Was reported together with them, the deliveries are of that message too. */
  bundled: boolean;
}

export type SignalKind =
  | "new_destination"
  | "beacon"
  | "nx_burst"
  | "lookup_data"
  | "young_destination"
  | "frozen"
  | "bypass"
  | "vpn"
  | "domain_burst";

export type SignalState =
  "open" | "dismissed" | "normal" | "escalated" | "expired";

/** The model's rating of a signal. */
export type Verdict = "likely_harmless" | "unclear" | "likely_malicious";

export interface Signal {
  id: number;
  deviceId: number;
  deviceName: string;
  deviceIp: string;
  kind: SignalKind;
  /** The domain; "" for nx_burst and domain_burst, a provider's id for bypass and vpn. */
  subject: string;
  /** Of that provider; "" or missing for the other kinds. */
  subjectName?: string;
  /** A sentence for the owner. */
  reason: string;
  state: SignalState;
  count: number;
  firstSeen: string;
  lastSeen: string;
  /** Of the incident it was escalated to. */
  incidentId: number | null;
  /** When the domain was registered, if that was looked up. */
  registeredAt: string | null;
  /** null: not rated. */
  verdict: Verdict | null;
  /** Rated likely harmless in time, so it counts for nothing. */
  damped: boolean;
}

export type SignalFilter = "open" | "closed" | "all";

export interface SignalPage {
  signals: Signal[];
  /** Of the filter, damped ones included. */
  total: number;
  /** Of the filter, open and not damped; exact, signals may be cut off. */
  unusual: number;
  /** Of the filter, open and damped; as exact. */
  damped: number;
  /** Why detection is limited; empty when it is not. */
  reasons: string[];
}

/** What the owner marked as normal for a device. */
export interface Normal {
  id: number;
  deviceId: number;
  deviceName: string;
  deviceIp: string;
  kind: SignalKind;
  /** The domain; "" for nx_burst and domain_burst, a provider's id for bypass and vpn. */
  subject: string;
  /** Of that provider; "" or missing for the other kinds. */
  subjectName?: string;
  createdAt: string;
}

export interface BehaviourSettings {
  sensitivity: "low" | "normal" | "high";
  /** 0 to 23. */
  digestHour: number;
  /** Look up when a suspicious domain was registered. */
  rdap: boolean;
  /** Send a summary of the week on Mondays. */
  weeklySummary: boolean;
}

/** budget: the day's calls or tokens are used up. */
export type ModelStatus = "ok" | "missing" | "failing" | "budget";

export interface ModelState {
  /** Rates signals and guesses what a device is. */
  model: string;
  /** Writes explanations and the weekly summary. */
  textModel: string;
  status: ModelStatus;
  textStatus: ModelStatus;
  lastError: string;
  lastOkAt: string | null;
  callsToday: number;
  dailyCalls: number;
}

export interface Query extends AnswerDetails {
  id: number;
  ts: string;
  deviceId: number;
  deviceName: string;
  clientIp: string;
  name: string;
  qtype: string;
  result: Result;
  cached: boolean;
  rcode: string;
  list: string;
  /** A list decided that is gone since, so list is empty. */
  listRemoved?: boolean;
  rule: string;
  answerIp: string;
  durationMs: number;
  note: QueryNote;
  /** The name of the blocked service, with that note only. */
  service?: string;
  /** The device's policy today; the default one while no device is known. */
  policy: number;
  /** The registrable domain; missing when there is none or name is it. */
  domain?: string;
  /** The name of the DNS route it was asked by, while there is one. */
  route?: string;
}

export interface QueryFilter {
  /** The `next` of the page before. */
  before?: string;
  result?: Result;
  device?: number;
  /** The address that asked, whichever device had it. */
  client?: string;
  q?: string;
}

export interface QueryPage {
  queries: Query[];
  next: string | null;
}

export interface DeviceMAC {
  mac: string;
  /** Both 1970 for one restored from a backup that was not seen since. */
  firstSeen: string;
  lastSeen: string;
  /** How it came to the device: it was seen there, by the name, by the owner. */
  joined: "seen" | "name" | "owner";
}

/** A device another one can be merged into. */
export interface MergeTarget {
  id: number;
  /** "" for none. */
  name: string;
  /** The latest one, "" for none. */
  address: string;
  /** 1970 for one that was restored and not seen yet. */
  lastSeen: string;
  frozen: boolean;
  banned: boolean;
}

/** What a frozen device may ask for, with everything below it. */
export interface FrozenDomain {
  domain: string;
  /** In its profile when it was frozen, or added by the owner. */
  source: "snapshot" | "owner";
  addedAt: string;
}

/** A device another one may well be. */
export interface SameAs {
  id: number;
  name: string;
  lastSeen: string;
  /** "" for a suggestion from before the reason was kept. */
  why: "" | "name" | "address" | "lookups";
}

export interface Suggestion {
  id: number;
  /** "" for none, as in sameAs. */
  name: string;
  address: string;
  sameAs: SameAs;
  sameAddress: string;
  /** A merge changes more than the list: one of the two is banned, say. */
  held: boolean;
}

export interface Device {
  id: number;
  /** "" for none. */
  name: string;
  /**
   * The name, with the end of the MAC when another device has the same one.
   * Every other device name of the API is this.
   */
  label: string;
  /** The owner gave the name; otherwise it was looked up. */
  nameOwner: boolean;
  /** The looked up one the owner's stands for, "" for none. */
  autoName: string;
  /** The last seen one, "" when unknown. */
  mac: string;
  /** All of them, the last seen one first. */
  macs: DeviceMAC[];
  /** Another device it may well be, not always one of the list. */
  sameAs: SameAs | null;
  /** Of the MAC; "" when unknown. */
  vendor: string;
  /** The device made its MAC up, so it has no vendor. */
  randomMac: boolean;
  /** Guessed by the model, e.g. "tv"; "" when unknown. See deviceKindLabel. */
  kind: string;
  /** IPv4 first, then the last seen. */
  addresses: string[];
  firstSeen: string;
  lastSeen: string;
  queries: number;
  blocked: number;
  openIncidents: number;
  openSignals: number;
  learning: {
    state: "learning" | "watching";
    /** Days on which it asked for something. */
    activeDays: number;
    learnedAt: string | null;
  };
  mutedUntil: string | null;
  /** The id of its policy. */
  policy: number;
  /** Missing while it is not frozen. */
  frozenAt?: string;
  /** How many it may ask for while frozen. */
  frozenDomains: number;
  /**
   * Why it cannot be frozen now, "" when it can: still learning, or its MAC is
   * not visible here. Of a frozen one "mac" says that nothing is refused here.
   */
  freeze: "" | "learning" | "mac";
  /** Missing while it is not banned. */
  bannedAt?: string;
  /** Only then it can be banned, and only then a ban is enforced. */
  macVisible: boolean;
  /** Its addresses that a freeze and a ban miss all the same, missing for none. */
  unenforced?: string[];
}

/** What came out of asking a device what it is. */
export interface Identified {
  /** The addresses it was asked at; none: it is in no network of Homeguard's. */
  asked: string[];
  /** To anything. */
  answered: boolean;
  /** What it says it is, each with at least one of name, maker and model. */
  claims: {
    source: "bonjour" | "upnp" | "netbios" | "web";
    name: string;
    maker: string;
    model: string;
  }[];
  /** Announced by Bonjour, e.g. "_airplay._tcp". */
  services: string[];
  /** Open ones, with what is usually behind them. */
  ports: { port: number; service: string }[];
  /** What it says, "" for unknown. */
  mac: string;
  /** Of that MAC, "" for unknown. */
  vendor: string;
  /** Names it asked for that tell its platform. */
  hints: { name: string; hint: string }[];
  /** Those it asks for most. */
  domains: string[];
}

/** Somebody online who does not ask Homeguard. */
export interface SilentDevice {
  mac: string;
  address: string;
  /** "" for none. */
  name: string;
  /** Of the MAC; "" when unknown. */
  vendor: string;
  /** The device made its MAC up, so it has no vendor. */
  randomMac: boolean;
  /** null: never. */
  askedAt: string | null;
  lastSeen: string;
  /** The owner says that it need not ask. */
  expected: boolean;
}

export interface BlockList {
  id: number;
  /** null: added by the owner. */
  catalogId: string | null;
  name: string;
  description: string;
  /** "" for a pasted one. */
  url: string;
  /** Its content was given, so it is never downloaded. */
  pasted: boolean;
  class: ListClass;
  /** Of the class nuisance or allow: at least one policy uses it. */
  enabled: boolean;
  /** The ids of those that use it; [] for every other class, no policy picks those. */
  policies: number[];
  /** The names of the DNS routes that use it. */
  routes: string[];
  recommended: boolean;
  rules: number;
  /** The download. */
  updatedAt: string | null;
  /** Its maintainer's version; null: not in use, or the list does not say. */
  publishedAt: string | null;
  error: string;
}

/** A list of the owner's own; without a name it gets a derived one. */
export type NewList = {
  class: ListClass;
  name?: string;
  /** Switched on in no profile: it is meant for a DNS route. */
  unused?: boolean;
} & ({ url: string } | { content: string });

export interface Pause {
  /** null: not paused. */
  until: string | null;
}

export type PauseMinutes = 5 | 30 | 60 | 1440;

/** The pauses on offer, for everything and for one policy. */
export const pauses: { minutes: PauseMinutes; label: string }[] = [
  { minutes: 5, label: "5 minutes" },
  { minutes: 30, label: "30 minutes" },
  { minutes: 60, label: "1 hour" },
  { minutes: 1440, label: "24 hours" },
];

export interface DnsSettings {
  /** Queries per second and client; 0: no limit. */
  rateLimit: number;
  /** Addresses and networks. */
  rateLimitExempt: string[];
  /** Entries; 0: no cache. */
  cacheSize: number;
  /** In seconds, like the maximum. */
  cacheMinTtl: number;
  cacheMaxTtl: number;
  /** Serve an expired answer while it is refreshed. */
  cacheOptimistic: boolean;
  keepQueriesDays: number;
  /** Of hourly counters and closed signals. */
  keepHistoryDays: number;
  /** Refuse public names that lead to an address at home. */
  rebindProtection: boolean;
}

export interface Dns extends DnsSettings {
  /** About how many the query log holds. */
  queryRows: number;
  /** Answers in the cache now. */
  cacheEntries: number;
}

export type CacheEntryState = "fresh" | "stale" | "no_name" | "no_data";

export interface CacheEntry {
  name: string;
  /** "A", "AAAA", "HTTPS", … */
  type: string;
  /** The first record in short; "" for a negative answer. */
  answer: string;
  /** Further records. */
  more: number;
  state: CacheEntryState;
  /** Left; for a stale one since it expired. */
  seconds: number;
}

export interface CacheSearch {
  /** All that match, entries holds at most 50. */
  matches: number;
  entries: CacheEntry[];
}

export type StatisticsRange = "24h" | "7d" | "30d";

/**
 * A response time as the upper bound of its class in ms: 1 is "≤ 1 ms", 5001 is
 * "> 5 s"; null: not measured.
 */
export type TimeClassMs = number | null;

/** How many answers took as long as the class says. */
export interface TimeClassCount {
  ms: number;
  count: number;
}

export interface StatisticsBucket {
  start: string;
  fromCache: number;
  fromUpstream: number;
  /** The median class of the answers an upstream was asked for. */
  upstreamClassMs: TimeClassMs;
  /** All of those answers, fastest first; no class without one. */
  upstreamClasses: TimeClassCount[];
  /** Queries the rate limit dropped. */
  limited: number;
}

export interface StatisticsCache {
  entries: number;
  size: number;
  evicted: number;
  servedStale: number;
  refreshed: number;
  fromCache: number;
  fromUpstream: number;
  /** Part of fromUpstream: by a DNS route, so in none of the response times. */
  fromRoutes: number;
}

export interface StatisticsTimes {
  medianMs: TimeClassMs;
  p95Ms: TimeClassMs;
}

export interface StatisticsList {
  /**
   * 0: the owner's own rules, -1: Safe Search, -2: frozen devices, -3: "DNS
   * stays here", -4: blocked services, -5: all lists switched off or removed
   * since, -6: banned devices, -7: public names that led into the home network.
   */
  id: number;
  /** "" for those. */
  name: string;
  class: "nuisance" | "threat";
  count: number;
}

export interface StatisticsUpstream extends Upstream {
  /** The name of the DNS route it is of; none for the usual ones. */
  route?: string;
  queries: number;
  failed: number;
  medianMs: TimeClassMs;
}

export interface Statistics {
  /** How long a bucket is: 10 for 24 hours, else 60. */
  stepMinutes: number;
  /** Of the server: the cache's evicted, servedStale and refreshed count from then. */
  startedAt: string;
  /** The oldest hour with data within the range, per source; null: none. */
  since: {
    answers: string | null;
    names: string | null;
    upstreams: string | null;
  };
  cache: StatisticsCache;
  /** Oldest first, every one of the range present. */
  buckets: StatisticsBucket[];
  responseTime: { cache: StatisticsTimes; upstream: StatisticsTimes };
  /** Most frequent first; the server sends at most six and the rest as "other". */
  types: { type: string; count: number }[];
  codes: { code: string; count: number }[];
  topNames: { name: string; count: number }[];
  /** Left out of topNames, with everything below them; sorted. */
  hiddenNames: string[];
  lists: StatisticsList[];
  upstreams: StatisticsUpstream[];
  rateLimit: {
    dropped: number;
    /** The address dropped most; null: none. */
    top: { address: string; count: number } | null;
  };
}

export interface DnsUpstream {
  id: number;
  /** Shortened: two can show the same one. */
  address: string;
  encrypted: boolean;
  /** Whether it validates; unknown until a probe says so. */
  dnssec: "validates" | "does_not" | "unknown";
  /** Of dnssec; null before the first probe. */
  checkedAt: string | null;
}

/** Names that are kept from the default upstreams. */
export interface DnsRoute {
  id: number;
  name: string;
  /** Each with all below it. */
  domains: string[];
  lists: {
    id: number;
    name: string;
    /** Until it is, its names go to the default upstreams. */
    loaded: boolean;
    /** Of the last download, "" for none. */
    error: string;
    /** The names of the profiles that block it: they never ask for its names. */
    blockedIn: string[];
    /** An update made it a list of another class: the route no longer goes by it. */
    unfit: boolean;
  }[];
  /** In the order they are asked. */
  upstreams: {
    id: number;
    /** Shortened: two can show the same one. */
    address: string;
    /** It is a default upstream too. */
    usual: boolean;
  }[];
  /** Since when none of its upstreams answered; null: they do, or none was asked. */
  failedSince: string | null;
  /** Every profile blocks all it is for. */
  noEffect: boolean;
}

/** An upstream the route has already goes by its id: its full address is not known here. */
export type NewDnsRoute = {
  name: string;
  domains: string[];
  lists: number[];
  upstreams: ({ id: number } | { address: string })[];
};

export interface Rewrite {
  id: number;
  /** A name, or *.name for all below it. */
  domain: string;
  /** An address or a name. */
  answer: string;
}

export interface Rules {
  allow: string[];
  block: string[];
}

/**
 * What is blocked for the devices in it, besides the threat lists. The owner
 * reads "profile": in the code that is what was learned about a device.
 */
export interface Policy extends Rules {
  id: number;
  name: string;
  /** Holds every device that was not given another one; never deleted. */
  default: boolean;
  /** The ids of its nuisance and allow lists. */
  lists: number[];
  /** null: no pause of its own. */
  pausedUntil: string | null;
  /** How many are in it. */
  devices: number;
  safeSearch: boolean;
  /** Independent of safeSearch. */
  youtube: YouTubeLevel;
  /** Refuses the names of other encrypted resolvers; a missing one is off. */
  keepDns?: boolean;
  /** The ids of the services it blocks. */
  services: string[];
  /** When it does not block them. */
  freeTimes: FreeTime[];
  /** null: no free time is running. */
  servicesFreeUntil: string | null;
}

/** By the server's clock. */
export interface FreeTime {
  /** When it starts: 1 is Monday, 7 Sunday. */
  weekday: number;
  /** "22:30" */
  from: string;
  /** Up to "24:00"; before from it is on the next day. */
  to: string;
}

export type ServiceGroup =
  | "social"
  | "messenger"
  | "dating"
  | "streaming"
  | "gaming"
  | "shopping"
  | "gambling"
  | "ai"
  | "other";

export interface Service {
  id: string;
  name: string;
  group: ServiceGroup;
}

export interface ServiceCatalogue {
  services: Service[];
  /** The time by the server's clock, with its offset. */
  now: string;
}

/** YouTube's Restricted Mode; "" is off. */
export type YouTubeLevel = "" | "moderate" | "strict";

/** What Safe Search covers, the same for every policy. */
export interface SafeSearch {
  /** Names of the search engines that answer with their safe mode. */
  enforced: string[];
  /** The domains the YouTube level counts for. */
  youtube: string[];
  /** Domains of search engines without a safe mode that can be enforced. */
  blocked: string[];
}

export interface Channel {
  id: number;
  name: string;
  service: string;
  enabled: boolean;
  lastResult: "" | "ok" | "failed";
  lastError: string;
  lastAt: string | null;
}

export interface ChannelTest {
  ok: boolean;
  error: string;
}

export interface DomainLookup {
  domain: string;
  blocked: boolean;
  rule: string;
  source: string;
  class: "" | ListClass;
  /** The owner's answers, which come before all of the above; [] for none. */
  rewrite: string[];
  /** The verdict on the name in rewrite; null when it holds addresses or nothing. */
  rewriteTarget: Pick<
    DomainLookup,
    "blocked" | "rule" | "source" | "class"
  > | null;
  /**
   * Counts after a rewrite and a block. For block target is "", and provider the
   * name of the list that knows the engine, "" for a built-in one.
   */
  safeSearch: {
    action: "redirect" | "block";
    provider: string;
    target: string;
  } | null;
  /**
   * The resolver's host the profile's "DNS stays here" refuses the name for;
   * counts after a rewrite and a block, before Safe Search.
   */
  keepDns?: string;
  /** Whose resolver that is, or the list's name with keepDnsList. */
  keepDnsName?: string;
  /** The name is refused for a list; keepDns is then its rule's domain. */
  keepDnsList?: boolean;
  /**
   * The service the profile blocks that the name belongs to; counts after a
   * rewrite and a block, before Safe Search. freeUntil null: blocked now.
   */
  service?: { name: string; domain: string; freeUntil: string | null };
  /** The name of the DNS route it takes when none of the above answers it. */
  route?: string;
}

/** What the owner has to know after a restore; all empty when it took everything. */
export interface RestoreReport {
  /** Names: another secret key encrypted their address. */
  skippedChannels: string[];
  /** Ids of catalogue lists this version does not know. */
  skippedLists: string[];
  /** The same of blocked services, each with its profile. */
  skippedServices: string[];
  /** Names or addresses: here they are one with an earlier device of the file. */
  skippedDevices: string[];
  /** Stored, but the server runs on the old configuration until a restart. */
  notReloaded: ("lists" | "devices" | "dns")[];
}

/** An answer other than 2xx, with the server's message. */
export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

/** What to show for a failed call. */
export function errorMessage(error: unknown): string {
  return error instanceof ApiError
    ? error.message
    : "Homeguard is not answering.";
}

let onUnauthorized: (() => void) | undefined;

/** Called when a call other than auth/… answers 401: the session is gone. */
export function setOnUnauthorized(callback: (() => void) | undefined): void {
  onUnauthorized = callback;
}

interface Options {
  method?: "GET" | "POST" | "PUT" | "DELETE";
  body?: unknown;
  /** A body that is JSON already, sent as it is. */
  json?: string;
  signal?: AbortSignal;
}

async function request<T>(
  path: string,
  {
    method = "GET",
    body,
    json = body === undefined ? undefined : JSON.stringify(body),
    signal,
  }: Options = {},
): Promise<T> {
  const response = await fetch(`/api/v1/${path}`, {
    method,
    credentials: "same-origin",
    signal,
    ...(json !== undefined && {
      headers: { "Content-Type": "application/json" },
      body: json,
    }),
  });
  if (!response.ok) {
    const message = await serverMessage(response);
    if (
      response.status === 401 &&
      !path.startsWith("auth/") &&
      !signal?.aborted
    )
      onUnauthorized?.();
    throw new ApiError(response.status, message);
  }
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

/** The backend's errors are {"error": message}; a proxy's are not. */
async function serverMessage(response: Response): Promise<string> {
  try {
    const { error } = (await response.json()) as { error?: unknown };
    if (typeof error === "string" && error) return error;
  } catch {
    // No JSON.
  }
  return `Homeguard answered with an error (HTTP ${response.status}).`;
}

function query(params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params))
    if (value !== undefined && value !== "") search.set(key, String(value));
  const text = search.toString();
  return text && `?${text}`;
}

export const getAuthState = (signal?: AbortSignal) =>
  request<AuthState>("auth/state", { signal });

/** Sets the first password and logs in. */
export const setUpPassword = (password: string) =>
  request<void>("auth/setup", { method: "POST", body: { password } });

/** ApiError 401: wrong password, 429: too many attempts. */
export const logIn = (password: string) =>
  request<void>("auth/login", { method: "POST", body: { password } });

export const logOut = () => request<void>("auth/logout", { method: "POST" });

export const changePassword = (oldPassword: string, newPassword: string) =>
  request<void>("auth/password", {
    method: "POST",
    body: { old: oldPassword, new: newPassword },
  });

export const getOverview = (signal?: AbortSignal) =>
  request<Overview>("overview", { signal });

export const getIncidents = (
  state: IncidentFilter,
  signal?: AbortSignal,
  sort?: { key: string; dir: "asc" | "desc" },
) =>
  request<IncidentPage>(
    `incidents${query({ state, sort: sort?.key, dir: sort?.dir })}`,
    { signal },
  );

export const getIncident = (id: number, signal?: AbortSignal) =>
  request<IncidentDetail>(`incidents/${id}`, { signal });

export const resolveIncident = (id: number) =>
  request<void>(`incidents/${id}/resolve`, { method: "POST" });

export const allowIncident = (id: number) =>
  request<void>(`incidents/${id}/allow`, { method: "POST" });

export const getSignals = (
  state: SignalFilter,
  signal?: AbortSignal,
  device?: number,
  kind?: SignalKind,
  sort?: { key: string; dir: "asc" | "desc" },
) =>
  request<SignalPage>(
    `signals${query({ state, device, kind, sort: sort?.key, dir: sort?.dir })}`,
    { signal },
  );

/** Closes this one only: the same behaviour raises a new one. */
export const dismissSignal = (id: number) =>
  request<void>(`signals/${id}/dismiss`, { method: "POST" });

/** Closes it and keeps the same behaviour of its device from raising another. */
export const markSignalNormal = (id: number) =>
  request<void>(`signals/${id}/normal`, { method: "POST" });

export const getNormals = (signal?: AbortSignal) =>
  request<{ normals: Normal[] }>("normals", { signal }).then(
    (body) => body.normals,
  );

export const removeNormal = (id: number) =>
  request<void>(`normals/${id}`, { method: "DELETE" });

export const getBehaviour = (signal?: AbortSignal) =>
  request<BehaviourSettings>("behaviour", { signal });

/** Answers the stored settings. */
export const setBehaviour = ({
  sensitivity,
  digestHour,
  rdap,
  weeklySummary,
}: BehaviourSettings) =>
  request<BehaviourSettings>("behaviour", {
    method: "PUT",
    body: { sensitivity, digestHour, rdap, weeklySummary },
  });

export const getModel = (signal?: AbortSignal) =>
  request<ModelState>("model", { signal });

export const getAddrInfo = (signal?: AbortSignal) =>
  request<AddrInfoState>("addrinfo", { signal });

export const getNetwork = (ip: string, signal?: AbortSignal) =>
  request<NetworkDetails>(`networks/${encodeURIComponent(ip)}`, { signal });

export const setAddrInfoKey = (key: string) =>
  request<void>("addrinfo", { method: "PUT", body: { key } });

export const removeAddrInfoKey = () =>
  request<void>("addrinfo", { method: "DELETE" });

export const getFeatures = (signal?: AbortSignal) =>
  request<{ features: Feature[] }>("features", { signal }).then(
    (body) => body.features,
  );

export const getUpdate = (signal?: AbortSignal) =>
  request<UpdateState>("update", { signal });

export const setUpdateCheck = (enabled: boolean) =>
  request<void>("update", { method: "PUT", body: { enabled } });

/** Waits for GitHub's answer; getUpdate has it, a failure included. */
export const checkForUpdate = () =>
  request<void>("update/check", { method: "POST" });

/** Only starts it: homeguard restarts on the way. getUpdate says how far it is. */
export const installUpdate = (version: string) =>
  request<void>("update/install", { method: "POST", body: { version } });

/**
 * What became of a query for a foreign resolver. unanswered: it came here again,
 * so no answer gets back to the device. refused: its address is not served.
 */
export type Arrival = "missing" | "redirected" | "unanswered" | "refused";

export interface RedirectCheck {
  id: string;
  /** To ask for: at a foreign resolver, and direct at the device's usual one. */
  names: { ipv4: string; ipv6: string; direct: string };
  ipv4: Arrival;
  ipv6: Arrival;
  /** What is missing now stays missing. */
  finished: boolean;
}

export const startRedirectCheck = () =>
  request<RedirectCheck>("redirect-check", { method: "POST" });

/** Fails once the check is over, 15 minutes after its start. */
export const getRedirectCheck = (id: string, signal?: AbortSignal) =>
  request<RedirectCheck>(`redirect-check/${id}`, { signal });

/**
 * How far the test's query came. arrived: without an answer so far. missed:
 * answered, but not taken for a threat. passed: a threat, let through by a pause.
 */
export type DetectionState =
  "waiting" | "refused" | "arrived" | "missed" | "blocked" | "passed";

export interface DetectionTest {
  id: string;
  /** To ask for. */
  name: string;
  state: DetectionState;
  /** The messages are on their way: only then device, muted and channels hold. */
  reported: boolean;
  /** Dropped before that. The next query tries again. */
  lost: boolean;
  device: string;
  /** A real threat on the device would not be told. */
  muted: boolean;
  /** Those that are on. */
  channels: {
    name: string;
    state: "pending" | "sent" | "failed";
    error: string;
  }[];
}

export const startDetectionTest = () =>
  request<DetectionTest>("detection-test", { method: "POST" });

/** Fails once the test is over, 15 minutes after its start. */
export const getDetectionTest = (id: string, signal?: AbortSignal) =>
  request<DetectionTest>(`detection-test/${id}`, { signal });

/** Per call. */
export const maxLookupAddresses = 25;

/**
 * Answers with what is known, also when the gateway is not answering. fresh:
 * the gateway is asked about those known already too.
 */
export const lookUpAddresses = (addresses: string[], fresh: boolean) =>
  request<{ details: AddressInfo[]; status: AddrInfoStatus }>(
    "addrinfo/lookup",
    { method: "POST", body: { addresses, fresh } },
  );

export const getQueries = (
  { before, result, device, client, q }: QueryFilter = {},
  signal?: AbortSignal,
) =>
  request<QueryPage>(`queries${query({ before, result, device, client, q })}`, {
    signal,
  });

export const getDevices = (signal?: AbortSignal) =>
  request<{ devices: Device[] }>("devices", { signal }).then(
    (body) => body.devices,
  );

/** Those the owner expects come last. */
export const getSilentDevices = (signal?: AbortSignal) =>
  request<{ devices: SilentDevice[] }>("silent-devices", { signal }).then(
    (body) => body.devices,
  );

export const expectSilent = (mac: string, expected: boolean) =>
  request<void>(`silent-devices/${encodeURIComponent(mac)}/expected`, {
    method: expected ? "PUT" : "DELETE",
  });

/** Every device, also those getDevices leaves out, the last seen one first. */
export const getMergeTargets = (signal?: AbortSignal) =>
  request<{ devices: MergeTarget[] }>("devices/merge-targets", {
    signal,
  }).then((body) => body.devices);

/** 0 hours unmutes. */
export const muteDevice = (id: number, hours: number) =>
  request<void>(`devices/${id}/mute`, { method: "POST", body: { hours } });

export const setDevicePolicy = (id: number, policy: number) =>
  request<void>(`devices/${id}/policy`, { method: "PUT", body: { policy } });

/** "" gives it back to the reverse lookup, which takes about 2 minutes. */
export const renameDevice = (id: number, name: string) =>
  request<void>(`devices/${id}/name`, { method: "PUT", body: { name } });

/** Asks the device itself, for up to 8 seconds. Nothing of it is stored. */
export const identifyDevice = (id: number) =>
  request<Identified>(`devices/${id}/identify`, { method: "POST" });

/** With its incidents, signals and what was learned; the query log stays. */
export const deleteDevice = (id: number) =>
  request<void>(`devices/${id}`, { method: "DELETE" });

/** The device goes, all that is known of it goes to into, which stays. */
export const mergeDevice = (id: number, into: number) =>
  request<void>(`devices/${id}/merge`, { method: "POST", body: { into } });

/** For good: the device in its sameAs is never suggested again. */
export const declineSameDevice = (id: number) =>
  request<void>(`devices/${id}/same-as`, { method: "DELETE" });

/** From now on it may ask for the domains it has used so far, no others. */
export const freezeDevice = (id: number) =>
  request<void>(`devices/${id}/freeze`, { method: "PUT" });

/** Its frozen domains are forgotten. */
export const unfreezeDevice = (id: number) =>
  request<void>(`devices/${id}/freeze`, { method: "DELETE" });

/** From now on it is refused every name. */
export const banDevice = (id: number) =>
  request<void>(`devices/${id}/ban`, { method: "PUT" });

export const unbanDevice = (id: number) =>
  request<void>(`devices/${id}/ban`, { method: "DELETE" });

export const frozenDomains = (id: number, signal?: AbortSignal) =>
  request<{ domains: FrozenDomain[] }>(`devices/${id}/frozen`, {
    signal,
  }).then((body) => body.domains);

/** Of a name below a domain, the domain is allowed. */
export const allowFrozen = (id: number, domain: string) =>
  request<void>(`devices/${id}/frozen/${encodeURIComponent(domain)}`, {
    method: "PUT",
  });

export const removeFrozen = (id: number, domain: string) =>
  request<void>(`devices/${id}/frozen/${encodeURIComponent(domain)}`, {
    method: "DELETE",
  });

/** The default one first. */
export const getPolicies = (signal?: AbortSignal) =>
  request<{ policies: Policy[] }>("policies", { signal }).then(
    (body) => body.policies,
  );

/** Starts as a copy of the default one. ApiError 409: the name is taken. */
export const addPolicy = (name: string) =>
  request<Policy>("policies", { method: "POST", body: { name } });

/** ApiError 409: the name is taken. */
export const renamePolicy = (id: number, name: string) =>
  request<void>(`policies/${id}`, { method: "PUT", body: { name } });

export const setPolicySafeSearch = (id: number, safeSearch: boolean) =>
  request<void>(`policies/${id}`, { method: "PUT", body: { safeSearch } });

export const setPolicyYouTube = (id: number, youtube: YouTubeLevel) =>
  request<void>(`policies/${id}`, { method: "PUT", body: { youtube } });

export const setPolicyKeepDns = (id: number, keepDns: boolean) =>
  request<void>(`policies/${id}`, { method: "PUT", body: { keepDns } });

/** Replaces what is given, the other one stays. */
export const setPolicyServices = (
  id: number,
  change: Partial<Pick<Policy, "services" | "freeTimes">>,
) => request<void>(`policies/${id}`, { method: "PUT", body: change });

export const getServices = (signal?: AbortSignal) =>
  request<ServiceCatalogue>("services", { signal });

export const getSafeSearch = (signal?: AbortSignal) =>
  request<SafeSearch>("safesearch", { signal });

/** Its devices go to the default one, which itself stays (ApiError 409). */
export const deletePolicy = (id: number) =>
  request<void>(`policies/${id}`, { method: "DELETE" });

/** Nuisance and allow lists only. */
export const setPolicyList = (id: number, list: number, enabled: boolean) =>
  request<void>(`policies/${id}/lists/${list}`, {
    method: "PUT",
    body: { enabled },
  });

export const pausePolicy = (id: number, minutes: PauseMinutes) =>
  request<{ pausedUntil: string | null }>(`policies/${id}/pause`, {
    method: "PUT",
    body: { minutes },
  });

export const resumePolicy = (id: number) =>
  request<{ pausedUntil: string | null }>(`policies/${id}/pause`, {
    method: "DELETE",
  });

export const getLists = (signal?: AbortSignal) =>
  request<{ lists: BlockList[] }>("lists", { signal }).then(
    (body) => body.lists,
  );

/** A nuisance or allow list: in the default policy only. */
export const setListEnabled = (id: number, enabled: boolean) =>
  request<void>(`lists/${id}`, { method: "PUT", body: { enabled } });

/**
 * Only for a list with a URL that is on. Does not wait for the download: its
 * result shows in updatedAt and error.
 */
export const refreshList = (id: number) =>
  request<void>(`lists/${id}/refresh`, { method: "POST" });

/** Own lists only, like the two below; "" restores the derived name. */
export const renameList = (id: number, name: string) =>
  request<void>(`lists/${id}`, { method: "PUT", body: { name } });

/** Pasted lists only. */
export const getListContent = (id: number, signal?: AbortSignal) =>
  request<{ content: string }>(`lists/${id}/content`, { signal }).then(
    (body) => body.content,
  );

export const setListContent = (id: number, content: string) =>
  request<void>(`lists/${id}`, { method: "PUT", body: { content } });

export const addList = (list: NewList) =>
  request<BlockList>("lists", { method: "POST", body: list });

/** Own lists only (catalogId null). */
export const deleteList = (id: number) =>
  request<void>(`lists/${id}`, { method: "DELETE" });

export const getRules = (signal?: AbortSignal) =>
  request<Rules>("rules", { signal });

const rulePath = (policy: number, domain: string) =>
  `${policy === 0 ? "" : `policies/${policy}/`}rules/${encodeURIComponent(domain)}`;

/**
 * An own domain of a policy, with 0 of every one. The same domain with the
 * other action is replaced. ApiError 400: not a domain.
 */
export const putRule = (policy: number, domain: string, action: keyof Rules) =>
  request<void>(rulePath(policy, domain), { method: "PUT", body: { action } });

/** Leaves a domain that has the other action by now, and that is no error. */
export const deleteRule = (
  policy: number,
  domain: string,
  action: keyof Rules,
) =>
  request<void>(`${rulePath(policy, domain)}${query({ action })}`, {
    method: "DELETE",
  });

export const getRewrites = (signal?: AbortSignal) =>
  request<{ rewrites: Rewrite[] }>("rewrites", { signal }).then(
    (body) => body.rewrites,
  );

export const addRewrite = (domain: string, answer: string) =>
  request<Rewrite>("rewrites", { method: "POST", body: { domain, answer } });

export const deleteRewrite = (id: number) =>
  request<void>(`rewrites/${id}`, { method: "DELETE" });

export const getPause = (signal?: AbortSignal) =>
  request<Pause>("pause", { signal });

export const pauseBlocking = (minutes: PauseMinutes) =>
  request<Pause>("pause", { method: "PUT", body: { minutes } });

export const resumeBlocking = () =>
  request<Pause>("pause", { method: "DELETE" });

export const getDns = (signal?: AbortSignal) => request<Dns>("dns", { signal });

/** Answers the stored settings. */
export const setDns = ({
  rateLimit,
  rateLimitExempt,
  cacheSize,
  cacheMinTtl,
  cacheMaxTtl,
  cacheOptimistic,
  keepQueriesDays,
  keepHistoryDays,
  rebindProtection,
}: DnsSettings) =>
  request<Dns>("dns", {
    method: "PUT",
    body: {
      rateLimit,
      rateLimitExempt,
      cacheSize,
      cacheMinTtl,
      cacheMaxTtl,
      cacheOptimistic,
      keepQueriesDays,
      keepHistoryDays,
      rebindProtection,
    },
  });

export const clearCache = () =>
  request<void>("dns/cache/clear", { method: "POST" });

export const searchCache = (search: string, signal?: AbortSignal) =>
  request<CacheSearch>(`dns/cache${query({ search })}`, { signal });

export const removeCacheEntry = (name: string, type: string) =>
  request<{ removed: number }>(`dns/cache/entries${query({ name, type })}`, {
    method: "DELETE",
  });

/** Removes all that match, those the search cut off included. */
export const removeCacheMatches = (search: string) =>
  request<{ removed: number }>(`dns/cache/entries${query({ search })}`, {
    method: "DELETE",
  });

export const getStatistics = (range: StatisticsRange, signal?: AbortSignal) =>
  request<Statistics>(`statistics${query({ range })}`, { signal });

/** Leaves a name and all below it out of the most asked ones. */
export const hideName = (name: string) =>
  request<void>(`statistics/hidden/${encodeURIComponent(name)}`, {
    method: "PUT",
  });

export const showName = (name: string) =>
  request<void>(`statistics/hidden/${encodeURIComponent(name)}`, {
    method: "DELETE",
  });

/** In the order they are asked. */
export const getUpstreams = (signal?: AbortSignal) =>
  request<{ upstreams: DnsUpstream[] }>("upstreams", { signal }).then(
    (body) => body.upstreams,
  );

/** Asks it first: ApiError 400 when it does not answer, 409 when it exists. */
export const addUpstream = (address: string) =>
  request<DnsUpstream>("upstreams", { method: "POST", body: { address } });

/** Takes the ids of all of them. */
export const orderUpstreams = (ids: number[]) =>
  request<void>("upstreams/order", { method: "PUT", body: { ids } });

/** ApiError 400 for the last one. */
export const deleteUpstream = (id: number) =>
  request<void>(`upstreams/${id}`, { method: "DELETE" });

/** In the order they are looked at: the first that fits a name counts. */
export const getDnsRoutes = (signal?: AbortSignal) =>
  request<{ routes: DnsRoute[] }>("dns-routes", { signal }).then(
    (body) => body.routes,
  );

/** Asks its upstreams first, as addUpstream does; so does changeDnsRoute for new ones. */
export const addDnsRoute = (route: NewDnsRoute) =>
  request<DnsRoute>("dns-routes", { method: "POST", body: route });

export const changeDnsRoute = (id: number, route: NewDnsRoute) =>
  request<void>(`dns-routes/${id}`, { method: "PUT", body: route });

/** Takes the ids of all of them. */
export const orderDnsRoutes = (ids: number[]) =>
  request<void>("dns-routes/order", { method: "PUT", body: { ids } });

export const deleteDnsRoute = (id: number) =>
  request<void>(`dns-routes/${id}`, { method: "DELETE" });

export const getChannels = (signal?: AbortSignal) =>
  request<{ channels: Channel[] }>("channels", { signal }).then(
    (body) => body.channels,
  );

export const addChannel = (name: string, url: string) =>
  request<unknown>("channels", { method: "POST", body: { name, url } }).then(
    () => undefined,
  );

export const setChannelEnabled = (id: number, enabled: boolean) =>
  request<void>(`channels/${id}`, { method: "PUT", body: { enabled } });

export const deleteChannel = (id: number) =>
  request<void>(`channels/${id}`, { method: "DELETE" });

export const testChannel = (id: number) =>
  request<ChannelTest>(`channels/${id}/test`, { method: "POST" });

/** For a link: the server names the file. */
export const backupUrl = "/api/v1/backup";

/** Takes what a backup file holds. After an ApiError 400 nothing has changed. */
export const restoreBackup = (contents: string) =>
  request<RestoreReport>("backup", { method: "POST", json: contents });

/** For the devices of a policy; without one, of the default one. */
export const lookUpDomain = (
  domain: string,
  policy?: number,
  signal?: AbortSignal,
) => request<DomainLookup>(`lookup${query({ domain, policy })}`, { signal });
