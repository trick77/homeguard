export type Result = "allowed" | "ad_blocked" | "threat_blocked";
export type ListClass = "ads" | "threat";

export interface AuthState {
  /** A password exists. */
  setup: boolean;
  signedIn: boolean;
}

export interface Check {
  id: "names" | "lists" | "upstream";
  state: "ok" | "warn" | "bad";
  text: string;
}

export interface HourCounts {
  hour: string;
  allowed: number;
  adBlocked: number;
  threatBlocked: number;
  /** Part of allowed. */
  cached: number;
}

export interface Totals {
  queries: number;
  adBlocked: number;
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
  class: ListClass;
  count: number;
}

export interface Upstream {
  address: string;
  encrypted: boolean;
}

export interface Overview {
  state: "calm" | "degraded" | "alarm";
  checks: Check[];
  /** Why detection is limited, in the alarm state too. */
  reasons: string[];
  /** The latest 20. */
  openIncidents: Incident[];
  openIncidentCount: number;
  /** Devices with an open incident. */
  openDeviceCount: number;
  /** 24, oldest first. */
  hours: HourCounts[];
  totals: Totals;
  topDevices: TopDevice[];
  topBlocked: TopBlocked[];
  upstreams: Upstream[];
  lists: { total: number; current: number; failed: number };
  dropped: number;
  lastThreatAt: string | null;
  version: string;
  startedAt: string;
}

export interface Incident {
  id: number;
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
  muted: boolean;
}

export type IncidentFilter = "open" | "resolved" | "all";

export interface IncidentPage {
  /** The latest 200. */
  incidents: Incident[];
  /** Of the filter, those cut off included. */
  total: number;
}

export interface IncidentLookup {
  ts: string;
  name: string;
  qtype: string;
  result: Result;
  cached: boolean;
  answerIp: string;
}

export interface Delivery {
  channel: string;
  state: "pending" | "sent" | "failed";
  attempts: number;
  error: string;
  at: string | null;
}

export interface IncidentDetail extends Incident {
  lookups: IncidentLookup[];
  deliveries: Delivery[];
}

export interface Query {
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
  rule: string;
  answerIp: string;
  durationMs: number;
}

export interface QueryFilter {
  /** The `next` of the page before. */
  before?: string;
  result?: Result;
  device?: number;
  q?: string;
}

export interface QueryPage {
  queries: Query[];
  next: string | null;
}

export interface Device {
  id: number;
  name: string;
  mac: string;
  addresses: string[];
  firstSeen: string;
  lastSeen: string;
  queries: number;
  blocked: number;
  openIncidents: number;
  mutedUntil: string | null;
}

export interface BlockList {
  id: number;
  /** null: added by the owner. */
  catalogId: string | null;
  name: string;
  description: string;
  url: string;
  class: ListClass;
  enabled: boolean;
  recommended: boolean;
  rules: number;
  updatedAt: string | null;
  error: string;
}

export interface Rules {
  allow: string[];
  block: string[];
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
  signal?: AbortSignal;
}

async function request<T>(
  path: string,
  { method = "GET", body, signal }: Options = {},
): Promise<T> {
  const response = await fetch(`/api/v1/${path}`, {
    method,
    credentials: "same-origin",
    signal,
    ...(body !== undefined && {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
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

/** Sets the first password and signs in. */
export const setUpPassword = (password: string) =>
  request<void>("auth/setup", { method: "POST", body: { password } });

/** ApiError 401: wrong password, 429: too many attempts. */
export const signIn = (password: string) =>
  request<void>("auth/login", { method: "POST", body: { password } });

export const signOut = () => request<void>("auth/logout", { method: "POST" });

export const changePassword = (oldPassword: string, newPassword: string) =>
  request<void>("auth/password", {
    method: "POST",
    body: { old: oldPassword, new: newPassword },
  });

export const getOverview = (signal?: AbortSignal) =>
  request<Overview>("overview", { signal });

export const getIncidents = (state: IncidentFilter, signal?: AbortSignal) =>
  request<IncidentPage>(`incidents${query({ state })}`, { signal });

export const getIncident = (id: number, signal?: AbortSignal) =>
  request<IncidentDetail>(`incidents/${id}`, { signal });

export const resolveIncident = (id: number) =>
  request<void>(`incidents/${id}/resolve`, { method: "POST" });

export const allowIncident = (id: number) =>
  request<void>(`incidents/${id}/allow`, { method: "POST" });

export const getQueries = (
  { before, result, device, q }: QueryFilter = {},
  signal?: AbortSignal,
) =>
  request<QueryPage>(`queries${query({ before, result, device, q })}`, {
    signal,
  });

export const getDevices = (signal?: AbortSignal) =>
  request<{ devices: Device[] }>("devices", { signal }).then(
    (body) => body.devices,
  );

/** 0 hours unmutes. */
export const muteDevice = (id: number, hours: number) =>
  request<void>(`devices/${id}/mute`, { method: "POST", body: { hours } });

export const getLists = (signal?: AbortSignal) =>
  request<{ lists: BlockList[] }>("lists", { signal }).then(
    (body) => body.lists,
  );

export const setListEnabled = (id: number, enabled: boolean) =>
  request<void>(`lists/${id}`, { method: "PUT", body: { enabled } });

export const addList = (url: string, listClass: ListClass) =>
  request<BlockList>("lists", {
    method: "POST",
    body: { url, class: listClass },
  });

/** Own lists only (catalogId null). */
export const deleteList = (id: number) =>
  request<void>(`lists/${id}`, { method: "DELETE" });

export const getRules = (signal?: AbortSignal) =>
  request<Rules>("rules", { signal });

export const putRules = ({ allow, block }: Rules) =>
  request<void>("rules", { method: "PUT", body: { allow, block } });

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

export const lookUpDomain = (domain: string, signal?: AbortSignal) =>
  request<DomainLookup>(`lookup${query({ domain })}`, { signal });
