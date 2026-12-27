export interface BlockList {
  url: string;
  rules: number;
  skipped: number;
  updatedAt: string | null;
  error: string;
}

export interface Status {
  version: string;
  startedAt: string;
  queries: number;
  blocked: number;
  cached: number;
  failed: number;
  lists: BlockList[];
}

export interface Lookup {
  domain: string;
  blocked: boolean;
  rule: string;
  source: string;
}

async function get<T>(path: string, signal?: AbortSignal): Promise<T> {
  const response = await fetch(path, { signal });
  if (!response.ok) throw new Error(`${path}: HTTP ${response.status}`);
  return (await response.json()) as T;
}

export const fetchStatus = (signal?: AbortSignal) =>
  get<Status>("/api/v1/status", signal);

export const lookup = (domain: string) =>
  get<Lookup>(`/api/v1/lookup?domain=${encodeURIComponent(domain)}`);
