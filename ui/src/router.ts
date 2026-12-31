import {
  type ComponentProps,
  createElement,
  type MouseEvent,
  useSyncExternalStore,
} from "react";

import type { QueryFilter } from "./api";

export const paths = [
  "/",
  "/queries",
  "/signals",
  "/devices",
  "/profiles",
  "/lists",
  "/statistics",
  "/incidents",
  "/settings",
] as const;

export type Path = (typeof paths)[number];

function subscribe(onChange: () => void) {
  window.addEventListener("popstate", onChange);
  return () => window.removeEventListener("popstate", onChange);
}

/** The current view's path; an unknown one is the overview. */
export function usePath(): Path {
  const current = useSyncExternalStore(
    subscribe,
    () => window.location.pathname,
  );
  return paths.find((path) => path === current) ?? "/";
}

/** The value of name in the address's query string; null without one. */
export function useQueryParam(name: string): string | null {
  const search = useSyncExternalStore(subscribe, () => window.location.search);
  return new URLSearchParams(search).get(name);
}

/**
 * Goes to a path of this app, a query string included. replace: Back skips the
 * page left.
 */
export function navigate(to: string, { replace = false } = {}): void {
  if (to !== window.location.pathname + window.location.search)
    window.history[replace ? "replaceState" : "pushState"](null, "", to);
  // pushState fires no event of its own.
  window.dispatchEvent(new PopStateEvent("popstate"));
  window.scrollTo(0, 0);
}

/** For the log's q: this name alone, not every one that holds it. */
export const exactly = (name: string) => `"${name}"`;

/** The query log, filtered; its view reads the same names. */
export function queriesPath(filter: Omit<QueryFilter, "before">): string {
  const search = new URLSearchParams();
  for (const name of ["result", "device", "client", "q"] as const)
    if (filter[name]) search.set(name, String(filter[name]));
  // Not search.size: Safari before 17 has none.
  const text = search.toString();
  return text ? `/queries?${text}` : "/queries";
}

/**
 * Sets parameters of the address, undefined removes one. No history entry and
 * no scrolling: the view stays the same.
 */
export function replaceQuery(
  changes: Record<string, string | undefined>,
): void {
  const url = new URL(window.location.href);
  const changed = Object.entries(changes).filter(
    ([name, value]) => url.searchParams.get(name) !== (value ?? null),
  );
  if (changed.length === 0) return;
  for (const [name, value] of changed)
    if (value === undefined) url.searchParams.delete(name);
    else url.searchParams.set(name, value);
  window.history.replaceState(window.history.state, "", url);
  // replaceState fires no event of its own.
  window.dispatchEvent(new PopStateEvent("popstate"));
}

export function Link({
  to,
  onClick,
  ...rest
}: Omit<ComponentProps<"a">, "href"> & { to: string }) {
  const active = usePath() === to.split("?")[0];
  return createElement("a", {
    "aria-current": active ? "page" : undefined,
    ...rest,
    href: to,
    onClick: (event: MouseEvent<HTMLAnchorElement>) => {
      onClick?.(event);
      // A new tab or window stays the browser's.
      if (
        event.defaultPrevented ||
        event.button !== 0 ||
        event.metaKey ||
        event.ctrlKey ||
        event.shiftKey ||
        event.altKey
      )
        return;
      event.preventDefault();
      navigate(to);
    },
  });
}
