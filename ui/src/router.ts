import {
  type ComponentProps,
  createElement,
  type MouseEvent,
  useSyncExternalStore,
} from "react";

import type { QueryFilter } from "./api";
import { askToLeave, hasUnsaved, type Scope } from "./unsaved";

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

type Address = Pick<Location, "pathname" | "search">;

const addressNow = (): Address => {
  const { pathname, search } = window.location;
  return { pathname, search };
};

/** The place of the current entry in the history; the first has no state. */
const placeNow = () =>
  (window.history.state as { place?: number } | null)?.place ?? 0;

let place = placeNow();
/** The address of what shows. */
let shown = addressNow();
/**
 * The place the browser has to end on, set while it is not there: where the
 * owner was when a step is undone, or where a step agreed to leads. Until then
 * its address is not that of what shows.
 */
let goal: number | undefined;
let steering: number | undefined;

const address = () => (goal === undefined ? window.location : shown);

/** Which profile an address shows, several can show the same one. */
type ShownProfile = (wanted: string | null) => unknown;
const asWritten: ShownProfile = (wanted) => wanted;
let shownProfile = asWritten;

export function setShownProfile(of: ShownProfile | undefined): void {
  shownProfile = of ?? asWritten;
}

/**
 * Sends the browser to the goal once it has come to rest. Not counted ahead:
 * the owner's next step and this one can cancel each other or add up.
 */
function steer(to: number) {
  goal = to;
  window.clearTimeout(steering);
  steering = window.setTimeout(() => {
    const steps = to - placeNow();
    // go(0) would load the page anew.
    if (steps) window.history.go(steps);
    else window.dispatchEvent(new PopStateEvent("popstate"));
  }, 50);
}

function arrive() {
  window.clearTimeout(steering);
  goal = undefined;
  place = placeNow();
  shown = addressNow();
}

/**
 * What goes with the way there, and its forms with it; undefined for nothing,
 * like another tab of a page: those stay mounted.
 */
function leaves(from: Address, to: Address): Scope | undefined {
  const profile = ({ search }: Address) =>
    shownProfile(new URLSearchParams(search).get("profile"));
  if (from.pathname !== to.pathname) return "page";
  return profile(from) !== profile(to) ? "profile" : undefined;
}

// The browser has gone already when it tells of Back or Forward: the step is
// undone, then asked about. Added first, so nobody else hears of it till then.
window.addEventListener("popstate", (event) => {
  const next = placeNow();
  if (goal !== undefined) {
    if (next === goal && goal !== place) return arrive();
    event.stopImmediatePropagation();
    if (next === goal) arrive();
    else steer(goal);
    return;
  }
  const scope = leaves(shown, addressNow());
  if (next !== place && scope && hasUnsaved(scope)) {
    event.stopImmediatePropagation();
    steer(place);
    askToLeave(scope, () => steer(next));
    return;
  }
  arrive();
});

function subscribe(onChange: () => void) {
  window.addEventListener("popstate", onChange);
  return () => window.removeEventListener("popstate", onChange);
}

/** The current view's path; an unknown one is the overview. */
export function usePath(): Path {
  const current = useSyncExternalStore(subscribe, () => address().pathname);
  return paths.find((path) => path === current) ?? "/";
}

/** The value of name in the address's query string; null without one. */
export function useQueryParam(name: string): string | null {
  const search = useSyncExternalStore(subscribe, () => address().search);
  return new URLSearchParams(search).get(name);
}

/**
 * Goes to a path of this app, a query string included. replace: Back skips the
 * page left. With something unsaved that would be lost it asks first.
 */
export function navigate(to: string, { replace = false } = {}): void {
  const go = () => {
    if (to !== window.location.pathname + window.location.search) {
      const next = { place: placeNow() + (replace ? 0 : 1) };
      window.history[replace ? "replaceState" : "pushState"](next, "", to);
    }
    // Before the event: it is no step to be asked about.
    arrive();
    // pushState fires no event of its own.
    window.dispatchEvent(new PopStateEvent("popstate"));
    window.scrollTo(0, 0);
  };
  const scope = leaves(window.location, new URL(to, window.location.origin));
  if (scope) askToLeave(scope, go);
  else go();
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
