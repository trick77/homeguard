import {
  type ComponentProps,
  createElement,
  type MouseEvent,
  useSyncExternalStore,
} from "react";

export const paths = [
  "/",
  "/incidents",
  "/signals",
  "/queries",
  "/statistics",
  "/devices",
  "/profiles",
  "/lists",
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

/** Goes to a path of this app, a query string included. */
export function navigate(to: string): void {
  if (to !== window.location.pathname + window.location.search)
    window.history.pushState(null, "", to);
  // pushState fires no event of its own.
  window.dispatchEvent(new PopStateEvent("popstate"));
  window.scrollTo(0, 0);
}

/** The query log, filtered by the address that asked. */
export const queriesFrom = (address: string) =>
  `/queries?client=${encodeURIComponent(address)}`;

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
