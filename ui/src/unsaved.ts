import { useEffect, useId, useSyncExternalStore } from "react";

/** What goes: the whole page, or only the profile shown on it. */
export type Scope = "page" | "profile";

/** The forms with something typed that is not stored, by the id of the hook. */
const forms = new Map<string, { name: string; scope: Scope }>();

/** The names of those that are lost with it. */
const lostWith = (scope: Scope) =>
  [...forms.values()]
    .filter((form) => scope === "page" || form.scope === scope)
    .map(({ name }) => name);

export interface Leaving {
  /** Of the forms that would lose what was typed. */
  names: string[];
  /** Goes on with what was held back. */
  go: () => void;
}

let leaving: Leaving | undefined;
const listeners = new Set<() => void>();

function setLeaving(next: Leaving | undefined) {
  leaving = next;
  for (const listener of listeners) listener();
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => void listeners.delete(listener);
}

// Reloading and closing the tab: the browser asks, with words of its own.
const onBeforeUnload = (event: Event) => event.preventDefault();

/**
 * Has the owner asked before what a form holds is lost. Every form that stores
 * something has it, a search or a filter does not.
 */
export function useUnsaved(
  dirty: boolean,
  name: string,
  /** "page": it stays when another profile is chosen. */
  scope: Scope = "profile",
): void {
  const id = useId();
  useEffect(() => {
    if (!dirty) return;
    forms.set(id, { name, scope });
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => {
      forms.delete(id);
      // Only while it is needed: with it, browsers keep no page for Back.
      if (!forms.size)
        window.removeEventListener("beforeunload", onBeforeUnload);
    };
  }, [dirty, id, name, scope]);
}

export const hasUnsaved = (scope: Scope) => lostWith(scope).length > 0;

/** Goes at once when nothing is lost, else once the owner says so. */
export function askToLeave(scope: Scope, go: () => void): void {
  const names = lostWith(scope);
  if (!names.length) return go();
  setLeaving({ names: [...new Set(names)], go });
}

/** Whether the page may go elsewhere by itself, without a click. */
export const mayMove = () => !leaving && !hasUnsaved("profile");

export const stay = () => setLeaving(undefined);

/** What waits for the owner's answer. */
export const useLeaving = () => useSyncExternalStore(subscribe, () => leaving);
