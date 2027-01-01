import {
  type ComponentProps,
  type ReactNode,
  type RefObject,
  useCallback,
  useEffect,
  useEffectEvent,
  useId,
  useRef,
  useState,
} from "react";

import { errorMessage, type Verdict } from "./api";
import { addressParts, formatInteger, formatUntil } from "./format";
import { useUnsaved } from "./unsaved";

export type State = "ok" | "warn" | "bad";

const classes = (...names: (string | false | undefined)[]) =>
  names.filter(Boolean).join(" ");

/** The title is for screen readers only: the menu shows it already. */
export function PageHead({
  title,
  lead,
  sub,
}: {
  title: ReactNode;
  /** What the page counts, ahead of sub. */
  lead?: ReactNode;
  sub?: ReactNode;
}) {
  return (
    <header className="page-head">
      <h1 className="sr-only">{title}</h1>
      {(lead || sub) && (
        <p>
          {lead && <strong>{lead}</strong>} {sub}
        </p>
      )}
    </header>
  );
}

export function Section({
  title,
  lead,
  more,
  children,
}: {
  title: ReactNode;
  lead?: ReactNode;
  /** At the end of the title line, mostly a link. */
  more?: ReactNode;
  children: ReactNode;
}) {
  const id = useId();
  return (
    <section className="section" aria-labelledby={id}>
      <div className="section-head">
        <h2 id={id}>{title}</h2>
        {lead && <p>{lead}</p>}
        {more && <span className="more">{more}</span>}
      </div>
      {children}
    </section>
  );
}

export function Panel({
  title,
  note,
  padded = false,
  className,
  children,
}: {
  title?: ReactNode;
  /** Muted, beside the title. */
  note?: ReactNode;
  /** Off for tables and rows, which bring their own padding. */
  padded?: boolean;
  className?: string;
  children: ReactNode;
}) {
  return (
    <div className={classes("panel", className)}>
      {title && (
        <div className="panel-head">
          <h3>{title}</h3>
          {note && <span>{note}</span>}
        </div>
      )}
      {padded ? <div className="pad">{children}</div> : children}
    </div>
  );
}

/**
 * An address in a list. A full IPv6 one shows "…" for its middle, which is
 * still there: whoever copies it gets all of it.
 */
export function ShortAddress({ ip }: { ip: string }) {
  const parts = addressParts(ip);
  if (!parts) return ip;
  const [start, middle, end] = parts;
  return (
    <span className="whitespace-nowrap" title={ip}>
      {start}
      <span className="cut">{middle}</span>
      {end}
    </span>
  );
}

/** bad is a threat, nothing else. */
export function Pill({
  variant = "plain",
  dot = false,
  children,
}: {
  variant?: "plain" | "muted" | State;
  dot?: boolean;
  children: ReactNode;
}) {
  return (
    <span className={classes("pill", variant, dot && "with-dot")}>
      {children}
    </span>
  );
}

const verdicts: Record<Verdict, { variant: "muted" | "warn"; label: string }> =
  {
    likely_harmless: { variant: "muted", label: "Likely harmless" },
    unclear: { variant: "warn", label: "Unclear" },
    likely_malicious: { variant: "warn", label: "Likely malicious" },
  };

/** The model's guess, so never red; nothing for a signal without one. */
export function VerdictPill({ verdict }: { verdict: Verdict | null }) {
  if (!verdict) return null;
  const { variant, label } = verdicts[verdict];
  return <Pill variant={variant}>{label}</Pill>;
}

const deviceKinds: Record<string, string> = {
  phone: "probably a phone",
  tablet: "probably a tablet",
  computer: "probably a computer",
  tv: "probably a TV",
  speaker: "probably a speaker",
  camera: "probably a camera",
  console: "probably a games console",
  printer: "probably a printer",
  appliance: "probably an appliance",
  network: "probably network equipment",
  wearable: "probably a wearable",
  server: "probably a server",
};

/** To stand beside the vendor; "" for a kind that says nothing. */
export function deviceKindLabel(kind: string): string {
  return deviceKinds[kind] ?? "";
}

export function Button({
  variant = "default",
  className,
  type = "button",
  ...rest
}: ComponentProps<"button"> & { variant?: "default" | "primary" | "plain" }) {
  return (
    <button
      type={type}
      className={classes("btn", variant !== "default" && variant, className)}
      {...rest}
    />
  );
}

export function Seg<T extends string>({
  label,
  options,
  value,
  onChange,
}: {
  label: string;
  options: readonly { value: T; label: ReactNode }[];
  value: T;
  onChange: (value: T) => void;
}) {
  return (
    <div className="seg" role="group" aria-label={label}>
      {options.map((option) => (
        <button
          key={option.value}
          type="button"
          aria-pressed={option.value === value}
          onClick={() => onChange(option.value)}
        >
          {option.label}
        </button>
      ))}
    </div>
  );
}

export function Switch({
  label,
  checked,
  onChange,
  disabled,
}: {
  /** For screen readers only: the visible text stands beside the switch. */
  label: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      role="switch"
      className="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
    />
  );
}

/** Ochre: red is kept for threats. */
export function ErrorBox({ children }: { children: ReactNode }) {
  return (
    <p role="alert" className="error-box">
      {children}
    </p>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="empty">{children}</p>;
}

export interface Poll<T> {
  /** The last good answer, kept when a later round fails. */
  data: T | undefined;
  /** When data arrived; kept and dropped with it. */
  at: Date | undefined;
  /** Of the last round; undefined again once one succeeds. */
  error: Error | undefined;
  /** Drops the round under way and starts one now. */
  reload: () => void;
}

/** An answer that never comes must not end the polling. */
const roundTimeout = 30_000;

/** Whether what a poll last had may show under key and keep. */
const holds = (
  last: { key: string; keep?: string },
  key: string,
  keep: string | undefined,
) => last.key === key || (keep !== undefined && last.keep === keep);

/**
 * Calls fn now and again everyMs after the last round ended, failed or not.
 * fn may be a new function on every render. When what it asks for changes (a
 * filter), pass that as key: a new key drops the old data and asks at once.
 * With keep the last answer stays until the new key's is there, as long as keep
 * is the same: for a key that changes only the order of what shows. A failure
 * stays with it, or old data would read as current.
 */
export function usePoll<T>(
  fn: (signal: AbortSignal) => Promise<T>,
  everyMs: number,
  key: string = "",
  keep?: string,
): Poll<T> {
  const [round, setRound] = useState(0);
  const [last, setLast] = useState<{
    key: string;
    keep?: string;
    data?: T;
    at?: Date;
    error?: Error;
  }>({ key, keep });
  const load = useEffectEvent(fn);

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    let timer: number | undefined;
    const poll = async () => {
      try {
        const data = await load(
          AbortSignal.any([signal, AbortSignal.timeout(roundTimeout)]),
        );
        if (signal.aborted) return;
        setLast({ key, keep, data, at: new Date() });
      } catch (cause) {
        if (signal.aborted) return;
        const error = cause instanceof Error ? cause : new Error(String(cause));
        setLast((before) => ({
          ...(holds(before, key, keep) ? before : undefined),
          key,
          keep,
          error,
        }));
      }
      timer = window.setTimeout(() => void poll(), everyMs);
    };
    void poll();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [everyMs, key, keep, round]);

  const reload = useCallback(() => setRound((n) => n + 1), []);
  const current = holds(last, key, keep) ? last : undefined;
  return {
    data: current?.data,
    at: current?.at,
    error: current?.error,
    reload,
  };
}

/**
 * The status line while a poll fails and what shows is its old data, which must
 * not read as calm. undefined while it answers, and before its first answer.
 */
export function notAnswering({
  error,
  at,
}: Pick<Poll<unknown>, "error" | "at">):
  { title: string; detail: string; state: State } | undefined {
  if (!error || !at) return undefined;
  return {
    title: "Homeguard is not answering",
    detail: `Last answer at ${formatUntil(at.toISOString())}. What is shown may be out of date`,
    state: "warn",
  };
}

const incidentsChanged = "incidents-changed";

/** Says that an action changed an incident, for whatever else counts them. */
export function announceIncidentsChanged(): void {
  window.dispatchEvent(new Event(incidentsChanged));
}

/** Calls onChange, which has to stay the same function, on every such change. */
export function useIncidentsChanged(onChange: () => void): void {
  useWindowEvent(incidentsChanged, onChange);
}

const signalsChanged = "signals-changed";

/** Says that an action changed a signal, for whatever else counts them. */
export function announceSignalsChanged(): void {
  window.dispatchEvent(new Event(signalsChanged));
}

/** Calls onChange, which has to stay the same function, on every such change. */
export function useSignalsChanged(onChange: () => void): void {
  useWindowEvent(signalsChanged, onChange);
}

const pauseChanged = "pause-changed";

/** Says that blocking was paused or resumed, for whatever else shows it. */
export function announcePauseChanged(): void {
  window.dispatchEvent(new Event(pauseChanged));
}

/** Calls onChange, which has to stay the same function, on every such change. */
export function usePauseChanged(onChange: () => void): void {
  useWindowEvent(pauseChanged, onChange);
}

function useWindowEvent(name: string, onEvent: () => void): void {
  useEffect(() => {
    window.addEventListener(name, onEvent);
    return () => window.removeEventListener(name, onEvent);
  }, [name, onEvent]);
}

/** Calls onPress for every press of the pointer outside of ref's element. */
export function usePressOutside(
  ref: RefObject<HTMLElement | null>,
  onPress: () => void,
): void {
  const press = useEffectEvent(onPress);
  useEffect(() => {
    const onPointerDown = (event: PointerEvent) => {
      if (!ref.current?.contains(event.target as Node)) press();
    };
    document.addEventListener("pointerdown", onPointerDown);
    return () => document.removeEventListener("pointerdown", onPointerDown);
  }, [ref]);
}

/** How many are open; nothing for none. Red is for incidents only. */
export function OpenBadge({
  count,
  variant = "bad",
  unknown,
}: {
  count: number | undefined;
  variant?: "bad" | "warn";
  /** The count is not known or out of date: a "?" in its place, also for none. */
  unknown?: boolean;
}) {
  if (!count && !unknown) return null;
  return (
    <span
      // Red is for a threat, an unknown count is none.
      className={classes("badge", (unknown || variant === "warn") && "warn")}
    >
      {unknown ? "?" : formatInteger(count ?? 0)}{" "}
      <span className="sr-only">{unknown ? "unknown" : "open"}</span>
    </span>
  );
}

export function TextField({
  label,
  value,
  onChange,
  placeholder,
  autoFocus,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  autoFocus?: boolean;
}) {
  return (
    <label className="field-label grow">
      {label}
      <input
        type="text"
        className="field"
        autoComplete="off"
        autoCapitalize="none"
        spellCheck={false}
        placeholder={placeholder}
        autoFocus={autoFocus}
        value={value}
        onChange={(event) => onChange(event.target.value)}
      />
    </label>
  );
}

/** Several lines of names or addresses. */
export function TextArea({
  className,
  onChange,
  ...rest
}: Omit<ComponentProps<"textarea">, "onChange"> & {
  onChange: (value: string) => void;
}) {
  return (
    <textarea
      className={classes("field font-mono", className)}
      autoComplete="off"
      autoCapitalize="none"
      spellCheck={false}
      {...rest}
      onChange={(event) => onChange(event.target.value)}
    />
  );
}

/** "Remove" or the label, then the question with Yes and No in its place. */
export function Remove({
  name,
  label,
  className,
  question,
  busy,
  onRemove,
}: {
  name: string;
  /** Says by itself what goes, so it is the accessible name too. */
  label?: string;
  /** Of the button, not of the question. */
  className?: string;
  question: string;
  busy: boolean;
  /** Resolves to whether it is gone. */
  onRemove: () => Promise<boolean>;
}) {
  const [step, setStep] = useState<"idle" | "asking" | "declined" | "gone">(
    "idle",
  );
  if (step === "idle" || step === "declined")
    return (
      <Button
        variant="plain"
        className={className}
        aria-label={label ? undefined : `Remove ${name}`}
        // The button that had the focus is gone.
        autoFocus={step === "declined"}
        disabled={busy}
        onClick={() => setStep("asking")}
      >
        {label || "Remove"}
      </Button>
    );
  const disabled = busy || step === "gone";
  return (
    <span className="inline-flex flex-wrap items-center gap-2">
      <span className="text-[13px] text-ink-dim">{question}</span>
      <Button
        variant="plain"
        disabled={disabled}
        onClick={async () => {
          if (await onRemove()) setStep("gone");
        }}
      >
        Yes
      </Button>
      <Button
        variant="plain"
        autoFocus
        disabled={disabled}
        onClick={() => setStep("declined")}
      >
        No
      </Button>
    </span>
  );
}

export interface Action {
  busy: boolean;
  problem: string | undefined;
  /** Shows a problem found before anything was sent; undefined takes it away. */
  fail: (problem: string | undefined) => void;
  /** Resolves to whether fn went through; if not, problem says why. */
  run: (fn: () => Promise<unknown>) => Promise<boolean>;
}

/** One call at a time and what went wrong with the last one. */
export function useAction(
  /** Told of a problem that comes when what would show it is gone. */
  onLateProblem?: (problem: string) => void,
): Action {
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string>();
  const mounted = useRef(false);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  return {
    busy,
    problem,
    fail: setProblem,
    run: async (fn) => {
      setBusy(true);
      setProblem(undefined);
      try {
        await fn();
        return true;
      } catch (error) {
        const message = errorMessage(error);
        if (mounted.current) setProblem(message);
        else onLateProblem?.(message);
        return false;
      } finally {
        setBusy(false);
      }
    },
  };
}

/** Of a form that was opened to change one thing, and closes again. */
export function SaveOrCancel({
  name,
  busy,
  dirty,
  onCancel,
}: {
  /** Of the form, see useUnsaved. */
  name: string;
  busy: boolean;
  /** Something is not as it is stored. */
  dirty: boolean;
  onCancel: () => void;
}) {
  useUnsaved(dirty, name);
  return (
    <>
      <Button type="submit" variant="primary" disabled={busy || !dirty}>
        Save
      </Button>
      <Button disabled={busy} onClick={onCancel}>
        Cancel
      </Button>
    </>
  );
}

/** On a line of its own, in a row as well. */
export function Problem({ of }: { of: Action }): ReactNode {
  return (
    of.problem && (
      <div className="mt-3 basis-full">
        <ErrorBox>{of.problem}</ErrorBox>
      </div>
    )
  );
}

let ticks = 0;

/** The answer with the moment it was asked for, on useSwitch's clock. */
export async function stamped<T>(
  answer: Promise<T>,
): Promise<{ value: T; at: number }> {
  const at = ++ticks;
  return { value: await answer, at };
}

/**
 * A switch that moves at once and goes back when the call fails. An answer
 * asked for before the call was through still holds the old state: until a
 * later one arrives, the switch shows what was sent.
 */
export function useSwitch(
  enabled: boolean,
  /** Of the answer enabled comes from. */
  at: number,
  action: Action,
  {
    send,
    onDone,
  }: { send: (enabled: boolean) => Promise<void>; onDone: () => void },
) {
  const [sent, setSent] = useState<{ enabled: boolean; doneAt: number }>();
  return {
    checked: sent && at < sent.doneAt ? sent.enabled : enabled,
    disabled: action.busy,
    onChange: async (next: boolean) => {
      setSent({ enabled: next, doneAt: Infinity });
      if (await action.run(() => send(next))) {
        setSent({ enabled: next, doneAt: ++ticks });
        onDone();
      } else setSent(undefined);
    },
  };
}
