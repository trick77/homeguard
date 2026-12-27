import {
  type ComponentProps,
  type ReactNode,
  useCallback,
  useEffect,
  useEffectEvent,
  useId,
  useState,
} from "react";

export type State = "ok" | "warn" | "bad";

const classes = (...names: (string | false | undefined)[]) =>
  names.filter(Boolean).join(" ");

export function PageHead({
  title,
  sub,
  state,
}: {
  title: ReactNode;
  sub?: ReactNode;
  state?: State;
}) {
  return (
    <header className="page-head">
      <h1>
        {state && <span className={`dot ${state}`} aria-hidden="true" />}
        {title}
      </h1>
      {sub && <p>{sub}</p>}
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
  /** Of the last round; undefined again once one succeeds. */
  error: Error | undefined;
  /** Drops the round under way and starts one now. */
  reload: () => void;
}

/** An answer that never comes must not end the polling. */
const roundTimeout = 30_000;

/**
 * Calls fn now and again everyMs after the last round ended, failed or not.
 * fn may be a new function on every render. When what it asks for changes (a
 * filter), pass that as key: a new key drops the old data and asks at once.
 */
export function usePoll<T>(
  fn: (signal: AbortSignal) => Promise<T>,
  everyMs: number,
  key: string = "",
): Poll<T> {
  const [round, setRound] = useState(0);
  const [last, setLast] = useState<{ key: string; data?: T; error?: Error }>({
    key,
  });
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
        setLast({ key, data });
      } catch (cause) {
        if (signal.aborted) return;
        const error = cause instanceof Error ? cause : new Error(String(cause));
        setLast((before) => ({
          key,
          data: before.key === key ? before.data : undefined,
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
  }, [everyMs, key, round]);

  const reload = useCallback(() => setRound((n) => n + 1), []);
  const current = last.key === key ? last : undefined;
  return { data: current?.data, error: current?.error, reload };
}
