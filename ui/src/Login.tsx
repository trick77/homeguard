import { type FormEvent, type ReactNode, useState } from "react";

import icon from "../icons/icon.svg";
import { ApiError, errorMessage, logIn, setUpPassword } from "./api";
import { Button, ErrorBox } from "./ui";

const minLength = 10;

export function SetPassword({ onDone }: { onDone: () => void }) {
  const [password, setPassword] = useState("");
  const [repeated, setRepeated] = useState("");
  return (
    <Gate
      title="Set a password"
      lead="Homeguard shows who asked for what in your home network. The password keeps that to you."
      action="Set password"
      check={() => {
        if ([...password].length < minLength)
          return `Use at least ${minLength} characters.`;
        if (password !== repeated) return "The two passwords do not match.";
      }}
      send={() => setUpPassword(password)}
      describe={errorMessage}
      onDone={onDone}
    >
      <PasswordField
        label={`New password, at least ${minLength} characters`}
        autoComplete="new-password"
        autoFocus
        value={password}
        onChange={setPassword}
      />
      <PasswordField
        label="Repeat password"
        autoComplete="new-password"
        value={repeated}
        onChange={setRepeated}
      />
    </Gate>
  );
}

export function Login({ onDone }: { onDone: () => void }) {
  const [password, setPassword] = useState("");
  return (
    <Gate
      title="Log in"
      lead="Use the password of this Homeguard."
      action="Log in"
      check={() => (password ? undefined : "Enter the password.")}
      send={() => logIn(password)}
      describe={(error) => {
        const status = error instanceof ApiError ? error.status : 0;
        if (status === 401) return "Wrong password.";
        if (status === 429)
          return "Too many attempts. Wait a moment, then try again.";
        return errorMessage(error);
      }}
      onDone={onDone}
    >
      <PasswordField
        label="Password"
        autoComplete="current-password"
        autoFocus
        value={password}
        onChange={setPassword}
      />
    </Gate>
  );
}

/** The card before the app: checks, sends and says what went wrong. */
function Gate({
  title,
  lead,
  action,
  check,
  send,
  describe,
  onDone,
  children,
}: {
  title: string;
  lead: string;
  action: string;
  check: () => string | undefined;
  send: () => Promise<void>;
  describe: (error: unknown) => string;
  onDone: () => void;
  children: ReactNode;
}) {
  const [problem, setProblem] = useState<string>();
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    const found = check();
    setProblem(found);
    if (found) return;
    setBusy(true);
    try {
      await send();
      onDone();
    } catch (error) {
      setProblem(describe(error));
    }
    setBusy(false);
  }

  return (
    <form
      noValidate
      onSubmit={(event) => void submit(event)}
      className="gate-card"
    >
      <p className="gate-brand">
        <img src={icon} alt="" width="22" height="22" />
        Homeguard
      </p>
      <div>
        <h1>{title}</h1>
        <p className="lead">{lead}</p>
      </div>
      {children}
      {problem && <ErrorBox>{problem}</ErrorBox>}
      <Button type="submit" variant="primary" disabled={busy}>
        {action}
      </Button>
    </form>
  );
}

function PasswordField({
  label,
  value,
  onChange,
  ...rest
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  autoComplete: "new-password" | "current-password";
  autoFocus?: boolean;
}) {
  return (
    <label className="field-label">
      {label}
      <input
        type="password"
        className="field"
        value={value}
        onChange={(event) => onChange(event.target.value)}
        {...rest}
      />
    </label>
  );
}
