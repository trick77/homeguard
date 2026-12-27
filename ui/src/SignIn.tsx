import { type FormEvent, type ReactNode, useState } from "react";

import { ApiError, errorMessage, setUpPassword, signIn } from "./api";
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

export function SignIn({ onDone }: { onDone: () => void }) {
  const [password, setPassword] = useState("");
  return (
    <Gate
      title="Sign in"
      action="Sign in"
      check={() => (password ? undefined : "Enter the password.")}
      send={() => signIn(password)}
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
  lead?: string;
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
      className="panel mx-auto mt-[12vh] grid w-full max-w-sm gap-4 p-6"
    >
      <p className="wordmark">Homeguard</p>
      <div className="grid gap-1">
        <h1 className="text-lg font-semibold">{title}</h1>
        {lead && <p className="text-sm text-muted">{lead}</p>}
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
