import {
  type ComponentType,
  type RefObject,
  useEffect,
  useEffectEvent,
  useId,
  useRef,
  useState,
} from "react";

import {
  errorMessage,
  getAuthState,
  getIncidents,
  getOverview,
  getPause,
  type Pause,
  pauseBlocking,
  type PauseMinutes,
  pauses,
  resumeBlocking,
  setOnUnauthorized,
  signOut,
} from "./api";
import { Devices } from "./Devices";
import { formatUntil } from "./format";
import { Incidents } from "./Incidents";
import { Lists } from "./Lists";
import { Overview } from "./Overview";
import { Profiles } from "./Profiles";
import { Queries } from "./Queries";
import { Link, type Path, paths, usePath } from "./router";
import { Settings } from "./Settings";
import { SetPassword, SignIn } from "./SignIn";
import { Signals } from "./Signals";
import { Statistics } from "./Statistics";
import {
  announcePauseChanged,
  Button,
  ErrorBox,
  OpenBadge,
  useAction,
  useIncidentsChanged,
  usePauseChanged,
  usePoll,
  useSignalsChanged,
} from "./ui";

const pollEvery = 5_000;

const views: Record<Path, { title: string; View: ComponentType }> = {
  "/": { title: "Overview", View: Overview },
  "/incidents": { title: "Incidents", View: Incidents },
  "/signals": { title: "Signals", View: Signals },
  "/queries": { title: "Queries", View: Queries },
  "/statistics": { title: "Statistics", View: Statistics },
  "/devices": { title: "Devices", View: Devices },
  "/profiles": { title: "Profiles", View: Profiles },
  "/lists": { title: "Lists", View: Lists },
  "/settings": { title: "Settings", View: Settings },
};

export function App() {
  // The server alone says who is signed in: signing in or out and a 401 only
  // ask it again.
  const { data: auth, error, reload } = usePoll(getAuthState, pollEvery);

  useEffect(() => {
    setOnUnauthorized(reload);
    return () => setOnUnauthorized(undefined);
  }, [reload]);

  const unreachable = error && (
    <ErrorBox>Homeguard is not answering. Trying again.</ErrorBox>
  );

  if (auth?.setup && auth.signedIn)
    return (
      <>
        <TopBar onSignedOut={reload} />
        <main className="page">
          {unreachable}
          <View />
        </main>
      </>
    );
  return (
    <main className="page">
      {unreachable}
      {!auth && !error && <p className="text-muted">Loading</p>}
      {auth &&
        (auth.setup ? (
          <SignIn onDone={reload} />
        ) : (
          <SetPassword onDone={reload} />
        ))}
    </main>
  );
}

function View() {
  const { View } = views[usePath()];
  return <View />;
}

function TopBar({ onSignedOut }: { onSignedOut: () => void }) {
  const incidents = usePoll(
    async (signal) => (await getIncidents("open", signal)).total,
    pollEvery,
  );
  useIncidentsChanged(incidents.reload);
  const signals = usePoll(
    // Not the total of the open signals: that one holds the damped ones too.
    async (signal) => (await getOverview(signal)).openSignalCount,
    pollEvery,
  );
  useSignalsChanged(signals.reload);
  const [problem, setProblem] = useState<string>();

  async function leave() {
    try {
      await signOut();
      onSignedOut();
    } catch (error) {
      setProblem(errorMessage(error));
    }
  }

  const pause = usePause();
  const pauseButton = useRef<HTMLButtonElement>(null);

  return (
    <>
      <header className="topbar">
        <div className="wordmark">Homeguard</div>
        <nav aria-label="Main menu">
          {paths.map((path) => (
            <Link key={path} to={path}>
              {views[path].title}{" "}
              {path === "/incidents" && (
                <OpenBadge
                  count={incidents.data}
                  unknown={incidents.error !== undefined}
                />
              )}
              {path === "/signals" && (
                <OpenBadge
                  count={signals.data}
                  variant="warn"
                  unknown={signals.error !== undefined}
                />
              )}
            </Link>
          ))}
        </nav>
        <div className="flex items-center gap-2">
          <PauseControl pause={pause} button={pauseButton} />
          <Button variant="plain" onClick={() => void leave()}>
            Sign out
          </Button>
        </div>
      </header>
      {pause.until && (
        <div role="status" className="band">
          <span>Blocking is paused until {formatUntil(pause.until)}.</span>
          <Button
            disabled={pause.busy}
            onClick={() => {
              pauseButton.current?.focus();
              pause.resume();
            }}
          >
            Resume
          </Button>
        </div>
      )}
      {pause.problem && <ErrorBox>{pause.problem}</ErrorBox>}
      {problem && <ErrorBox>Signing out failed. {problem}</ErrorBox>}
    </>
  );
}

interface PauseState {
  /** undefined: not known yet; null: not paused. */
  until: string | null | undefined;
  busy: boolean;
  problem: string | undefined;
  start: (minutes: PauseMinutes) => void;
  resume: () => void;
}

/** Another browser may pause or resume as well, so the server is asked. */
function usePause(): PauseState {
  const { data, reload } = usePoll(getPause, pollEvery);
  const action = useAction();
  // The answer at hand when its end came. Only that one is over: a later one
  // that is still paused means that the two clocks differ.
  const [over, setOver] = useState<Pause>();
  const until = data?.until;
  const end = useEffectEvent(() => setOver(data));

  usePauseChanged(reload);
  useEffect(() => {
    if (!until) return;
    const timer = window.setTimeout(end, Date.parse(until) - Date.now());
    return () => window.clearTimeout(timer);
  }, [until]);
  useEffect(() => {
    // The browser slows the polls of a tab in the background down.
    const onVisible = () => {
      if (document.visibilityState === "visible") reload();
    };
    window.addEventListener("focus", reload);
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      window.removeEventListener("focus", reload);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [reload]);

  const run = async (change: () => Promise<Pause>) => {
    if (await action.run(change)) announcePauseChanged();
  };
  return {
    until: data && over === data ? null : until,
    busy: action.busy,
    problem: action.problem,
    start: (minutes) => void run(() => pauseBlocking(minutes)),
    resume: () => void run(resumeBlocking),
  };
}

/** One button that opens the choice, and resumes while blocking is paused. */
function PauseControl({
  pause,
  button,
}: {
  pause: PauseState;
  /** Takes the focus when what had it goes away, so it is never disabled. */
  button: RefObject<HTMLButtonElement | null>;
}) {
  const [open, setOpen] = useState(false);
  const menuId = useId();
  if (pause.until === undefined) return null;
  const paused = pause.until !== null;
  // Paused elsewhere: the choice must not come back when that pause ends.
  if (paused && open) setOpen(false);

  const close = () => {
    setOpen(false);
    button.current?.focus();
  };
  return (
    <div
      className="relative"
      // Safari gives a clicked button no focus but its nearest parent that
      // takes it: here, so that the click does not count as leaving.
      tabIndex={-1}
      onBlur={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget)) setOpen(false);
      }}
      onKeyDown={(event) => {
        if (event.key === "Escape" && open) close();
      }}
    >
      <Button
        ref={button}
        variant="plain"
        aria-expanded={paused ? undefined : open}
        aria-controls={open ? menuId : undefined}
        onClick={paused ? pause.resume : () => setOpen(!open)}
      >
        {paused ? "Resume blocking" : "Pause blocking"}
      </Button>
      {open && (
        <div id={menuId} role="group" aria-label="Pause for" className="menu">
          {pauses.map(({ minutes, label }) => (
            <button
              key={minutes}
              type="button"
              onClick={() => {
                close();
                pause.start(minutes);
              }}
            >
              {label}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
