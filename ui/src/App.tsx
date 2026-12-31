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
  logOut,
  type Pause,
  pauseBlocking,
  type PauseMinutes,
  pauses,
  resumeBlocking,
  setOnUnauthorized,
} from "./api";
import { Cover } from "./Cover";
import { Devices } from "./Devices";
import { counted, formatUntil } from "./format";
import { Incidents } from "./Incidents";
import { Lists } from "./Lists";
import { Login, SetPassword } from "./Login";
import { Overview } from "./Overview";
import { Profiles } from "./Profiles";
import { Queries } from "./Queries";
import { Link, type Path, paths, usePath } from "./router";
import { Settings } from "./Settings";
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
import { askToLeave } from "./unsaved";
import { UnsavedDialog } from "./UnsavedDialog";

const pollEvery = 5_000;

const views: Record<Path, { title: string; View: ComponentType }> = {
  "/": { title: "Overview", View: Overview },
  "/queries": { title: "Queries", View: Queries },
  "/signals": { title: "Signals", View: Signals },
  "/devices": { title: "Devices", View: Devices },
  "/profiles": { title: "Profiles", View: Profiles },
  "/lists": { title: "Lists", View: Lists },
  "/statistics": { title: "Statistics", View: Statistics },
  "/incidents": { title: "Incidents", View: Incidents },
  "/settings": { title: "Settings", View: Settings },
};

export function App() {
  // The server alone says who is logged in: logging in or out and a 401 only
  // ask it again.
  const { data: auth, error, reload } = usePoll(getAuthState, pollEvery);

  useEffect(() => {
    setOnUnauthorized(reload);
    return () => setOnUnauthorized(undefined);
  }, [reload]);

  const unreachable = error && (
    <ErrorBox>Homeguard is not answering. Trying again.</ErrorBox>
  );

  if (auth?.setup && auth.loggedIn)
    return (
      <>
        <TopBar onLoggedOut={reload} />
        <main className="page">
          {unreachable}
          <View />
        </main>
        <UnsavedDialog />
      </>
    );
  return (
    <Cover waiting={!auth && !error}>
      {unreachable}
      {auth &&
        (auth.setup ? (
          <Login onDone={reload} />
        ) : (
          <SetPassword onDone={reload} />
        ))}
    </Cover>
  );
}

function View() {
  const { View } = views[usePath()];
  return <View />;
}

function TopBar({ onLoggedOut }: { onLoggedOut: () => void }) {
  const incidents = usePoll(
    async (signal) => (await getIncidents("open", signal)).total,
    pollEvery,
  );
  useIncidentsChanged(incidents.reload);
  const overview = usePoll(getOverview, pollEvery);
  useSignalsChanged(overview.reload);
  usePauseChanged(overview.reload);
  const [problem, setProblem] = useState<string>();

  async function leave() {
    try {
      await logOut();
      onLoggedOut();
    } catch (error) {
      setProblem(errorMessage(error));
    }
  }

  const pause = usePause();
  const pauseButton = useRef<HTMLButtonElement>(null);

  return (
    <>
      <header className="topbar">
        {/* The menu says which page is open, not the name as well. */}
        <Link to="/" className="wordmark" aria-current={undefined}>
          Homeguard
        </Link>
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
                  // Not the total of the open signals: that one holds the
                  // damped ones too.
                  count={overview.data?.openSignalCount}
                  variant="warn"
                  unknown={overview.error !== undefined}
                />
              )}
            </Link>
          ))}
        </nav>
        <div className="flex items-center gap-2">
          <PauseControl
            pause={pause}
            pausedProfiles={overview.data?.pausedPolicies.length ?? 0}
            button={pauseButton}
          />
          <Button
            variant="plain"
            onClick={() => askToLeave("page", () => void leave())}
          >
            Log out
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
      {problem && <ErrorBox>Logging out failed. {problem}</ErrorBox>}
    </>
  );
}

interface PauseState {
  /** undefined: not known yet; null: not paused. */
  until: string | null | undefined;
  /** The server is not answering: until may be out of date. */
  stale: boolean;
  busy: boolean;
  problem: string | undefined;
  start: (minutes: PauseMinutes) => void;
  resume: () => void;
}

/** Another browser may pause or resume as well, so the server is asked. */
function usePause(): PauseState {
  const { data, error, reload } = usePoll(getPause, pollEvery);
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
    stale: error !== undefined,
    busy: action.busy,
    problem: action.problem,
    start: (minutes) => void run(() => pauseBlocking(minutes)),
    resume: () => void run(resumeBlocking),
  };
}

/**
 * Says whether blocking is on, on every page. One button that opens the choice
 * of a pause, and resumes while blocking is paused.
 */
function PauseControl({
  pause,
  pausedProfiles,
  button,
}: {
  pause: PauseState;
  /** Those with a pause of their own. */
  pausedProfiles: number;
  /** Takes the focus when what had it goes away, so it is never disabled. */
  button: RefObject<HTMLButtonElement | null>;
}) {
  const [open, setOpen] = useState(false);
  const menuId = useId();
  if (pause.until === undefined) return null;
  const paused = pause.until !== null;
  // Paused elsewhere: the choice must not come back when that pause ends.
  if (paused && open) setOpen(false);
  const state = paused
    ? "Blocking paused"
    : pause.stale
      ? "Blocking unknown"
      : pausedProfiles > 0
        ? `${counted(pausedProfiles, "profile")} paused`
        : "Blocking on";
  const good = !paused && !pause.stale && pausedProfiles === 0;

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
        className={good ? "blocking" : "blocking warn"}
        title={paused ? "Resume blocking" : "Pause blocking"}
        aria-expanded={paused ? undefined : open}
        aria-controls={open ? menuId : undefined}
        onClick={paused ? pause.resume : () => setOpen(!open)}
      >
        <span className={good ? "dot" : "dot warn"} aria-hidden />
        {state}
        {!paused && (
          <svg viewBox="0 0 9 6" aria-hidden="true">
            <path d="M1 1l3.5 3.5L8 1" />
          </svg>
        )}
      </Button>
      {open && (
        <div
          id={menuId}
          role="group"
          aria-labelledby={`${menuId}-title`}
          className="menu"
        >
          <p id={`${menuId}-title`}>Pause blocking for</p>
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
