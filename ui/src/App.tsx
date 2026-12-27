import { type ComponentType, useEffect, useState } from "react";

import {
  errorMessage,
  getAuthState,
  getIncidents,
  getOverview,
  setOnUnauthorized,
  signOut,
} from "./api";
import { Devices } from "./Devices";
import { Incidents } from "./Incidents";
import { Lists } from "./Lists";
import { Overview } from "./Overview";
import { Queries } from "./Queries";
import { Link, type Path, paths, usePath } from "./router";
import { Settings } from "./Settings";
import { SetPassword, SignIn } from "./SignIn";
import { Signals } from "./Signals";
import {
  Button,
  ErrorBox,
  OpenBadge,
  useIncidentsChanged,
  usePoll,
  useSignalsChanged,
} from "./ui";

const pollEvery = 5_000;

const views: Record<Path, { title: string; View: ComponentType }> = {
  "/": { title: "Overview", View: Overview },
  "/incidents": { title: "Incidents", View: Incidents },
  "/signals": { title: "Signals", View: Signals },
  "/queries": { title: "Queries", View: Queries },
  "/devices": { title: "Devices", View: Devices },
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

  return (
    <>
      <header className="topbar">
        <div className="wordmark">Homeguard</div>
        <nav aria-label="Main menu">
          {paths.map((path) => (
            <Link key={path} to={path}>
              {views[path].title}{" "}
              {path === "/incidents" && <OpenBadge count={incidents.data} />}
              {path === "/signals" && (
                <OpenBadge count={signals.data} variant="warn" />
              )}
            </Link>
          ))}
        </nav>
        <Button variant="plain" onClick={() => void leave()}>
          Sign out
        </Button>
      </header>
      {problem && <ErrorBox>Signing out failed. {problem}</ErrorBox>}
    </>
  );
}
