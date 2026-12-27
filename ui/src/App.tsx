import { useEffect, useState } from "react";

import { fetchStatus, type Status } from "./api/status";
import { Lists } from "./Lists";
import { LookupForm } from "./LookupForm";

const pollEvery = 5_000;
const number = new Intl.NumberFormat("de-CH");
const percent = new Intl.NumberFormat("de-CH", {
  style: "percent",
  maximumFractionDigits: 1,
});

export function App() {
  const [status, setStatus] = useState<Status>();
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    let timer: number | undefined;
    // The next round starts after the last one ended, failed or not.
    const poll = async () => {
      try {
        setStatus(await fetchStatus(controller.signal));
        setFailed(false);
      } catch {
        if (!controller.signal.aborted) setFailed(true);
      }
      if (!controller.signal.aborted)
        timer = window.setTimeout(() => void poll(), pollEvery);
    };
    void poll();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, []);

  return (
    <main className="mx-auto grid max-w-3xl gap-10 px-5 py-10">
      <header className="flex items-baseline justify-between gap-4">
        <h1 className="text-2xl font-semibold">Homeguard</h1>
        {status && (
          <p className="text-sm text-stone-500 dark:text-stone-400">
            Version {status.version}
          </p>
        )}
      </header>
      {failed && (
        <p
          role="alert"
          className="rounded-md bg-red-100 px-4 py-3 text-red-900 dark:bg-red-950 dark:text-red-200"
        >
          Backend nicht erreichbar.
        </p>
      )}
      {status ? (
        <>
          <Counters status={status} />
          <LookupForm />
          <Lists lists={status.lists} />
        </>
      ) : (
        !failed && <p>Lädt …</p>
      )}
    </main>
  );
}

function Counters({ status }: { status: Status }) {
  const share = status.queries ? status.blocked / status.queries : 0;
  const rows = [
    ["Anfragen", number.format(status.queries)],
    [
      "Blockiert",
      `${number.format(status.blocked)} (${percent.format(share)})`,
    ],
    ["Aus dem Cache", number.format(status.cached)],
    ["Ohne Antwort", number.format(status.failed)],
  ];
  return (
    <section aria-labelledby="counters" className="grid gap-3">
      <h2 id="counters" className="font-semibold">
        Seit {new Date(status.startedAt).toLocaleString("de-CH")}
      </h2>
      <dl className="grid grid-cols-2 gap-x-6 gap-y-5 sm:grid-cols-4">
        {rows.map(([label, value]) => (
          <div key={label}>
            <dt className="text-sm text-stone-500 dark:text-stone-400">
              {label}
            </dt>
            <dd className="text-xl tabular-nums">{value}</dd>
          </div>
        ))}
      </dl>
    </section>
  );
}
