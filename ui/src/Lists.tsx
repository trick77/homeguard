import type { BlockList } from "./api/status";

const number = new Intl.NumberFormat("de-CH");

export function Lists({ lists }: { lists: BlockList[] }) {
  return (
    <section aria-labelledby="lists" className="grid gap-3">
      <h2 id="lists" className="font-semibold">
        Blocklisten
      </h2>
      {lists.length === 0 ? (
        <p>
          Keine Blockliste eingerichtet. Trage in{" "}
          <code>BACKEND_BLOCKLISTS</code> mindestens eine URL ein.
        </p>
      ) : (
        <ul className="divide-y divide-stone-300 dark:divide-stone-700">
          {lists.map((list, i) => (
            // By place: two URLs may differ only in the query the backend cuts.
            <li key={i} className="grid gap-1 py-3">
              <span className="break-all">{list.url}</span>
              <span className="text-sm text-stone-500 dark:text-stone-400">
                {list.updatedAt
                  ? `${number.format(list.rules)} Regeln, Stand ${new Date(list.updatedAt).toLocaleString("de-CH")}`
                  : "Noch nicht geladen"}
              </span>
              {list.error && (
                <span className="text-sm break-words text-red-800 dark:text-red-300">
                  Letzter Download fehlgeschlagen: {list.error}
                </span>
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
