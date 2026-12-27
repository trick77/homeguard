import { type FormEvent, useState } from "react";

import { lookup, type Lookup } from "./api/status";

const sources: Record<string, string> = {
  allow: "eigene Ausnahme",
  block: "eigene Sperre",
};

export function LookupForm() {
  const [domain, setDomain] = useState("");
  const [result, setResult] = useState<Lookup>();
  const [failed, setFailed] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    try {
      setResult(await lookup(domain.trim()));
      setFailed(false);
    } catch {
      setResult(undefined);
      setFailed(true);
    }
  }

  return (
    <section aria-labelledby="lookup" className="grid gap-3">
      <h2 id="lookup" className="font-semibold">
        Domain prüfen
      </h2>
      <form
        onSubmit={(event) => void submit(event)}
        className="flex flex-wrap gap-2"
      >
        <input
          aria-label="Domain"
          value={domain}
          onChange={(event) => setDomain(event.target.value)}
          placeholder="www.example.com"
          autoCapitalize="none"
          autoCorrect="off"
          spellCheck={false}
          required
          className="min-w-0 flex-1 rounded-md border border-stone-400 px-3 py-2 dark:border-stone-600"
        />
        <button className="rounded-md bg-emerald-800 px-4 py-2 font-medium text-white hover:bg-emerald-700">
          Prüfen
        </button>
      </form>
      <div role="status" className="min-h-6 break-words">
        {failed && "Das ist keine gültige Domain, oder das Backend fehlt."}
        {result && <Verdict result={result} />}
      </div>
    </section>
  );
}

function Verdict({ result }: { result: Lookup }) {
  return (
    <>
      <strong>{result.domain}</strong> ist{" "}
      {result.blocked ? "blockiert" : "erlaubt"}.
      {result.rule &&
        ` Regel ${result.rule}, ${sources[result.source] ?? result.source}.`}
    </>
  );
}
