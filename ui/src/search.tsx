import { useEffect, useEffectEvent, useState } from "react";

import { replaceQuery, useQueryParam } from "./router";

const typingPause = 300;
/** Fewer hex digits run across the octets of nearly any MAC address. */
const minMACDigits = 4;

/** Something a row can be found by. */
export interface Field {
  text: string;
  /** Found without its colons too. */
  mac?: boolean;
  /** What to say when only this was hit: the row does not show the text. */
  unseen?: string;
}

/** What of a row a search hit: undefined for no match. */
export type Found = { unseen: string[] } | undefined;

/** Without case and accents. */
const fold = (text: string) =>
  text.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();

/** The digits of a word that can be a part of a MAC address, "" for none. */
function macDigits(word: string): string {
  // Not with a colon or a dot: it may be a part of an IP address.
  if (!/^[\da-f-]+$/.test(word)) return "";
  const digits = word.replace(/-/g, "");
  return digits.length >= minMACDigits ? digits : "";
}

/** Finds the rows that have every word of the text, each in any of its fields. */
export function matcher(text: string): (fields: Field[]) => Found {
  const words = fold(text).split(/\s+/).filter(Boolean);
  return (fields) => {
    const folded = fields.map((field) => ({
      ...field,
      text: fold(field.text),
    }));
    const unseen = new Set<string>();
    for (const word of words) {
      const digits = macDigits(word);
      const hits = folded.filter(
        ({ text, mac }) =>
          text.includes(word) ||
          (mac && digits && text.replace(/:/g, "").includes(digits)),
      );
      if (hits.length === 0) return undefined;
      if (hits.every((hit) => hit.unseen)) unseen.add(hits[0]!.unseen!);
    }
    return { unseen: [...unseen] };
  };
}

/** The text of a page's search, kept in the address as q. */
export function useSearch(): [string, (text: string) => void] {
  const q = useQueryParam("q")?.trim() ?? "";
  const [text, setText] = useState(q);
  const [followed, setFollowed] = useState(q);
  if (followed !== q) {
    setFollowed(q);
    // Not while it says the same: that would take a typed space away.
    if (text.trim() !== q) setText(q);
  }

  // Not with every key: Safari refuses more than 100 changes in 30 seconds.
  const onPause = useEffectEvent(() =>
    replaceQuery({ q: text.trim() || undefined }),
  );
  useEffect(() => {
    const timer = window.setTimeout(() => onPause(), typingPause);
    return () => window.clearTimeout(timer);
  }, [text]);
  return [text, setText];
}

export function SearchField({
  label,
  className = "grow",
  value,
  onChange,
}: {
  label: string;
  className?: string;
  value: string;
  onChange: (value: string) => void;
}) {
  return (
    <input
      type="search"
      className={`field ${className}`}
      autoComplete="off"
      autoCapitalize="none"
      spellCheck={false}
      placeholder={label}
      aria-label={label}
      value={value}
      onChange={(event) => onChange(event.target.value)}
    />
  );
}
