import { type ReactNode, useState } from "react";

import type { SameAs } from "./api";
import { formatRelative } from "./format";
import { Button } from "./ui";

/** Why two may be one device and when to merge them. "" is a suggestion from before the reason was kept. */
const reasons = (
  other: string,
): Record<SameAs["why"], { because: string; merge: string }> => ({
  "": { because: "", merge: "Merge them if they are the same device." },
  name: {
    because: "Both report the same name.",
    merge: "Merge them unless you own two of these.",
  },
  address: {
    because: `${other} says it also uses an address of this device.`,
    merge: "Merge them unless you know this to be another device.",
  },
  lookups: {
    because: "Both look up the same rare names at the same moment.",
    // Two of one model do so by chance now and then.
    merge: "Merge them unless you own two of the same model.",
  },
});

/** Says that the device probably is one that was there before, why, and what to do about it. */
export function SameDevice({
  name,
  named = false,
  other,
  sameAs: { lastSeen, why },
  held = "",
  instead,
  busy,
  onMerge,
  onDecline,
}: {
  name: string;
  /** Says the name: on the overview nothing else does. */
  named?: boolean;
  other: string;
  sameAs: Pick<SameAs, "lastSeen" | "why">;
  /** What a merge makes of a banned, frozen or muted one, "" for nothing. */
  held?: string;
  /** In place of the buttons and of when to merge. */
  instead?: ReactNode;
  busy: boolean;
  /** Both resolve to whether it went through. */
  onMerge: () => Promise<boolean>;
  onDecline: () => Promise<boolean>;
}) {
  // Until the list without it is there.
  const [answered, setAnswered] = useState(false);
  const disabled = busy || answered;
  const { because, merge } = reasons(other)[why];
  const answer = async (send: () => Promise<boolean>) => {
    if (await send()) setAnswered(true);
  };
  return (
    <div className="mb-4 rounded-ui border border-elevated-border bg-panel px-3.5 py-2.5 wrap-anywhere text-ink-dim">
      <p>
        <strong className="text-ink">
          {named ? name : "This"} is probably {other}
        </strong>{" "}
        (last seen {formatRelative(lastSeen)}).
      </p>
      {instead ? (
        <p className="mt-1">
          {because} {instead}
        </p>
      ) : (
        <>
          <p className="mt-1">
            {[
              because,
              merge,
              `${other}'s profile then counts for both.`,
              held,
              "This cannot be undone.",
            ]
              .filter(Boolean)
              .join(" ")}
          </p>
          <div className="mt-2.5 flex flex-wrap gap-2">
            <Button
              variant="plain"
              aria-label={`Yes, merge ${name} into ${other}`}
              disabled={disabled}
              onClick={() => void answer(onMerge)}
            >
              Yes, merge
            </Button>
            <Button
              variant="plain"
              aria-label={`No, different device: ${name} is not ${other}`}
              disabled={disabled}
              onClick={() => void answer(onDecline)}
            >
              No, different device
            </Button>
          </div>
        </>
      )}
    </div>
  );
}
