import { type ReactNode, useState } from "react";

import type { SameAs } from "./api";
import { formatRelative } from "./format";
import { Button } from "./ui";

/** Why two may be one device, "" for a suggestion from before that was kept. */
const reasons: Record<SameAs["why"], string> = {
  "": "",
  name: "both report the same name",
  address: "it says itself that the address is its own",
  lookups: "both look up the same rare names at the same moment",
};

/** Asks whether the device is one that was there before. */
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
  /** Says the name and leaves out the question: on the overview the heading asks it. */
  named?: boolean;
  other: string;
  sameAs: Pick<SameAs, "lastSeen" | "why">;
  /** What a merge makes of a banned or frozen one, "" for nothing. */
  held?: string;
  /** In place of the buttons. */
  instead?: ReactNode;
  busy: boolean;
  /** Both resolve to whether it went through. */
  onMerge: () => Promise<boolean>;
  onDecline: () => Promise<boolean>;
}) {
  // Until the list without it is there.
  const [answered, setAnswered] = useState(false);
  const disabled = busy || answered;
  const answer = async (send: () => Promise<boolean>) => {
    if (await send()) setAnswered(true);
  };
  return (
    <div className="mb-4 flex flex-wrap items-center gap-2 rounded-ui border border-elevated-border bg-panel px-3.5 py-2.5">
      <span className="mr-2 min-w-0 wrap-anywhere text-ink-dim">
        {named ? `${name} looks like` : "Looks like"} {other}, last seen{" "}
        {formatRelative(lastSeen)}
        {reasons[why] && `: ${reasons[why]}`}.{!named && " Same device?"}
        {held && ` If merged: ${held}`}
      </span>
      {instead ?? (
        <>
          <Button
            variant="plain"
            aria-label={`Merge ${name} into ${other}`}
            disabled={disabled}
            onClick={() => void answer(onMerge)}
          >
            Merge
          </Button>
          <Button
            variant="plain"
            aria-label={`Different device: ${name} is not ${other}`}
            disabled={disabled}
            onClick={() => void answer(onDecline)}
          >
            Different device
          </Button>
        </>
      )}
    </div>
  );
}
