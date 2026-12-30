import { type ReactNode, useEffect, useState } from "react";

// Small enough to be built in: Safari fetched /icon.svg again for the card.
import icon from "../icons/icon.svg";
import cover from "./login-cover.webp";

/** Then it shows with what there is: a lost picture must not lock anyone out. */
const longestWait = 2_000;

async function loaded() {
  await Promise.allSettled([
    ...[cover, icon].map((src) => {
      const image = new Image();
      image.src = src;
      return image.decode();
    }),
    ...['500 20px "Anthropic Serif"', '15px "Anthropic Sans"'].map((font) =>
      document.fonts.load(font),
    ),
  ]);
}

/**
 * The picture before the app, with the card on it. Holds both back until picture,
 * icon and fonts are there: one after the other they flicker on every opening.
 */
export function Cover({
  waiting = false,
  children,
}: {
  /**
   * Not known yet who is logged in: the picture would flash up before the app.
   * It loads meanwhile, and the wait stays one element, or its text would go
   * and come back.
   */
  waiting?: boolean;
  children: ReactNode;
}) {
  const [ready, setReady] = useState(false);
  useEffect(() => {
    let gone = false;
    const show = () => {
      if (!gone) setReady(true);
    };
    const timer = window.setTimeout(show, longestWait);
    void loaded().then(show);
    return () => {
      gone = true;
      window.clearTimeout(timer);
    };
  }, []);
  if (waiting || !ready) return <p className="gate-wait">Loading</p>;
  return <main className="gate">{children}</main>;
}
