import { useEffect, useId, useRef } from "react";

import { Button } from "./ui";
import { type Leaving, stay, useLeaving } from "./unsaved";

/** Asks before a page with something unsaved is left. */
export function UnsavedDialog() {
  const leaving = useLeaving();
  // Logged out meanwhile: the forms are gone, the question must not wait.
  useEffect(() => stay, []);
  return leaving && <Question {...leaving} />;
}

function Question({ names, go }: Leaving) {
  const dialog = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  useEffect(() => dialog.current!.showModal(), []);
  const close = () => {
    // Gives the focus back, which taking the element away does not.
    dialog.current!.close();
    stay();
  };
  return (
    <dialog
      ref={dialog}
      className="dialog"
      aria-labelledby={titleId}
      // Escape. Not onClose: that comes late, when Back may have asked anew
      // already, and would take that question away.
      onCancel={close}
    >
      <h2 id={titleId}>Leave without saving?</h2>
      <p className="name">Not saved yet: {names.join(", ")}.</p>
      <div className="mt-4 flex flex-wrap justify-end gap-2">
        {/* The first one: it gets the focus. */}
        <Button onClick={close}>Stay</Button>
        <Button
          variant="primary"
          onClick={() => {
            stay();
            go();
          }}
        >
          Discard changes
        </Button>
      </div>
    </dialog>
  );
}
