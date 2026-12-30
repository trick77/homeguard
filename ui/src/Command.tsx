import { useEffect, useRef, useState } from "react";

import { Button } from "./ui";

/** A command with a button that copies it. */
export function Command({ text }: { text: string }) {
  const code = useRef<HTMLElement>(null);
  const [copied, setCopied] = useState<boolean>();
  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopied(undefined), 2_000);
    return () => clearTimeout(timer);
  }, [copied]);

  // Browsers hide navigator.clipboard from a page over plain http, which is how
  // Homeguard is usually opened. What is selected can be copied there too, and
  // stays selected for the keyboard when that is refused.
  const copy = () => {
    getSelection()?.selectAllChildren(code.current!);
    setCopied(document.execCommand("copy"));
  };

  return (
    <>
      <div className="mt-2 flex items-start gap-2 rounded-ui border border-border bg-bg p-2 pl-3">
        <code
          ref={code}
          className="name min-w-0 grow py-1 font-mono text-[13px] select-all"
        >
          {text}
        </code>
        <Button
          variant="plain"
          className="flex-none px-1.5 py-1.5"
          aria-label="Copy command"
          title="Copy command"
          onClick={copy}
        >
          <svg
            viewBox="0 0 16 16"
            className="size-4 fill-none stroke-current stroke-[1.5]"
            aria-hidden="true"
          >
            {copied ? (
              <path d="M3 8.5l3.5 3.5L13 4.5" />
            ) : (
              <>
                <rect x="5.5" y="5.5" width="8" height="8" rx="1.5" />
                <path d="M10.5 5.5V4A1.5 1.5 0 0 0 9 2.5H4A1.5 1.5 0 0 0 2.5 4v5A1.5 1.5 0 0 0 4 10.5h1.5" />
              </>
            )}
          </svg>
        </Button>
      </div>
      <p
        role="status"
        className={copied === false ? "mt-2 text-[13px]" : "sr-only"}
      >
        {copied && "Copied."}
        {copied === false &&
          "The browser did not copy it. It is selected: copy it with the keyboard."}
      </p>
    </>
  );
}
