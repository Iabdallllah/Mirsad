"use client";

import { useState } from "react";
import { Check, Copy } from "lucide-react";

type CopyFieldProps = {
  label: string;
  value: string;
  monospace?: boolean;
  testId?: string;
};

/**
 * Copyable read-only field with accessible "Copied" announcement (design.md §7.4).
 */
export function CopyField({
  label,
  value,
  monospace = true,
  testId,
}: CopyFieldProps) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  }

  return (
    <div className="flex flex-col gap-1.5">
      <span className="text-xs font-medium uppercase tracking-wide text-text-muted">
        {label}
      </span>
      <div className="flex items-stretch gap-2">
        <code
          data-testid={testId}
          tabIndex={0}
          className={`flex-1 overflow-x-auto rounded-md border border-border bg-bg px-3 py-2.5 text-xs text-text ${
            monospace ? "font-mono" : ""
          }`}
        >
          {value}
        </code>
        <button
          type="button"
          onClick={handleCopy}
          aria-label={`Copy ${label}`}
          className="inline-flex min-h-11 shrink-0 items-center gap-1.5 rounded-md border border-border-strong bg-surface-2 px-3 text-xs font-medium text-text hover:bg-surface-1"
        >
          {copied ? (
            <>
              <Check aria-hidden="true" className="size-3.5 text-success" />
              Copied
            </>
          ) : (
            <>
              <Copy aria-hidden="true" className="size-3.5" />
              Copy
            </>
          )}
        </button>
      </div>
      <span role="status" aria-live="polite" className="sr-only">
        {copied ? `${label} copied to clipboard` : ""}
      </span>
    </div>
  );
}
