"use client";

import { useState } from "react";
import { Eye, EyeOff } from "lucide-react";

type MaskedSecretInputProps = {
  id: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  helperText?: string;
  disabled?: boolean;
  testId?: string;
};

/**
 * Write-only masked secret input (design.md §7.4, AGENTS.md §4):
 * toggles visibility only for what the user is currently typing and never logs
 * or pre-populates stored server secrets.
 */
export function MaskedSecretInput({
  id,
  label,
  value,
  onChange,
  placeholder,
  helperText,
  disabled,
  testId,
}: MaskedSecretInputProps) {
  const [revealed, setRevealed] = useState(false);
  const helpId = helperText ? `${id}-help` : undefined;

  return (
    <div className="flex flex-col gap-1.5">
      <label htmlFor={id} className="text-sm font-medium text-text">
        {label}
      </label>
      <div className="flex items-stretch gap-2">
        <input
          id={id}
          data-testid={testId}
          type={revealed ? "text" : "password"}
          value={value}
          onChange={(event) => onChange(event.target.value)}
          placeholder={placeholder}
          disabled={disabled}
          autoComplete="off"
          spellCheck={false}
          aria-describedby={helpId}
          className="min-h-11 flex-1 rounded-md border border-border-strong bg-bg px-3 text-sm font-mono text-text placeholder:font-sans placeholder:text-text-muted disabled:opacity-50"
        />
        <button
          type="button"
          onClick={() => setRevealed((prev) => !prev)}
          aria-label={revealed ? `Hide ${label}` : `Show ${label}`}
          aria-pressed={revealed}
          disabled={disabled}
          className="inline-flex min-h-11 shrink-0 items-center gap-1.5 rounded-md border border-border-strong bg-surface-2 px-3 text-xs font-medium text-text hover:bg-surface-1 disabled:opacity-50"
        >
          {revealed ? (
            <>
              <EyeOff aria-hidden="true" className="size-4" />
              Hide
            </>
          ) : (
            <>
              <Eye aria-hidden="true" className="size-4" />
              Show
            </>
          )}
        </button>
      </div>
      {helperText ? (
        <p id={helpId} className="text-xs text-text-muted">
          {helperText}
        </p>
      ) : null}
    </div>
  );
}
