"use client";

import { useState } from "react";
import * as Dialog from "@radix-ui/react-dialog";
import { AlertTriangle, X } from "lucide-react";
import { Button } from "@/components/ui/button";

type ConfirmByTypingProps = {
  triggerLabel: string;
  title: string;
  description: string;
  expectedValue: string;
  confirmLabel: string;
  onConfirm: () => Promise<void>;
  errorMessage?: string | null;
  triggerTestId?: string;
};

/**
 * Destructive action modal requiring exact typed confirmation (design.md §7.3, J10).
 * Uses Radix Dialog for focus trapping, Esc close, and focus restoration.
 */
export function ConfirmByTyping({
  triggerLabel,
  title,
  description,
  expectedValue,
  confirmLabel,
  onConfirm,
  errorMessage,
  triggerTestId,
}: ConfirmByTypingProps) {
  const [open, setOpen] = useState(false);
  const [typed, setTyped] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const matches = typed.trim() === expectedValue;

  async function handleConfirm(event: React.FormEvent) {
    event.preventDefault();
    if (!matches || submitting) return;
    setSubmitting(true);
    try {
      await onConfirm();
      setOpen(false);
      setTyped("");
    } catch {
      // Caller surfaces the API error in errorMessage.
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Dialog.Root
      open={open}
      onOpenChange={(nextOpen) => {
        setOpen(nextOpen);
        if (!nextOpen) setTyped("");
      }}
    >
      <Dialog.Trigger asChild>
        <Button type="button" variant="destructive" data-testid={triggerTestId}>
          {triggerLabel}
        </Button>
      </Dialog.Trigger>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-40 bg-bg/80" />
        <Dialog.Content className="fixed left-1/2 top-1/2 z-50 w-[92vw] max-w-md -translate-x-1/2 -translate-y-1/2 rounded-lg border border-critical/50 bg-surface-1 p-6">
          <div className="flex items-start justify-between gap-4">
            <div className="flex items-center gap-2 text-critical">
              <AlertTriangle aria-hidden="true" className="size-5 shrink-0" />
              <Dialog.Title className="font-display text-lg font-semibold text-text">
                {title}
              </Dialog.Title>
            </div>
            <Dialog.Close asChild>
              <button
                type="button"
                aria-label="Close confirmation dialog"
                className="inline-flex size-9 items-center justify-center rounded-md text-text-muted hover:bg-surface-2"
              >
                <X aria-hidden="true" className="size-4" />
              </button>
            </Dialog.Close>
          </div>

          <Dialog.Description className="mt-3 text-sm text-text-muted">
            {description}
          </Dialog.Description>

          <form onSubmit={handleConfirm} className="mt-5 flex flex-col gap-4">
            <div>
              <label
                htmlFor="confirm-typing-input"
                className="text-sm font-medium text-text"
              >
                Type{" "}
                <code className="rounded bg-bg px-1.5 py-0.5 font-mono text-xs text-accent">
                  {expectedValue}
                </code>{" "}
                to confirm
              </label>
              <input
                id="confirm-typing-input"
                data-testid="confirm-typing"
                type="text"
                value={typed}
                onChange={(event) => setTyped(event.target.value)}
                autoComplete="off"
                spellCheck={false}
                className="mt-2 min-h-11 w-full rounded-md border border-border-strong bg-bg px-3 font-mono text-sm text-text"
              />
            </div>

            {errorMessage ? (
              <p role="alert" className="text-sm text-critical">
                {errorMessage}
              </p>
            ) : null}

            <div className="flex flex-wrap justify-end gap-2">
              <Dialog.Close asChild>
                <Button type="button" variant="secondary" disabled={submitting}>
                  Cancel
                </Button>
              </Dialog.Close>
              <Button
                type="submit"
                variant="destructive"
                disabled={!matches || submitting}
                aria-busy={submitting}
              >
                {submitting ? "Deleting…" : confirmLabel}
              </Button>
            </div>
          </form>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
