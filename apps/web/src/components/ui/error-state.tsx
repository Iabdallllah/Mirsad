"use client";

import { AlertTriangle } from "lucide-react";
import { usePathname, useRouter } from "next/navigation";
import { Button, ButtonLink } from "@/components/ui/button";

type ErrorStateProps = {
  title?: string;
  message: string;
  actionHint?: string;
  requestId?: string | null;
  onRetry?: () => void;
  retryHref?: string;
};

/**
 * Standard ErrorState (design.md §7.3, §11.2):
 * what happened -> why -> what to do -> request ID -> retry.
 */
export function ErrorState({
  title = "Unable to load data",
  message,
  actionHint = "Retry the request or return to the previous page.",
  requestId,
  onRetry,
  retryHref,
}: ErrorStateProps) {
  const router = useRouter();
  const pathname = usePathname();

  return (
    <div
      role="alert"
      className="flex flex-col gap-3 rounded-lg border border-critical/40 bg-surface-1 p-6"
    >
      <div className="flex items-start gap-3">
        <AlertTriangle aria-hidden="true" className="mt-0.5 size-5 shrink-0 text-critical" />
        <div className="min-w-0 flex-1">
          <h2 className="text-base font-semibold text-text">{title}</h2>
          <p className="mt-1 text-sm text-text-muted">{message}</p>
          <p className="mt-1 text-xs text-text-muted">{actionHint}</p>
          {requestId ? (
            <p className="mt-2 font-mono text-xs text-text-muted">
              Request ID: {requestId}
            </p>
          ) : null}
        </div>
      </div>
      {onRetry ? (
        <div>
          <Button type="button" variant="secondary" onClick={onRetry}>
            Retry
          </Button>
        </div>
      ) : retryHref ? (
        <div>
          <ButtonLink
            href={retryHref}
            variant="secondary"
            onClick={(event) => {
              if (pathname === retryHref) {
                event.preventDefault();
                router.refresh();
              }
            }}
          >
            Retry
          </ButtonLink>
        </div>
      ) : null}
    </div>
  );
}
