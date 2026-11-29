import Link from "next/link";
import { Suspense } from "react";
import { OAuthButton } from "@/components/auth/oauth-button";

type SignInPageProps = {
  searchParams: Promise<{ error?: string; reason?: string }>;
};

export const metadata = { title: "Sign in" };

/**
 * Centered Card Sign-In layout (design.md §3.2, §6.1, §10):
 * - Subtle dark gradient background over --color-bg (no floating icons or neon glow)
 * - Floating wordmark brand mark anchored at the top of the card (no unapproved symbol)
 * - GitHub OAuth CTA only (no email/password fields)
 * - Accessible inline alerts for OAuth errors and expired sessions
 */
export default async function SignInPage({ searchParams }: SignInPageProps) {
  const { error, reason } = await searchParams;
  const sessionExpired = reason === "expired";

  return (
    <main
      className="relative flex min-h-dvh items-center justify-center px-6 py-16"
      style={{
        backgroundImage:
          "radial-gradient(ellipse 80% 55% at 50% 0%, color-mix(in srgb, var(--color-secondary) 22%, var(--color-bg)) 0%, var(--color-bg) 70%)",
      }}
    >
      <div className="w-full max-w-md pt-6">
        <div className="relative rounded-lg border border-border-strong bg-surface-1 px-6 pb-7 pt-10 sm:px-8">
          <div
            data-testid="signin-brand-mark"
            className="absolute left-1/2 top-0 -translate-x-1/2 -translate-y-1/2 rounded-full border border-border-strong bg-bg px-5 py-1.5"
          >
            <span className="font-display text-lg font-bold tracking-tight text-text">
              Mirsad
            </span>
          </div>

          <div className="text-center">
            <h1 className="font-display text-2xl font-bold tracking-tight text-text">
              Sign in to Mirsad
            </h1>
            <p className="mt-2 text-sm text-text-muted">
              Continuous, evidence-based application security for your team.
            </p>
          </div>

          {sessionExpired && !error ? (
            <div
              role="status"
              aria-live="polite"
              className="mt-5 rounded-md border border-warning/50 bg-warning/10 px-3.5 py-2.5 text-sm text-warning"
            >
              Your session expired. Sign in with GitHub to continue.
            </div>
          ) : null}

          {error ? (
            <div
              role="alert"
              aria-live="assertive"
              className="mt-5 rounded-md border border-critical/50 bg-critical/10 px-3.5 py-2.5 text-sm text-critical"
            >
              GitHub sign-in was cancelled or failed. Please try again.
            </div>
          ) : null}

          <div className="mt-6">
            <Suspense fallback={null}>
              <OAuthButton />
            </Suspense>
          </div>

          <p className="mt-4 text-center text-xs text-text-muted">
            Mirsad uses GitHub OAuth only. No passwords are stored.
          </p>
        </div>

        <p className="mt-6 text-center text-xs text-text-muted">
          By continuing you agree to our{" "}
          <Link className="text-accent underline underline-offset-4 hover:opacity-90" href="/terms">
            Terms
          </Link>{" "}
          and{" "}
          <Link className="text-accent underline underline-offset-4 hover:opacity-90" href="/privacy">
            Privacy Policy
          </Link>
          .
        </p>
      </div>
    </main>
  );
}
