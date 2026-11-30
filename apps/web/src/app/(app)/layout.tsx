import { Suspense } from "react";
import { redirect } from "next/navigation";
import { getServerApiClient } from "@/lib/api/server";
import { MobileDrawer } from "@/components/shell/mobile-drawer";
import { DomainSelector } from "@/components/shell/domain-selector";
import { SidebarContent } from "@/components/shell/sidebar-content";

export const dynamic = "force-dynamic";

/**
 * Authenticated app shell (design.md §4.2): fixed 264px sidebar >=1024px,
 * drawer below. Session comes from Supabase cookies; workspace and domain data
 * come from FastAPI /api/v1/me and /api/v1/domains.
 */
export default async function AppLayout({ children }: { children: React.ReactNode }) {
  const { api, userId, email: userEmail } = await getServerApiClient();

  if (!userId) {
    redirect("/sign-in");
  }

  let domainOptions: { id: string; name: string }[] = [];
  let scansUsed = 0;
  let scansLimit = 5;
  let displayEmail = userEmail ?? "GitHub user";

  try {
    const [me, domains] = await Promise.all([api.getMe(), api.listDomains()]);
    displayEmail = me.user.github_username
      ? `@${me.user.github_username}`
      : me.user.email ?? displayEmail;
    scansUsed = me.usage.scans_used;
    scansLimit = me.usage.scans_per_month;
    domainOptions = domains.items.map((domain) => ({
      id: domain.id,
      name: domain.name,
    }));
  } catch {
    // Graceful shell fallback so page-level error boundaries/ErrorStates can
    // display retryable request IDs without crashing the layout chrome.
  }

  return (
    <div className="min-h-dvh">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:absolute focus:left-4 focus:top-4 focus:z-50 focus:rounded-md focus:bg-surface-2 focus:px-4 focus:py-2 focus:text-text"
      >
        Skip to content
      </a>

      <aside className="fixed inset-y-0 left-0 z-30 hidden w-[264px] flex-col border-r border-border bg-bg p-6 lg:flex">
        <p className="font-display text-xl font-bold tracking-tight text-text">Mirsad</p>
        <div className="mt-6 flex-1">
          <SidebarContent
            email={displayEmail}
            domains={domainOptions}
            scansUsed={scansUsed}
            scansLimit={scansLimit}
          />
        </div>
      </aside>

      <div className="lg:pl-[264px]">
        <div className="mx-auto flex max-w-[1440px] flex-col gap-6 px-6 py-6 lg:px-8">
          <div className="flex items-center gap-3 lg:hidden">
            <MobileDrawer>
              <SidebarContent
                email={displayEmail}
                domains={domainOptions}
                scansUsed={scansUsed}
                scansLimit={scansLimit}
              />
            </MobileDrawer>
            <p className="shrink-0 font-display text-lg font-bold text-text">Mirsad</p>
            {domainOptions.length > 0 ? (
              <div className="ml-auto min-w-0 max-w-[55%]">
                <Suspense fallback={null}>
                  <DomainSelector domains={domainOptions} compact />
                </Suspense>
              </div>
            ) : null}
          </div>

          <main id="main">{children}</main>
        </div>
      </div>
    </div>
  );
}
