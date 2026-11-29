import type { ScanEventOut, ScanOut, ScanStatus } from "@/lib/api/types";

export type CoverageOutcome = "scanned" | "skipped" | "capped" | "failed";
export type DiscoveryStatus = "found" | "not_found" | "failed" | "skipped" | "fallback";

export type ParsedDiscoveryRecord = {
  kind: string;
  path: string;
  status: DiscoveryStatus;
  detail: string;
};

export type ParsedCoverageEntry = {
  method: string;
  path: string;
  source: string;
  outcome: CoverageOutcome;
  reason: string | null;
  status_code: number | null;
  tests_run: number;
  findings: number;
};

export type ParsedCoverageReceipt = {
  target: string;
  mode: string;
  environment: string;
  request_budget: number;
  requests_used: number;
  recon_request_budget: number;
  recon_requests_used: number;
  playbook_requests_used: number;
  endpoint_budget: number;
  endpoints_discovered: number;
  endpoints_scanned: number;
  endpoints_skipped: number;
  endpoints_capped: number;
  endpoints_failed: number;
  capped: boolean;
  cap_reason: string | null;
  reachable: boolean;
  discovery: ParsedDiscoveryRecord[];
  entries: ParsedCoverageEntry[];
  skipped_by_reason: Record<string, number>;
  refusals_by_reason: Record<string, number>;
  notes: string[];
};

const SKIP_REASON_LABELS: Record<string, string> = {
  safe_mode_method_blocked: "Blocked by Safe Mode (non-mutating methods only)",
  method_not_allowed: "HTTP method not allowed by target",
  destructive_path_skipped: "Skipped destructive-looking endpoint path",
  destructive_payload_refused: "Destructive payload refused by safety policy",
  static_asset: "Skipped static asset",
  out_of_scope: "Out of verified domain scope",
  duplicate: "Duplicate normalized endpoint",
  auth_required: "Authentication required (401/403)",
  not_found: "Endpoint returned 404 Not Found",
  request_error: "Network or HTTP request error",
  unsupported_content_type: "Unsupported content type",
  request_budget_exhausted: "Request budget cap reached",
  time_budget_exhausted: "Scan time limit (15 min) reached",
  max_endpoints_reached: "Maximum discovered endpoint budget reached",
  max_html_pages_reached: "Maximum HTML crawl page budget reached",
  max_js_files_reached: "Maximum JS crawl file budget reached",
  max_sitemaps_reached: "Maximum sitemap crawl limit reached",
  openapi_unavailable: "OpenAPI document not available",
  manual_input_invalid: "Manual endpoint input invalid",
  target_unreachable: "Target host unreachable",
  redirect_blocked: "Cross-domain or protocol downgrade redirect blocked",
  url_invalid: "Malformed endpoint URL",
  unstable_baseline: "Unstable baseline response",
  not_applicable: "Check not applicable to endpoint",
};

export function describeSkipReason(reason: string | null | undefined): string {
  if (!reason) return "Unspecified";
  return SKIP_REASON_LABELS[reason] ?? reason.replace(/_/g, " ");
}

function asNumber(value: unknown, fallback = 0): number {
  return typeof value === "number" && Number.isFinite(value) ? value : fallback;
}

function asString(value: unknown, fallback = ""): string {
  return typeof value === "string" ? value : fallback;
}

function asStringMap(value: unknown): Record<string, number> {
  if (!value || typeof value !== "object" || Array.isArray(value)) return {};
  const result: Record<string, number> = {};
  for (const [key, raw] of Object.entries(value)) {
    if (typeof raw === "number" && Number.isFinite(raw)) {
      result[key] = raw;
    }
  }
  return result;
}

function isCoverageOutcome(value: unknown): value is CoverageOutcome {
  return (
    value === "scanned" ||
    value === "skipped" ||
    value === "capped" ||
    value === "failed"
  );
}

function isDiscoveryStatus(value: unknown): value is DiscoveryStatus {
  return (
    value === "found" ||
    value === "not_found" ||
    value === "failed" ||
    value === "skipped" ||
    value === "fallback"
  );
}

/**
 * Safely parse ScanOut["coverage"] (jsonb produced by services/worker/mirsad_worker/coverage.py).
 */
export function parseCoverageReceipt(
  raw: Record<string, unknown> | null | undefined,
): ParsedCoverageReceipt | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;

  const rawDiscovery = Array.isArray(raw.discovery) ? raw.discovery : [];
  const discovery: ParsedDiscoveryRecord[] = rawDiscovery
    .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === "object"))
    .map((item) => ({
      kind: asString(item.kind, "unknown"),
      path: asString(item.path, "/"),
      status: isDiscoveryStatus(item.status) ? item.status : "skipped",
      detail: asString(item.detail),
    }));

  const rawEntries = Array.isArray(raw.entries) ? raw.entries : [];
  const entries: ParsedCoverageEntry[] = rawEntries
    .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === "object"))
    .map((item) => ({
      method: asString(item.method, "GET"),
      path: asString(item.path, "/"),
      source: asString(item.source, "unknown"),
      outcome: isCoverageOutcome(item.outcome) ? item.outcome : "skipped",
      reason: typeof item.reason === "string" ? item.reason : null,
      status_code: typeof item.status_code === "number" ? item.status_code : null,
      tests_run: asNumber(item.tests_run),
      findings: asNumber(item.findings),
    }));

  const rawNotes = Array.isArray(raw.notes) ? raw.notes : [];
  const notes = rawNotes.filter((item): item is string => typeof item === "string");

  return {
    target: asString(raw.target),
    mode: asString(raw.mode),
    environment: asString(raw.environment),
    request_budget: asNumber(raw.request_budget),
    requests_used: asNumber(raw.requests_used),
    recon_request_budget: asNumber(raw.recon_request_budget),
    recon_requests_used: asNumber(raw.recon_requests_used),
    playbook_requests_used: asNumber(raw.playbook_requests_used),
    endpoint_budget: asNumber(raw.endpoint_budget),
    endpoints_discovered: asNumber(raw.endpoints_discovered, entries.length),
    endpoints_scanned: asNumber(
      raw.endpoints_scanned,
      entries.filter((e) => e.outcome === "scanned").length,
    ),
    endpoints_skipped: asNumber(
      raw.endpoints_skipped,
      entries.filter((e) => e.outcome === "skipped").length,
    ),
    endpoints_capped: asNumber(
      raw.endpoints_capped,
      entries.filter((e) => e.outcome === "capped").length,
    ),
    endpoints_failed: asNumber(
      raw.endpoints_failed,
      entries.filter((e) => e.outcome === "failed").length,
    ),
    capped: Boolean(raw.capped),
    cap_reason: typeof raw.cap_reason === "string" ? raw.cap_reason : null,
    reachable: typeof raw.reachable === "boolean" ? raw.reachable : true,
    discovery,
    entries,
    skipped_by_reason: asStringMap(raw.skipped_by_reason),
    refusals_by_reason: asStringMap(raw.refusals_by_reason),
    notes,
  };
}

export function isTerminalScanStatus(status: ScanStatus): boolean {
  return (
    status === "completed" ||
    status === "partial" ||
    status === "blocked" ||
    status === "unreachable" ||
    status === "failed" ||
    status === "cancelled"
  );
}

export type PhaseStepState =
  | "pending"
  | "running"
  | "done"
  | "degraded"
  | "skipped"
  | "failed"
  | "cancelled";

export type PhaseStep = {
  id: string;
  label: string;
  state: PhaseStepState;
  detail: string;
  timestamp: string | null;
};

const PHASE_DEFINITIONS: { id: string; label: string }[] = [
  { id: "queued", label: "Queued & leased" },
  { id: "recon", label: "Recon & discovery" },
  { id: "playbooks", label: "Probing endpoints" },
  { id: "llm_triage_and_prioritization", label: "Triage & prioritization" },
  { id: "finalize", label: "Coverage & findings saved" },
];

export function buildPhaseTimeline(
  scan: Pick<ScanOut, "status" | "created_at" | "started_at" | "finished_at">,
  events: ScanEventOut[],
): PhaseStep[] {
  const byPhase = new Map<string, ScanEventOut[]>();
  for (const event of events) {
    const key = event.phase === "completed" ? "finalize" : event.phase ?? "";
    if (!key) continue;
    const list = byPhase.get(key) ?? [];
    list.push(event);
    byPhase.set(key, list);
  }

  const terminal = isTerminalScanStatus(scan.status);

  return PHASE_DEFINITIONS.map((def, index) => {
    const phaseEvents = byPhase.get(def.id) ?? [];
    const latest = phaseEvents[0]; // events API returns created_at desc

    if (latest) {
      const msgLower = latest.message.toLowerCase();
      let state: PhaseStepState = "done";
      if (msgLower.includes("degraded")) {
        state = "degraded";
      } else if (latest.level === "error" || scan.status === "failed") {
        state = index === PHASE_DEFINITIONS.length - 1 ? "failed" : "done";
      } else if (def.id === "queued" && scan.status === "queued") {
        state = "running";
      }
      return {
        id: def.id,
        label: def.label,
        state,
        detail: latest.message,
        timestamp: latest.created_at,
      };
    }

    if (scan.status === "cancelled") {
      return {
        id: def.id,
        label: def.label,
        state: def.id === "queued" ? "done" : "cancelled",
        detail: def.id === "queued" ? "Queued." : "Cancelled before reaching this phase.",
        timestamp: null,
      };
    }

    if (scan.status === "failed") {
      return {
        id: def.id,
        label: def.label,
        state: def.id === "finalize" ? "failed" : "skipped",
        detail: def.id === "finalize" ? "Scan failed before finalizing." : "Not reached.",
        timestamp: null,
      };
    }

    if (terminal) {
      return {
        id: def.id,
        label: def.label,
        state: def.id === "finalize" ? "done" : "skipped",
        detail:
          def.id === "finalize"
            ? `Finished with status ${scan.status}.`
            : "Completed or skipped in deterministic pass.",
        timestamp: scan.finished_at ?? null,
      };
    }

    if (scan.status === "queued") {
      return {
        id: def.id,
        label: def.label,
        state: def.id === "queued" ? "running" : "pending",
        detail: def.id === "queued" ? "Waiting for worker lease." : "Pending.",
        timestamp: def.id === "queued" ? scan.created_at : null,
      };
    }

    // Running without event yet for later phases
    const lastSeenIndex = PHASE_DEFINITIONS.reduce((acc, item, idx) => {
      return byPhase.has(item.id) ? idx : acc;
    }, 0);

    if (index === lastSeenIndex + 1) {
      return {
        id: def.id,
        label: def.label,
        state: "running",
        detail: "In progress…",
        timestamp: null,
      };
    }

    return {
      id: def.id,
      label: def.label,
      state: index <= lastSeenIndex ? "done" : "pending",
      detail: index <= lastSeenIndex ? "Completed." : "Pending.",
      timestamp: null,
    };
  });
}

export function formatScanDuration(
  startedAt: string | null | undefined,
  finishedAt: string | null | undefined,
): string {
  if (!startedAt) return "Not started";
  const start = new Date(startedAt).getTime();
  const end = finishedAt ? new Date(finishedAt).getTime() : Date.now();
  if (Number.isNaN(start) || Number.isNaN(end) || end < start) return "—";
  const totalSec = Math.round((end - start) / 1000);
  if (totalSec < 60) return `${totalSec}s`;
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  return `${mins}m ${secs}s`;
}
