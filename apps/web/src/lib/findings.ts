import type {
  FindingOut,
  FindingSeverity,
  FindingStatus,
} from "@/lib/api/types";

const SEVERITY_RANK: Record<FindingSeverity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

export function sortFindings(items: FindingOut[]): FindingOut[] {
  return [...items].sort((a, b) => {
    const rankDiff = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
    if (rankDiff !== 0) return rankDiff;
    return new Date(b.created_at).getTime() - new Date(a.created_at).getTime();
  });
}

export function partitionByConfidence(items: FindingOut[]): {
  confirmed: FindingOut[];
  suspected: FindingOut[];
} {
  const sorted = sortFindings(items);
  return {
    confirmed: sorted.filter((f) => f.confidence === "confirmed"),
    suspected: sorted.filter((f) => f.confidence === "suspected"),
  };
}

const VULN_TYPE_LABELS: Record<string, string> = {
  security_misconfiguration: "Security Misconfiguration",
  exposed_secret: "Exposed Secret",
  debug_endpoint: "Debug Endpoint",
  sql_injection: "SQL Injection",
  reflected_xss: "Reflected XSS",
  bola_idor: "BOLA / IDOR",
};

export function describeVulnType(vulnType: string): string {
  return (
    VULN_TYPE_LABELS[vulnType] ??
    vulnType
      .split("_")
      .map((part) => (part ? part[0].toUpperCase() + part.slice(1) : ""))
      .join(" ")
  );
}

export type EvidenceFact = {
  label: string;
  value: string;
  monospace?: boolean;
};

function formatFactValue(raw: unknown): string {
  if (typeof raw === "boolean") return raw ? "Yes" : "No";
  if (typeof raw === "number") return String(raw);
  if (typeof raw === "string") return raw;
  if (Array.isArray(raw)) return raw.map((item) => String(item)).join(", ");
  if (raw && typeof raw === "object") {
    return Object.entries(raw)
      .map(([k, v]) => `${k}: ${String(v)}`)
      .join(", ");
  }
  return "";
}

const EVIDENCE_FIELD_LABELS: [string, string, boolean][] = [
  ["kind", "Evidence kind", true],
  ["request_url", "Sanitized request URL", true],
  ["header", "Header", true],
  ["technique", "Detection technique", false],
  ["status_code", "HTTP status", true],
  ["statuses", "Observed HTTP statuses", true],
  ["probe_statuses", "Probe HTTP statuses", true],
  ["error_signature", "Error signature", true],
  ["similarity", "Response similarity", true],
  ["markers", "Reflected markers", true],
  ["reflection_counts", "Reflection counts", true],
  ["scope", "Scope", false],
  ["affected_endpoints", "Affected endpoints count", true],
  ["observed_paths", "Sample observed paths", true],
  ["body_length", "Response size (bytes)", true],
  ["body_sha256", "Body SHA-256", true],
  ["repeatable", "Repeatable across probes", false],
  ["confirmation_requires_second_identity", "Requires second identity", false],
];

export function extractEvidenceFacts(
  evidence: FindingOut["evidence"],
): EvidenceFact[] {
  if (!evidence || typeof evidence !== "object" || Array.isArray(evidence)) {
    return [];
  }
  const facts: EvidenceFact[] = [];
  for (const [key, label, monospace] of EVIDENCE_FIELD_LABELS) {
    if (!(key in evidence)) continue;
    const formatted = formatFactValue(evidence[key]);
    if (!formatted) continue;
    facts.push({ label, value: formatted, monospace });
  }
  return facts;
}

export type LifecycleStep = {
  id: string;
  label: string;
  state: "done" | "current" | "pending" | "closed";
  detail: string;
};

export function buildFindingLifecycleSteps(
  status: FindingStatus,
): LifecycleStep[] {
  const isDismissed = status === "false_positive" || status === "wont_fix";
  if (isDismissed) {
    return [
      { id: "detected", label: "Detected", state: "done", detail: "Sanitized evidence recorded." },
      {
        id: "triaged",
        label: status === "false_positive" ? "Marked False Positive" : "Marked Won't Fix",
        state: "closed",
        detail: "Excluded from active score until reopened.",
      },
      { id: "pr", label: "PR Opened", state: "pending", detail: "Skipped while dismissed." },
      { id: "verified", label: "Verified Fixed", state: "pending", detail: "Not applicable." },
    ];
  }

  const prDone =
    status === "pr_open" ||
    status === "waiting_deploy" ||
    status === "verifying" ||
    status === "verified_fixed";
  const waitingOrVerifying = status === "waiting_deploy" || status === "verifying";
  const verifiedDone = status === "verified_fixed";

  return [
    {
      id: "detected",
      label: "Detected",
      state: status === "open" || status === "still_vulnerable" || status === "regression" ? "current" : "done",
      detail:
        status === "regression"
          ? "Regression detected after prior fix."
          : status === "still_vulnerable"
            ? "Still vulnerable on re-attack."
            : "Observed in scan episode.",
    },
    {
      id: "pr",
      label: "PR Opened",
      state:
        status === "patch_needs_review" || status === "pr_open"
          ? "current"
          : prDone
            ? "done"
            : "pending",
      detail:
        status === "pr_open"
          ? "PR ready for review on GitHub."
          : "Draft PR generated by Blue Agent once repository is linked.",
    },
    {
      id: "reverify",
      label: "Merged & Re-verifying",
      state: waitingOrVerifying ? "current" : verifiedDone ? "done" : "pending",
      detail:
        status === "verifying"
          ? "Focused re-attack running."
          : status === "waiting_deploy"
            ? "Merged — waiting for deploy."
            : "Pending merge and deploy.",
    },
    {
      id: "verified",
      label: "Verified Fixed",
      state: verifiedDone ? "current" : "pending",
      detail: verifiedDone
        ? "Confirmed fixed by re-attack."
        : "Score updates only after re-attack succeeds.",
    },
  ];
}
