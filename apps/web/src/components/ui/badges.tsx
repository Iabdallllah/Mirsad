import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Circle,
  Clock,
  Diamond,
  FileCheck2,
  FileWarning,
  FlaskConical,
  GitMerge,
  GitPullRequest,
  Info,
  Loader2,
  OctagonAlert,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  WifiOff,
  XCircle,
} from "lucide-react";
import type {
  DomainEnvironment,
  FindingConfidence,
  FindingSeverity,
  FindingStatus,
  InstallationStatus,
  PatchGenerationStatus,
  PatchStatus,
  PolicyMode,
  RepoStatus,
  ScanStatus,
  VerificationStatus,
} from "@/lib/api/types";

const BADGE_BASE =
  "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium whitespace-nowrap";

export function EnvironmentBadge({ environment }: { environment: DomainEnvironment }) {
  if (environment === "staging") {
    return (
      <span className={`${BADGE_BASE} border-accent/40 bg-accent/10 text-accent`}>
        <FlaskConical aria-hidden="true" className="size-3.5" />
        Staging
      </span>
    );
  }
  return (
    <span className={`${BADGE_BASE} border-info/40 bg-info/10 text-info`}>
      <ShieldCheck aria-hidden="true" className="size-3.5" />
      Production
    </span>
  );
}

export function PolicyModeBadge({ policyMode }: { policyMode: PolicyMode }) {
  if (policyMode === "deep") {
    return (
      <span className={`${BADGE_BASE} border-accent/40 bg-accent/10 text-accent`}>
        <FlaskConical aria-hidden="true" className="size-3.5" />
        Deep Mode
      </span>
    );
  }
  return (
    <span className={`${BADGE_BASE} border-info/40 bg-info/10 text-info`}>
      <ShieldCheck aria-hidden="true" className="size-3.5" />
      Safe Mode
    </span>
  );
}

export function VerificationBadge({ status }: { status: VerificationStatus }) {
  if (status === "verified") {
    return (
      <span className={`${BADGE_BASE} border-success/40 bg-success/10 text-success`}>
        <CheckCircle2 aria-hidden="true" className="size-3.5" />
        Verified
      </span>
    );
  }
  if (status === "failed") {
    return (
      <span className={`${BADGE_BASE} border-critical/40 bg-critical/10 text-critical`}>
        <AlertTriangle aria-hidden="true" className="size-3.5" />
        Verification failed
      </span>
    );
  }
  return (
    <span className={`${BADGE_BASE} border-warning/40 bg-warning/10 text-warning`}>
      <Clock aria-hidden="true" className="size-3.5" />
      Pending verification
    </span>
  );
}

export function ConsentBadge({ recorded }: { recorded: boolean }) {
  if (recorded) {
    return (
      <span className={`${BADGE_BASE} border-success/40 bg-success/10 text-success`}>
        <FileCheck2 aria-hidden="true" className="size-3.5" />
        Consent recorded
      </span>
    );
  }
  return (
    <span className={`${BADGE_BASE} border-warning/40 bg-warning/10 text-warning`}>
      <FileWarning aria-hidden="true" className="size-3.5" />
      Consent required
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: FindingSeverity }) {
  switch (severity) {
    case "critical":
      return (
        <span className={`${BADGE_BASE} border-critical/45 bg-critical/15 text-critical`}>
          <OctagonAlert aria-hidden="true" className="size-3.5" />
          Critical
        </span>
      );
    case "high":
      return (
        <span className={`${BADGE_BASE} border-high/45 bg-high/15 text-high`}>
          <AlertTriangle aria-hidden="true" className="size-3.5" />
          High
        </span>
      );
    case "medium":
      return (
        <span className={`${BADGE_BASE} border-medium/45 bg-medium/15 text-medium`}>
          <Diamond aria-hidden="true" className="size-3.5" />
          Medium
        </span>
      );
    case "low":
      return (
        <span className={`${BADGE_BASE} border-low/45 bg-low/15 text-low`}>
          <Circle aria-hidden="true" className="size-3.5" />
          Low
        </span>
      );
  }
}

export function ConfidenceBadge({ confidence }: { confidence: FindingConfidence }) {
  if (confidence === "confirmed") {
    return (
      <span
        data-testid="confidence-confirmed"
        className={`${BADGE_BASE} border-success/45 bg-success/10 text-success`}
      >
        <ShieldCheck aria-hidden="true" className="size-3.5" />
        Confirmed
      </span>
    );
  }
  return (
    <span
      data-testid="confidence-suspected"
      className={`${BADGE_BASE} border-info/45 bg-info/10 text-info`}
    >
      <Info aria-hidden="true" className="size-3.5" />
      Suspected · Informational
    </span>
  );
}

const SCAN_STATUS_MAP: Record<
  ScanStatus,
  { label: string; style: string; Icon: typeof Clock; spin?: boolean }
> = {
  queued: {
    label: "Queued",
    style: "border-info/40 bg-info/10 text-info",
    Icon: Clock,
  },
  running: {
    label: "Running",
    style: "border-accent/45 bg-accent/10 text-accent",
    Icon: Loader2,
    spin: true,
  },
  completed: {
    label: "Completed",
    style: "border-success/40 bg-success/10 text-success",
    Icon: CheckCircle2,
  },
  partial: {
    label: "Partial coverage",
    style: "border-warning/45 bg-warning/10 text-warning",
    Icon: AlertTriangle,
  },
  blocked: {
    label: "Blocked by WAF",
    style: "border-warning/45 bg-warning/10 text-warning",
    Icon: ShieldAlert,
  },
  unreachable: {
    label: "Target unreachable",
    style: "border-critical/45 bg-critical/10 text-critical",
    Icon: WifiOff,
  },
  failed: {
    label: "Failed",
    style: "border-critical/45 bg-critical/10 text-critical",
    Icon: XCircle,
  },
  cancelled: {
    label: "Cancelled",
    style: "border-border-strong bg-surface-2 text-text-muted",
    Icon: Ban,
  },
};

export function ScanStatusPill({
  status,
  testId,
}: {
  status: ScanStatus;
  testId?: string;
}) {
  const meta = SCAN_STATUS_MAP[status];
  const Icon = meta.Icon;
  return (
    <span data-testid={testId} className={`${BADGE_BASE} ${meta.style}`}>
      <Icon
        aria-hidden="true"
        className={`size-3.5 ${meta.spin ? "animate-spin" : ""}`}
      />
      {meta.label}
    </span>
  );
}

const FINDING_STATUS_MAP: Record<
  FindingStatus,
  { label: string; style: string; Icon: typeof Circle }
> = {
  open: {
    label: "Open",
    style: "border-critical/40 bg-critical/10 text-critical",
    Icon: ShieldAlert,
  },
  patch_needs_review: {
    label: "Patch needs review",
    style: "border-warning/40 bg-warning/10 text-warning",
    Icon: AlertTriangle,
  },
  pr_open: {
    label: "PR ready for review",
    style: "border-info/40 bg-info/10 text-info",
    Icon: Info,
  },
  waiting_deploy: {
    label: "Merged — waiting for deploy",
    style: "border-info/40 bg-info/10 text-info",
    Icon: Clock,
  },
  verifying: {
    label: "Re-verifying",
    style: "border-accent/40 bg-accent/10 text-accent",
    Icon: Loader2,
  },
  verified_fixed: {
    label: "Verified fixed",
    style: "border-success/40 bg-success/10 text-success",
    Icon: CheckCircle2,
  },
  still_vulnerable: {
    label: "Still vulnerable",
    style: "border-critical/40 bg-critical/10 text-critical",
    Icon: AlertTriangle,
  },
  false_positive: {
    label: "False positive",
    style: "border-border-strong bg-surface-2 text-text-muted",
    Icon: Ban,
  },
  wont_fix: {
    label: "Won't fix",
    style: "border-border-strong bg-surface-2 text-text-muted",
    Icon: Ban,
  },
  regression: {
    label: "Regression",
    style: "border-critical/40 bg-critical/10 text-critical",
    Icon: AlertTriangle,
  },
};

export function FindingStatusPill({ status }: { status: FindingStatus }) {
  const meta = FINDING_STATUS_MAP[status];
  const Icon = meta.Icon;
  return (
    <span className={`${BADGE_BASE} ${meta.style}`}>
      <Icon aria-hidden="true" className="size-3.5" />
      {meta.label}
    </span>
  );
}

export function InstallationStatusBadge({ status }: { status: InstallationStatus }) {
  if (status === "connected") {
    return (
      <span className={`${BADGE_BASE} border-success/40 bg-success/10 text-success`}>
        <CheckCircle2 aria-hidden="true" className="size-3.5" />
        Connected
      </span>
    );
  }
  if (status === "suspended") {
    return (
      <span className={`${BADGE_BASE} border-warning/40 bg-warning/10 text-warning`}>
        <AlertTriangle aria-hidden="true" className="size-3.5" />
        Suspended
      </span>
    );
  }
  return (
    <span className={`${BADGE_BASE} border-border-strong bg-surface-2 text-text-muted`}>
      <Ban aria-hidden="true" className="size-3.5" />
      Disconnected
    </span>
  );
}

export function RepoConnectionBadge({ status }: { status: RepoStatus }) {
  if (status === "connected") {
    return (
      <span className={`${BADGE_BASE} border-success/40 bg-success/10 text-success`}>
        <CheckCircle2 aria-hidden="true" className="size-3.5" />
        Connected
      </span>
    );
  }
  return (
    <span className={`${BADGE_BASE} border-border-strong bg-surface-2 text-text-muted`}>
      <Ban aria-hidden="true" className="size-3.5" />
      Disconnected
    </span>
  );
}

const PATCH_STATUS_MAP: Record<
  PatchStatus,
  { label: string; style: string; Icon: typeof GitPullRequest }
> = {
  draft: {
    label: "Preparing patch",
    style: "border-border-strong bg-surface-2 text-text-muted",
    Icon: Clock,
  },
  pr_open: {
    label: "PR open",
    style: "border-info/40 bg-info/10 text-info",
    Icon: GitPullRequest,
  },
  ci_failed: {
    label: "CI failed",
    style: "border-critical/40 bg-critical/10 text-critical",
    Icon: XCircle,
  },
  changes_requested: {
    label: "Changes requested",
    style: "border-warning/40 bg-warning/10 text-warning",
    Icon: AlertTriangle,
  },
  merged: {
    label: "Merged",
    style: "border-success/40 bg-success/10 text-success",
    Icon: GitMerge,
  },
  closed: {
    label: "Closed",
    style: "border-border-strong bg-surface-2 text-text-muted",
    Icon: Ban,
  },
  needs_rebase: {
    label: "Needs rebase",
    style: "border-warning/40 bg-warning/10 text-warning",
    Icon: RefreshCw,
  },
  regenerate_requested: {
    label: "Regenerated",
    style: "border-border-strong bg-surface-2 text-text-muted",
    Icon: RefreshCw,
  },
};

export function PatchStatusBadge({
  status,
  generationStatus,
  isDraft,
}: {
  status: PatchStatus;
  generationStatus?: PatchGenerationStatus;
  isDraft?: boolean;
}) {
  if (generationStatus === "queued") {
    return (
      <span
        data-testid="pr-status"
        className={`${BADGE_BASE} border-info/40 bg-info/10 text-info`}
      >
        <Clock aria-hidden="true" className="size-3.5" />
        Queued for Blue Agent
      </span>
    );
  }
  if (generationStatus === "running") {
    return (
      <span
        data-testid="pr-status"
        className={`${BADGE_BASE} border-accent/40 bg-accent/10 text-accent`}
      >
        <Loader2 aria-hidden="true" className="size-3.5 animate-spin" />
        Generating patch
      </span>
    );
  }
  if (generationStatus === "failed") {
    return (
      <span
        data-testid="pr-status"
        className={`${BADGE_BASE} border-critical/40 bg-critical/10 text-critical`}
      >
        <XCircle aria-hidden="true" className="size-3.5" />
        Generation failed
      </span>
    );
  }
  const meta = PATCH_STATUS_MAP[status];
  const Icon = meta.Icon;
  const suffix = status === "pr_open" && isDraft ? " · Draft PR" : "";
  return (
    <span data-testid="pr-status" className={`${BADGE_BASE} ${meta.style}`}>
      <Icon aria-hidden="true" className="size-3.5" />
      {meta.label}
      {suffix}
    </span>
  );
}
