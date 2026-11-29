import type { DomainEnvironment, DomainOut, PolicyMode, UsageOut } from "@/lib/api/types";

const HOST_LABEL_RE = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
const NUMERIC_PART_RE = /^(?:0[xX][0-9a-fA-F]+|[0-9]+)$/;
const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "metadata",
  "metadata.google.internal",
  "metadata.goog",
  "metadata.azure.internal",
  "instance-data",
  "instance-data.ec2.internal",
]);

/**
 * Preview normalization matching services/api/app/verification.py (`normalize_domain_name`).
 */
export function normalizeDomainPreview(raw: string): string {
  let candidate = raw.trim();
  if (!candidate) return "";

  if (candidate.includes("://")) {
    try {
      const parsed = new URL(candidate);
      candidate = parsed.hostname;
    } catch {
      candidate = candidate.replace(/^[a-zA-Z]+:\/\//, "").split("/")[0] ?? "";
    }
  } else {
    candidate = candidate.split("/")[0] ?? "";
  }

  candidate = candidate.split("?")[0]?.split("#")[0] ?? "";
  if (candidate.endsWith(".")) {
    candidate = candidate.slice(0, -1);
  }
  return candidate.toLowerCase();
}

export function validateDomainInput(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return "Enter a domain name such as app.example.com.";
  }
  if (/[\s\r\n]/.test(trimmed)) {
    return "Domain name cannot contain spaces.";
  }
  if (trimmed.includes("://")) {
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return "Only http or https URLs can be normalized.";
      }
      if (parsed.port) {
        return "Port numbers are not allowed; provide the hostname only.";
      }
    } catch {
      return "Enter a valid domain name or http/https URL.";
    }
  } else if (trimmed.includes(":")) {
    return "Port numbers and colons are not allowed; provide the DNS hostname.";
  }

  const host = normalizeDomainPreview(trimmed);
  if (!host) {
    return "Enter a valid DNS domain name.";
  }
  if (host.includes(":")) {
    return "IP addresses are not allowed; provide a public DNS domain.";
  }
  const labels = host.split(".");
  if (labels.every((part) => NUMERIC_PART_RE.test(part))) {
    return "IP addresses are not allowed; provide a public DNS domain.";
  }
  if (BLOCKED_HOSTNAMES.has(host) || host.endsWith(".localhost")) {
    return "Local or metadata hostnames are not allowed.";
  }
  if (labels.length < 2) {
    return "Enter a fully-qualified DNS domain (for example, staging.example.com).";
  }
  if (host.length > 253 || labels.some((label) => !HOST_LABEL_RE.test(label))) {
    return "Domain contains an invalid DNS label.";
  }
  return null;
}

export function describeVerificationFailure(
  reason: string | null | undefined,
  domainName: string,
): {
  title: string;
  detail: string;
  suggestedAction: string;
} {
  switch (reason) {
    case "dns_txt_not_found":
      return {
        title: "DNS TXT record not found",
        detail: `No TXT record was found at _mirsad-challenge.${domainName} yet.`,
        suggestedAction:
          "Confirm the TXT record name and value in your DNS provider, wait for TTL propagation, then retry or switch to file upload.",
      };
    case "dns_txt_mismatch":
      return {
        title: "DNS TXT record value mismatch",
        detail: `A TXT record exists at _mirsad-challenge.${domainName}, but it does not match your verification token.`,
        suggestedAction:
          "Replace the TXT value with the exact mirsad-verify=... token shown above and retry.",
      };
    case "dns_lookup_failed":
      return {
        title: "DNS lookup timed out or failed",
        detail: `Mirsad could not resolve TXT records for _mirsad-challenge.${domainName}.`,
        suggestedAction:
          "Retry in a few moments, or use the /.well-known/verify.txt file method instead.",
      };
    case "file_not_found":
      return {
        title: "Verification file returned HTTP 404",
        detail: `https://${domainName}/.well-known/verify.txt was not found (404).`,
        suggestedAction:
          "Upload verify.txt with the exact token to /.well-known/verify.txt and ensure it is publicly reachable over HTTPS.",
      };
    case "file_content_mismatch":
      return {
        title: "Verification file content mismatch",
        detail: `https://${domainName}/.well-known/verify.txt responded with HTTP 200, but its content did not match the expected token.`,
        suggestedAction:
          "Verify the file contains only the exact mirsad-verify=... line without extra HTML wrapping.",
      };
    case "domain_unreachable":
      return {
        title: "Domain unreachable over HTTPS",
        detail: `Mirsad could not establish an HTTPS (port 443) connection to ${domainName}.`,
        suggestedAction:
          "Check TLS and public DNS reachability, or verify ownership with the DNS TXT method.",
      };
    case "ssrf_blocked":
      return {
        title: "Verification host resolved to a restricted address",
        detail: `${domainName} resolved to a private, loopback, or reserved IP address.`,
        suggestedAction:
          "Point the domain to a public IP address or use DNS TXT verification for a non-public staging host.",
      };
    case "redirect_blocked":
      return {
        title: "Verification redirect blocked",
        detail: `https://${domainName}/.well-known/verify.txt redirected across domains or downgraded to HTTP.`,
        suggestedAction:
          "Serve /.well-known/verify.txt directly over HTTPS on the exact verified domain.",
      };
    default:
      return {
        title: "Verification check did not succeed",
        detail: `Ownership of ${domainName} could not be confirmed yet.`,
        suggestedAction:
          "Verify the record or file matches the challenge above, then retry or try the alternative method.",
      };
  }
}

/**
 * Policy mode safety rules (AGENTS.md §6, plan.md §11.2):
 * Production targets are permanently locked to Safe Mode.
 */
export function allowedPolicyModes(environment: DomainEnvironment): PolicyMode[] {
  return environment === "production" ? ["safe"] : ["safe", "deep"];
}

export function defaultPolicyMode(environment: DomainEnvironment): PolicyMode {
  return environment === "production" ? "safe" : "deep";
}

export function isDeepModeLocked(environment: DomainEnvironment): boolean {
  return environment === "production";
}

export type ScanGateCheck = {
  allowed: boolean;
  code: "unverified" | "consent_required" | "quota_exceeded" | null;
  reason: string | null;
};

export function checkScanPreconditions(
  domain: DomainOut,
  usage?: Pick<UsageOut, "scans_used" | "scans_per_month" | "period_end"> | null,
): ScanGateCheck {
  if (domain.verification_status !== "verified") {
    return {
      allowed: false,
      code: "unverified",
      reason: "Verify domain ownership before running any scan.",
    };
  }
  if (!domain.consent_recorded) {
    return {
      allowed: false,
      code: "consent_required",
      reason: "Record Rules of Engagement consent before running any scan.",
    };
  }
  if (usage && usage.scans_used >= usage.scans_per_month) {
    return {
      allowed: false,
      code: "quota_exceeded",
      reason: `Monthly workspace quota (${usage.scans_used}/${usage.scans_per_month}) reached. Resets on ${formatLocalTimestamp(usage.period_end)}.`,
    };
  }
  return { allowed: true, code: null, reason: null };
}

export function formatLocalTimestamp(iso: string | null | undefined): string {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleString(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  });
}

export function formatUtcTimestamp(iso: string | null | undefined): string {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " UTC");
}
