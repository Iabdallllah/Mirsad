import { describe, expect, it } from "vitest";
import type { DomainOut } from "@/lib/api/types";
import {
  allowedPolicyModes,
  checkScanPreconditions,
  defaultPolicyMode,
  describeVerificationFailure,
  isDeepModeLocked,
  normalizeDomainPreview,
  validateDomainInput,
} from "@/lib/domains";

function makeDomain(overrides: Partial<DomainOut> = {}): DomainOut {
  return {
    id: "dom-1",
    name: "staging.example.com",
    environment: "staging",
    verification_status: "verified",
    verified_at: "2026-11-29T10:00:00Z",
    verification_method: "dns_txt",
    verification: null,
    consent_required: false,
    consent_recorded: true,
    consent_version: "2026-11-v1",
    consent_at: "2026-11-29T10:05:00Z",
    next_scan_at: null,
    auth_config: { configured: false },
    created_at: "2026-11-29T09:50:00Z",
    updated_at: "2026-11-29T10:05:00Z",
    ...overrides,
  };
}

describe("normalizeDomainPreview", () => {
  it("strips schemes, paths, trailing dots, and lowercases", () => {
    expect(normalizeDomainPreview("  HTTPS://Staging.Example.COM/login?x=1  ")).toBe(
      "staging.example.com",
    );
    expect(normalizeDomainPreview("app.example.com.")).toBe("app.example.com");
  });
});

describe("validateDomainInput", () => {
  it("accepts public FQDNs and rejects IPs, ports, and localhost", () => {
    expect(validateDomainInput("staging.example.com")).toBeNull();
    expect(validateDomainInput("https://app.example.com/health")).toBeNull();
    expect(validateDomainInput("127.0.0.1")).not.toBeNull();
    expect(validateDomainInput("localhost")).not.toBeNull();
    expect(validateDomainInput("app.example.com:8443")).not.toBeNull();
    expect(validateDomainInput("intranet")).not.toBeNull();
  });
});

describe("describeVerificationFailure", () => {
  it("returns specific guidance for every backend failure code", () => {
    expect(describeVerificationFailure("dns_txt_not_found", "app.example.com").title).toContain(
      "TXT record not found",
    );
    expect(describeVerificationFailure("file_not_found", "app.example.com").detail).toContain(
      "/.well-known/verify.txt",
    );
    expect(describeVerificationFailure("ssrf_blocked", "app.example.com").title).toContain(
      "restricted address",
    );
  });
});

describe("production Deep Mode lock and scan preconditions", () => {
  it("locks production domains to Safe Mode only", () => {
    expect(isDeepModeLocked("production")).toBe(true);
    expect(allowedPolicyModes("production")).toEqual(["safe"]);
    expect(defaultPolicyMode("production")).toBe("safe");

    expect(isDeepModeLocked("staging")).toBe(false);
    expect(allowedPolicyModes("staging")).toEqual(["safe", "deep"]);
    expect(defaultPolicyMode("staging")).toBe("deep");
  });

  it("blocks scan launch when unverified, unconsented, or quota exhausted", () => {
    expect(checkScanPreconditions(makeDomain({ verification_status: "pending" }))).toMatchObject({
      allowed: false,
      code: "unverified",
    });

    expect(checkScanPreconditions(makeDomain({ consent_recorded: false }))).toMatchObject({
      allowed: false,
      code: "consent_required",
    });

    expect(
      checkScanPreconditions(makeDomain(), {
        scans_used: 5,
        scans_per_month: 5,
        period_end: "2026-12-01T00:00:00Z",
      }),
    ).toMatchObject({
      allowed: false,
      code: "quota_exceeded",
    });

    expect(
      checkScanPreconditions(makeDomain(), {
        scans_used: 2,
        scans_per_month: 5,
        period_end: "2026-12-01T00:00:00Z",
      }),
    ).toEqual({ allowed: true, code: null, reason: null });
  });
});
