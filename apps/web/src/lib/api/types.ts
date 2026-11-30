import type { components, operations } from "@mirsad/shared";

/**
 * Generated FastAPI schema aliases from @mirsad/shared (plan.md §6, §10).
 * Do not hand-duplicate API response types here.
 */
export type ApiSchemas = components["schemas"];

export type MeOut = ApiSchemas["MeOut"];
export type UserOut = ApiSchemas["UserOut"];
export type WorkspaceOut = ApiSchemas["WorkspaceOut"];
export type WorkspaceUpdateIn = ApiSchemas["WorkspaceUpdateIn"];
export type UsageOut = ApiSchemas["UsageOut"];

export type DomainOut = ApiSchemas["DomainOut"];
export type DomainListOut = ApiSchemas["DomainListOut"];
export type DomainCreateIn = ApiSchemas["DomainCreateIn"];
export type DomainUpdateIn = ApiSchemas["DomainUpdateIn"];
export type DomainRepoConnectionOut = ApiSchemas["DomainRepoConnectionOut"];
export type DomainRepoLinkIn = ApiSchemas["DomainRepoLinkIn"];
export type DomainEnvironment = DomainOut["environment"];
export type VerificationStatus = DomainOut["verification_status"];
export type VerificationMethod = NonNullable<DomainOut["verification_method"]>;

export type GitHubInstallUrlOut = ApiSchemas["GitHubInstallUrlOut"];
export type GitHubInstallationConnectIn = ApiSchemas["GitHubInstallationConnectIn"];
export type GitHubInstallationOut = ApiSchemas["GitHubInstallationOut"];
export type GitHubInstallationListOut = ApiSchemas["GitHubInstallationListOut"];
export type RepoConnectionOut = ApiSchemas["RepoConnectionOut"];
export type RepoConnectionListOut = ApiSchemas["RepoConnectionListOut"];
export type InstallationStatus = GitHubInstallationOut["status"];
export type RepoStatus = RepoConnectionOut["status"];

export type VerificationChallengeOut = ApiSchemas["VerificationChallengeOut"];
export type VerificationAttemptOut = ApiSchemas["VerificationAttemptOut"];
export type VerificationDetailOut = ApiSchemas["VerificationDetailOut"];
export type DomainVerifyIn = ApiSchemas["DomainVerifyIn"];
export type DomainVerifyOut = ApiSchemas["DomainVerifyOut"];

export type DomainConsentIn = ApiSchemas["DomainConsentIn"];
export type DomainConsentOut = ApiSchemas["DomainConsentOut"];

export type DomainAuthConfigIn = ApiSchemas["DomainAuthConfigIn"];
export type DomainAuthConfigSummaryOut = ApiSchemas["DomainAuthConfigSummaryOut"];

export type ScanCreateIn = ApiSchemas["ScanCreateIn"];
export type ScanCreateOut = ApiSchemas["ScanCreateOut"];
export type ScanRetestIn = ApiSchemas["ScanRetestIn"];
export type ScanDiffOut = ApiSchemas["ScanDiffOut"];
export type ScanDiffBaselineOut = ApiSchemas["ScanDiffBaselineOut"];
export type ScanDiffSummaryOut = ApiSchemas["ScanDiffSummaryOut"];
export type ScanDiffItemOut = ApiSchemas["ScanDiffItemOut"];
export type DiffCategory = ScanDiffItemOut["category"];
export type ScanOut = ApiSchemas["ScanOut"];
export type ScanListOut = ApiSchemas["ScanListOut"];
export type ScanQuotaOut = ApiSchemas["ScanQuotaOut"];
export type ScanEventOut = ApiSchemas["ScanEventOut"];
export type ScanEventListOut = ApiSchemas["ScanEventListOut"];
export type ScanStatus = ScanOut["status"];
export type ScanTrigger = ScanOut["trigger"];
export type ScanMode = ScanOut["mode"];
export type PolicyMode = ScanOut["policy_mode"];

export type FindingOut = ApiSchemas["FindingOut"];
export type FindingListOut = ApiSchemas["FindingListOut"];
export type FindingUpdateIn = ApiSchemas["FindingUpdateIn"];
export type FindingSeverity = FindingOut["severity"];
export type FindingConfidence = FindingOut["confidence"];
export type FindingStatus = FindingOut["status"];

export type PatchFindingSummaryOut = ApiSchemas["PatchFindingSummaryOut"];
export type PatchOut = ApiSchemas["PatchOut"];
export type PatchListOut = ApiSchemas["PatchListOut"];
export type PatchGenerateIn = ApiSchemas["PatchGenerateIn"];
export type PatchGenerateOut = ApiSchemas["PatchGenerateOut"];
export type PatchStatus = PatchOut["status"];
export type PatchGenerationStatus = PatchOut["generation_status"];

export type ListDomainScansQuery = NonNullable<
  operations["list_domain_scans_api_v1_domains__domain_id__scans_get"]["parameters"]["query"]
>;
export type ListScanEventsQuery = NonNullable<
  operations["list_scan_events_api_v1_scans__scan_id__events_get"]["parameters"]["query"]
>;
export type GetScanDiffQuery = NonNullable<
  operations["get_scan_diff_api_v1_scans__scan_id__diff_get"]["parameters"]["query"]
>;
export type ListFindingsQuery = NonNullable<
  operations["list_findings_api_v1_findings_get"]["parameters"]["query"]
>;
export type ListPatchesQuery = NonNullable<
  operations["list_patches_api_v1_patches_get"]["parameters"]["query"]
>;
