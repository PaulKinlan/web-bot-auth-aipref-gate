export type BotPurpose = "ai-input" | "train-ai" | "search";
export type PrecedenceMode =
  | "restrictive-intersection"
  | "specific-overrides-robots"
  | "license-aware";
export type UsagePref = "y" | "n" | "unset";
export type SignalPref = "yes" | "no" | "unset";
export type RslUsageRule = "permitted" | "licensed" | "prohibited" | "unset";
export type RslPaymentModel = "free" | "pay-per-crawl" | "attribution";
export type RobotsRule = "allow" | "disallow";
export type NormalizedVote = "allow" | "deny" | "licensed" | "unset";

export interface ResourcePolicy {
  robots: RobotsRule;
  contentUsage: Record<BotPurpose, UsagePref>;
  contentSignal: Record<BotPurpose, SignalPref>;
  rsl: {
    payment: RslPaymentModel;
    usage: Record<BotPurpose, RslUsageRule>;
  };
}

export interface ProtectedResourceDef {
  id: "article" | "ai-dataset" | "robots-disallowed";
  path: string;
  title: string;
  summary: string;
  content: string;
  defaultPolicy: ResourcePolicy;
}

export interface PolicyConflict {
  code:
    | "ROBOTS_VS_CONTENT_USAGE"
    | "CONTENT_USAGE_VS_CONTENT_SIGNAL"
    | "HEADER_VS_RSL";
  severity: "warning" | "error";
  purpose: BotPurpose;
  sources: [string, string];
  summary: string;
  resolution: string;
}

export interface PolicyEvaluationResult {
  decision: "ALLOW" | "DENY" | "PAYMENT_REQUIRED";
  httpStatus: 200 | 402 | 403;
  code: "POLICY_ALLOWED" | "AIPREF_DENIED" | "LICENSE_REQUIRED";
  mode: PrecedenceMode;
  purpose: BotPurpose;
  resourcePath: string;
  hasValidLicenseToken: boolean;
  votes: {
    robots: NormalizedVote;
    contentUsage: NormalizedVote;
    contentSignal: NormalizedVote;
    rsl: NormalizedVote;
  };
  conflicts: PolicyConflict[];
  reason: string;
  headers: {
    contentUsage: string;
    contentSignal: string;
    rslLink: string;
  };
}

export declare const BOT_PURPOSES: readonly BotPurpose[];
export declare const PRECEDENCE_MODES: readonly PrecedenceMode[];
export declare const DEMO_VALID_RSL_TOKEN: "rsl-demo-valid";
export declare const PROTECTED_RESOURCES: readonly ProtectedResourceDef[];

export declare function cloneResourcePolicy(policy: ResourcePolicy): ResourcePolicy;
export declare function getProtectedResource(
  idOrPath: string
): ProtectedResourceDef | null;
export declare function normalizePurpose(
  raw: string | null | undefined
): BotPurpose;
export declare function normalizePrecedenceMode(
  raw: string | null | undefined
): PrecedenceMode;
export declare function sanitizePolicyOverride(
  raw: unknown,
  fallback: ResourcePolicy
): ResourcePolicy;
export declare function formatContentUsageHeader(
  contentUsage: Record<BotPurpose, UsagePref>
): string;
export declare function parseContentUsageHeader(
  headerValue: string | null | undefined
): Record<BotPurpose, UsagePref>;
export declare function formatContentSignalHeader(
  contentSignal: Record<BotPurpose, SignalPref>
): string;
export declare function parseContentSignalHeader(
  headerValue: string | null | undefined
): Record<BotPurpose, SignalPref>;
export declare function renderRobotsTxt(
  entries: Array<{ path: string; policy: ResourcePolicy }>,
  origin?: string
): string;
export declare function parseRobotsTxt(
  robotsTxt: string,
  userAgent: string,
  pathname: string
): {
  allowed: boolean;
  matchedRule: string | null;
  contentUsage: Record<BotPurpose, UsagePref> | null;
};
export declare function buildRslDescriptor(
  origin: string,
  entries: Array<{ path: string; title: string; policy: ResourcePolicy }>
): {
  json: {
    rsl_version: "1.0";
    publisher: string;
    license_server: string;
    auth_directory: string;
    contents: Array<{
      url: string;
      title: string;
      payment: RslPaymentModel;
      permits: BotPurpose[];
      licensed: BotPurpose[];
      prohibits: BotPurpose[];
    }>;
  };
  xml: string;
};
export declare function evaluatePolicyForPurpose(input: {
  resourcePath: string;
  policy: ResourcePolicy;
  purpose: BotPurpose;
  mode: PrecedenceMode;
  hasValidLicenseToken?: boolean;
}): PolicyEvaluationResult;
export declare function evaluatePolicyMatrix(input: {
  resourcePath: string;
  policy: ResourcePolicy;
  mode: PrecedenceMode;
  hasValidLicenseToken?: boolean;
}): Record<BotPurpose, PolicyEvaluationResult>;
