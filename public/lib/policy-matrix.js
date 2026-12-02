// @ts-check
/**
 * Deterministic Policy & Conflict Resolution Engine for:
 *  - IETF aipref (Content-Usage structured dictionary header)
 *  - Content-Signal HTTP header
 *  - RSL 1.0 (Really Simple Licensing JSON & XML descriptor)
 *  - RFC 9309 robots.txt (Allow / Disallow / Content-Usage)
 *
 * Shared between Cloudflare Worker gate (src/policy-matrix.ts) and browser inspector.
 */

export const BOT_PURPOSES = Object.freeze(["ai-input", "train-ai", "search"]);

export const PRECEDENCE_MODES = Object.freeze([
  "restrictive-intersection",
  "specific-overrides-robots",
  "license-aware",
]);

export const DEMO_VALID_RSL_TOKEN = "rsl-demo-valid";

/**
 * @typedef {"ai-input" | "train-ai" | "search"} BotPurpose
 * @typedef {"restrictive-intersection" | "specific-overrides-robots" | "license-aware"} PrecedenceMode
 * @typedef {"y" | "n" | "unset"} UsagePref
 * @typedef {"yes" | "no" | "unset"} SignalPref
 * @typedef {"permitted" | "licensed" | "prohibited" | "unset"} RslUsageRule
 * @typedef {"free" | "pay-per-crawl" | "attribution"} RslPaymentModel
 * @typedef {"allow" | "disallow"} RobotsRule
 * @typedef {{
 *   robots: RobotsRule,
 *   contentUsage: Record<BotPurpose, UsagePref>,
 *   contentSignal: Record<BotPurpose, SignalPref>,
 *   rsl: {
 *     payment: RslPaymentModel,
 *     usage: Record<BotPurpose, RslUsageRule>
 *   }
 * }} ResourcePolicy
 * @typedef {{
 *   id: "article" | "ai-dataset" | "robots-disallowed",
 *   path: string,
 *   title: string,
 *   summary: string,
 *   content: string,
 *   defaultPolicy: ResourcePolicy
 * }} ProtectedResourceDef
 */

/** @type {readonly ProtectedResourceDef[]} */
export const PROTECTED_RESOURCES = Object.freeze([
  {
    id: "article",
    path: "/protected/article",
    title: "Request-Side Web Bot Auth & Declarative AI Usage Policies",
    summary:
      "Permits authenticated RAG grounding (ai-input) and search indexing while denying unlicensed training crawls (train-ai=n).",
    content: [
      "# Request-Side Web Bot Auth & Declarative AI Usage Policies",
      "",
      "Unauthenticated User-Agent strings cannot distinguish verified crawlers from scrapers.",
      "RFC 9421 Ed25519 request signatures bind each request to a published directory JWK,",
      "while a stateful Durable Object nonce window prevents captured signature replay.",
      "After identity verification, the origin applies Content-Usage, Content-Signal, RSL 1.0,",
      "and robots.txt rules to the declared bot purpose.",
    ].join("\n"),
    defaultPolicy: {
      robots: "allow",
      contentUsage: {
        "train-ai": "n",
        "ai-input": "y",
        search: "y",
      },
      contentSignal: {
        "train-ai": "no",
        "ai-input": "yes",
        search: "yes",
      },
      rsl: {
        payment: "pay-per-crawl",
        usage: {
          "train-ai": "licensed",
          "ai-input": "permitted",
          search: "permitted",
        },
      },
    },
  },
  {
    id: "ai-dataset",
    path: "/protected/ai-dataset",
    title: "Structured Benchmark Corpus (Header Conflict & RSL 1.0 Fixture)",
    summary:
      "Ships an intentional Content-Usage (train-ai=n) vs. Content-Signal (ai-train=yes) contradiction alongside an RSL 1.0 pay-per-crawl license.",
    content: [
      "# Structured Benchmark Corpus (Synthetic Fixture)",
      "",
      "dataset_id: web-protocols-corpus-2026-q4",
      "records: 1200",
      "license_endpoint: /rsl.json",
      "note: Demonstrates header conflict diagnostics when Content-Usage and Content-Signal disagree.",
    ].join("\n"),
    defaultPolicy: {
      robots: "allow",
      contentUsage: {
        "train-ai": "n",
        "ai-input": "y",
        search: "n",
      },
      contentSignal: {
        "train-ai": "yes",
        "ai-input": "yes",
        search: "no",
      },
      rsl: {
        payment: "pay-per-crawl",
        usage: {
          "train-ai": "licensed",
          "ai-input": "permitted",
          search: "prohibited",
        },
      },
    },
  },
  {
    id: "robots-disallowed",
    path: "/protected/robots-disallowed",
    title: "Robots-Disallowed Archive vs. Authenticated RAG Override",
    summary:
      "Path is Disallow in robots.txt, while Content-Usage sets ai-input=y — isolating how Restrictive Intersection differs from Specific-Overrides-Robots.",
    content: [
      "# Robots-Disallowed Archive Fixture",
      "",
      "This route is listed under Disallow: /protected/robots-disallowed in /robots.txt,",
      "while its HTTP response header declares Content-Usage: train-ai=n, ai-input=y, search=n.",
      "Under Restrictive Intersection, robots.txt blocks ai-input with 403 AIPREF_DENIED.",
      "Under Specific-Overrides-Robots, the per-resource Content-Usage header allows authenticated ai-input.",
    ].join("\n"),
    defaultPolicy: {
      robots: "disallow",
      contentUsage: {
        "train-ai": "n",
        "ai-input": "y",
        search: "n",
      },
      contentSignal: {
        "train-ai": "no",
        "ai-input": "yes",
        search: "no",
      },
      rsl: {
        payment: "attribution",
        usage: {
          "train-ai": "prohibited",
          "ai-input": "permitted",
          search: "prohibited",
        },
      },
    },
  },
]);

/**
 * Deep clone a ResourcePolicy so edits never mutate defaults.
 * @param {ResourcePolicy} policy
 * @returns {ResourcePolicy}
 */
export function cloneResourcePolicy(policy) {
  return {
    robots: policy.robots,
    contentUsage: { ...policy.contentUsage },
    contentSignal: { ...policy.contentSignal },
    rsl: {
      payment: policy.rsl.payment,
      usage: { ...policy.rsl.usage },
    },
  };
}

/**
 * Look up a protected resource by slug id or full path.
 * @param {string} idOrPath
 * @returns {ProtectedResourceDef | null}
 */
export function getProtectedResource(idOrPath) {
  const clean = idOrPath.replace(/^\/protected\//, "").replace(/^\/+/, "");
  return PROTECTED_RESOURCES.find((r) => r.id === clean || r.path === idOrPath) ?? null;
}

/**
 * Normalize a bot purpose string, defaulting to "ai-input".
 * @param {string | null | undefined} raw
 * @returns {BotPurpose}
 */
export function normalizePurpose(raw) {
  if (raw === "train-ai" || raw === "ai-input" || raw === "search") {
    return raw;
  }
  return "ai-input";
}

/**
 * Normalize a precedence mode string, defaulting to "restrictive-intersection".
 * @param {string | null | undefined} raw
 * @returns {PrecedenceMode}
 */
export function normalizePrecedenceMode(raw) {
  if (
    raw === "restrictive-intersection" ||
    raw === "specific-overrides-robots" ||
    raw === "license-aware"
  ) {
    return raw;
  }
  return "restrictive-intersection";
}

/**
 * Sanitize an arbitrary client-provided policy override against a base ResourcePolicy.
 * @param {unknown} raw
 * @param {ResourcePolicy} fallback
 * @returns {ResourcePolicy}
 */
export function sanitizePolicyOverride(raw, fallback) {
  const next = cloneResourcePolicy(fallback);
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return next;
  }
  const obj = /** @type {Record<string, unknown>} */ (raw);
  if (obj.robots === "allow" || obj.robots === "disallow") {
    next.robots = obj.robots;
  }
  if (obj.contentUsage && typeof obj.contentUsage === "object" && !Array.isArray(obj.contentUsage)) {
    const cu = /** @type {Record<string, unknown>} */ (obj.contentUsage);
    for (const p of BOT_PURPOSES) {
      const val = cu[p];
      if (val === "y" || val === "n" || val === "unset") {
        next.contentUsage[p] = val;
      }
    }
  }
  if (obj.contentSignal && typeof obj.contentSignal === "object" && !Array.isArray(obj.contentSignal)) {
    const cs = /** @type {Record<string, unknown>} */ (obj.contentSignal);
    for (const p of BOT_PURPOSES) {
      const val = cs[p];
      if (val === "yes" || val === "no" || val === "unset") {
        next.contentSignal[p] = val;
      }
    }
  }
  if (obj.rsl && typeof obj.rsl === "object" && !Array.isArray(obj.rsl)) {
    const rsl = /** @type {Record<string, unknown>} */ (obj.rsl);
    if (rsl.payment === "free" || rsl.payment === "pay-per-crawl" || rsl.payment === "attribution") {
      next.rsl.payment = rsl.payment;
    }
    if (rsl.usage && typeof rsl.usage === "object" && !Array.isArray(rsl.usage)) {
      const usage = /** @type {Record<string, unknown>} */ (rsl.usage);
      for (const p of BOT_PURPOSES) {
        const val = usage[p];
        if (val === "permitted" || val === "licensed" || val === "prohibited" || val === "unset") {
          next.rsl.usage[p] = val;
        }
      }
    }
  }
  return next;
}

/**
 * Format IETF aipref Content-Usage structured dictionary header.
 * @param {Record<BotPurpose, UsagePref>} contentUsage
 * @returns {string}
 */
export function formatContentUsageHeader(contentUsage) {
  /** @type {string[]} */
  const parts = [];
  /** @type {BotPurpose[]} */
  const order = ["train-ai", "ai-input", "search"];
  for (const key of order) {
    const val = contentUsage[key];
    if (val === "y" || val === "n") {
      parts.push(`${key}=${val}`);
    }
  }
  return parts.join(", ");
}

/**
 * Parse IETF aipref Content-Usage header (supports RFC 8941 comma and semicolon forms).
 * @param {string | null | undefined} headerValue
 * @returns {Record<BotPurpose, UsagePref>}
 */
export function parseContentUsageHeader(headerValue) {
  /** @type {Record<BotPurpose, UsagePref>} */
  const out = { "train-ai": "unset", "ai-input": "unset", search: "unset" };
  if (typeof headerValue !== "string") return out;
  const tokens = headerValue.split(/[,;]/);
  for (const rawTok of tokens) {
    const tok = rawTok.trim();
    if (!tok) continue;
    const eq = tok.indexOf("=");
    if (eq <= 0) continue;
    const key = tok.slice(0, eq).trim().toLowerCase();
    const val = tok.slice(eq + 1).trim().toLowerCase();
    if ((key === "train-ai" || key === "ai-input" || key === "search") && (val === "y" || val === "n")) {
      out[key] = val;
    }
  }
  return out;
}

/**
 * Format Content-Signal HTTP header (uses ai-train for train-ai).
 * @param {Record<BotPurpose, SignalPref>} contentSignal
 * @returns {string}
 */
export function formatContentSignalHeader(contentSignal) {
  /** @type {string[]} */
  const parts = [];
  if (contentSignal["train-ai"] === "yes" || contentSignal["train-ai"] === "no") {
    parts.push(`ai-train=${contentSignal["train-ai"]}`);
  }
  if (contentSignal["ai-input"] === "yes" || contentSignal["ai-input"] === "no") {
    parts.push(`ai-input=${contentSignal["ai-input"]}`);
  }
  if (contentSignal.search === "yes" || contentSignal.search === "no") {
    parts.push(`search=${contentSignal.search}`);
  }
  return parts.join(", ");
}

/**
 * Parse Content-Signal HTTP header.
 * @param {string | null | undefined} headerValue
 * @returns {Record<BotPurpose, SignalPref>}
 */
export function parseContentSignalHeader(headerValue) {
  /** @type {Record<BotPurpose, SignalPref>} */
  const out = { "train-ai": "unset", "ai-input": "unset", search: "unset" };
  if (typeof headerValue !== "string") return out;
  const tokens = headerValue.split(/[,;]/);
  for (const rawTok of tokens) {
    const tok = rawTok.trim();
    if (!tok) continue;
    const eq = tok.indexOf("=");
    if (eq <= 0) continue;
    const key = tok.slice(0, eq).trim().toLowerCase();
    const val = tok.slice(eq + 1).trim().toLowerCase();
    if (val !== "yes" && val !== "no") continue;
    if (key === "ai-train" || key === "train-ai") {
      out["train-ai"] = val;
    } else if (key === "ai-input") {
      out["ai-input"] = val;
    } else if (key === "search") {
      out.search = val;
    }
  }
  return out;
}

/**
 * Render a robots.txt file reflecting resource policies.
 * @param {Array<{ path: string, policy: ResourcePolicy }>} entries
 * @param {string} [origin]
 * @returns {string}
 */
export function renderRobotsTxt(entries, origin = "") {
  const lines = [
    "# Generated by web-bot-auth-aipref-gate (RFC 9309 + IETF aipref Content-Usage + RSL 1.0)",
    "User-agent: *",
  ];
  for (const entry of entries) {
    const directive = entry.policy.robots === "disallow" ? "Disallow" : "Allow";
    lines.push(`${directive}: ${entry.path}`);
    const cu = formatContentUsageHeader(entry.policy.contentUsage);
    if (cu) {
      lines.push(`Content-Usage: ${entry.path} ${cu}`);
    }
  }
  lines.push("");
  lines.push(`License: ${origin ? `${origin}/rsl.json` : "/rsl.json"}`);
  lines.push("");
  return lines.join("\n");
}

/**
 * Parse robots.txt using RFC 9309 longest-match precedence (Allow wins ties).
 * @param {string} robotsTxt
 * @param {string} userAgent
 * @param {string} pathname
 * @returns {{
 *   allowed: boolean,
 *   matchedRule: string | null,
 *   contentUsage: Record<BotPurpose, UsagePref> | null
 * }}
 */
export function parseRobotsTxt(robotsTxt, userAgent, pathname) {
  const targetUa = userAgent.trim().toLowerCase();
  const lines = robotsTxt.split(/\r?\n/);

  /** @type {Array<{ agents: string[], rules: Array<{ type: "allow" | "disallow", pattern: string }>, usageByPath: Array<{ pattern: string, header: string }> }>} */
  const groups = [];
  /** @type {{ agents: string[], rules: Array<{ type: "allow" | "disallow", pattern: string }>, usageByPath: Array<{ pattern: string, header: string }> } | null} */
  let current = null;
  let seenRuleInGroup = false;

  for (const rawLine of lines) {
    const noComment = rawLine.replace(/#.*$/, "").trim();
    if (!noComment) continue;
    const colon = noComment.indexOf(":");
    if (colon <= 0) continue;
    const field = noComment.slice(0, colon).trim().toLowerCase();
    const value = noComment.slice(colon + 1).trim();

    if (field === "user-agent") {
      if (!current || seenRuleInGroup) {
        current = { agents: [], rules: [], usageByPath: [] };
        groups.push(current);
        seenRuleInGroup = false;
      }
      current.agents.push(value.toLowerCase());
    } else if (current) {
      seenRuleInGroup = true;
      if ((field === "allow" || field === "disallow") && value.length > 0) {
        current.rules.push({ type: field, pattern: value });
      } else if (field === "content-usage" && value.length > 0) {
        const firstSpace = value.indexOf(" ");
        if (firstSpace > 0 && value.startsWith("/")) {
          current.usageByPath.push({
            pattern: value.slice(0, firstSpace).trim(),
            header: value.slice(firstSpace + 1).trim(),
          });
        } else {
          current.usageByPath.push({ pattern: "/", header: value });
        }
      }
    }
  }

  const matchingGroups = groups.filter((g) => g.agents.includes(targetUa));
  const selectedGroups =
    matchingGroups.length > 0
      ? matchingGroups
      : groups.filter((g) => g.agents.includes("*"));

  /** @type {{ type: "allow" | "disallow", pattern: string } | null} */
  let bestRule = null;
  for (const g of selectedGroups) {
    for (const r of g.rules) {
      if (pathname.startsWith(r.pattern)) {
        if (
          !bestRule ||
          r.pattern.length > bestRule.pattern.length ||
          (r.pattern.length === bestRule.pattern.length &&
            r.type === "allow" &&
            bestRule.type === "disallow")
        ) {
          bestRule = r;
        }
      }
    }
  }

  /** @type {{ pattern: string, header: string } | null} */
  let bestUsage = null;
  for (const g of selectedGroups) {
    for (const u of g.usageByPath) {
      if (pathname.startsWith(u.pattern)) {
        if (!bestUsage || u.pattern.length >= bestUsage.pattern.length) {
          bestUsage = u;
        }
      }
    }
  }

  return {
    allowed: bestRule ? bestRule.type === "allow" : true,
    matchedRule: bestRule
      ? `${bestRule.type === "allow" ? "Allow" : "Disallow"}: ${bestRule.pattern}`
      : null,
    contentUsage: bestUsage ? parseContentUsageHeader(bestUsage.header) : null,
  };
}

/**
 * Escape text for XML attribute or element body.
 * @param {string} value
 * @returns {string}
 */
function escapeXml(value) {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/**
 * Build an RSL 1.0 JSON + XML descriptor for all protected resources.
 * @param {string} origin
 * @param {Array<{ path: string, title: string, policy: ResourcePolicy }>} entries
 * @returns {{
 *   json: {
 *     rsl_version: "1.0",
 *     publisher: string,
 *     license_server: string,
 *     auth_directory: string,
 *     contents: Array<{
 *       url: string,
 *       title: string,
 *       payment: RslPaymentModel,
 *       permits: BotPurpose[],
 *       licensed: BotPurpose[],
 *       prohibits: BotPurpose[]
 *     }>
 *   },
 *   xml: string
 * }}
 */
export function buildRslDescriptor(origin, entries) {
  const contents = entries.map((entry) => {
    /** @type {BotPurpose[]} */
    const permits = [];
    /** @type {BotPurpose[]} */
    const licensed = [];
    /** @type {BotPurpose[]} */
    const prohibits = [];
    for (const p of BOT_PURPOSES) {
      const rule = entry.policy.rsl.usage[p];
      if (rule === "permitted") permits.push(p);
      else if (rule === "licensed") licensed.push(p);
      else if (rule === "prohibited") prohibits.push(p);
    }
    return {
      url: entry.path,
      title: entry.title,
      payment: entry.policy.rsl.payment,
      permits,
      licensed,
      prohibits,
    };
  });

  const xmlLines = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<rsl xmlns="https://rslstandard.org/rsl" version="1.0">',
  ];
  for (const item of contents) {
    xmlLines.push(`  <content url="${escapeXml(item.url)}">`);
    xmlLines.push(`    <license>`);
    if (item.permits.length > 0) {
      xmlLines.push(`      <permits type="usage">${escapeXml(item.permits.join(","))}</permits>`);
    }
    if (item.licensed.length > 0) {
      xmlLines.push(
        `      <permits type="usage" payment="${escapeXml(item.payment)}">${escapeXml(item.licensed.join(","))}</permits>`
      );
    }
    if (item.prohibits.length > 0) {
      xmlLines.push(`      <prohibits type="usage">${escapeXml(item.prohibits.join(","))}</prohibits>`);
    }
    xmlLines.push(`      <payment type="${escapeXml(item.payment)}" />`);
    xmlLines.push(`    </license>`);
    xmlLines.push(`  </content>`);
  }
  xmlLines.push("</rsl>");

  return {
    json: {
      rsl_version: "1.0",
      publisher: origin,
      license_server: `${origin}/rsl.json`,
      auth_directory: `${origin}/.well-known/http-message-signatures-directory`,
      contents,
    },
    xml: xmlLines.join("\n"),
  };
}

/**
 * Normalize individual signal vote into a common 4-state enum.
 * @typedef {"allow" | "deny" | "licensed" | "unset"} NormalizedVote
 * @typedef {{
 *   code: "ROBOTS_VS_CONTENT_USAGE" | "CONTENT_USAGE_VS_CONTENT_SIGNAL" | "HEADER_VS_RSL",
 *   severity: "warning" | "error",
 *   purpose: BotPurpose,
 *   sources: [string, string],
 *   summary: string,
 *   resolution: string
 * }} PolicyConflict
 * @typedef {{
 *   decision: "ALLOW" | "DENY" | "PAYMENT_REQUIRED",
 *   httpStatus: 200 | 402 | 403,
 *   code: "POLICY_ALLOWED" | "AIPREF_DENIED" | "LICENSE_REQUIRED",
 *   mode: PrecedenceMode,
 *   purpose: BotPurpose,
 *   resourcePath: string,
 *   hasValidLicenseToken: boolean,
 *   votes: {
 *     robots: NormalizedVote,
 *     contentUsage: NormalizedVote,
 *     contentSignal: NormalizedVote,
 *     rsl: NormalizedVote
 *   },
 *   conflicts: PolicyConflict[],
 *   reason: string,
 *   headers: {
 *     contentUsage: string,
 *     contentSignal: string,
 *     rslLink: string
 *   }
 * }} PolicyEvaluationResult
 */

/**
 * Evaluate all 4 policy signals + conflicts for a single bot purpose under the chosen precedence mode.
 * @param {{
 *   resourcePath: string,
 *   policy: ResourcePolicy,
 *   purpose: BotPurpose,
 *   mode: PrecedenceMode,
 *   hasValidLicenseToken?: boolean
 * }} input
 * @returns {PolicyEvaluationResult}
 */
export function evaluatePolicyForPurpose(input) {
  const purpose = normalizePurpose(input.purpose);
  const mode = normalizePrecedenceMode(input.mode);
  const hasValidLicenseToken = Boolean(input.hasValidLicenseToken);
  const p = input.policy;

  /** @type {NormalizedVote} */
  const robotsVote = p.robots === "disallow" ? "deny" : "allow";
  /** @type {NormalizedVote} */
  const cuRaw =
    p.contentUsage[purpose] === "y"
      ? "allow"
      : p.contentUsage[purpose] === "n"
        ? "deny"
        : "unset";
  /** @type {NormalizedVote} */
  const csRaw =
    p.contentSignal[purpose] === "yes"
      ? "allow"
      : p.contentSignal[purpose] === "no"
        ? "deny"
        : "unset";
  /** @type {NormalizedVote} */
  const rslVote =
    p.rsl.usage[purpose] === "permitted"
      ? "allow"
      : p.rsl.usage[purpose] === "prohibited"
        ? "deny"
        : p.rsl.usage[purpose] === "licensed"
          ? "licensed"
          : "unset";

  const votes = {
    robots: robotsVote,
    contentUsage: cuRaw,
    contentSignal: csRaw,
    rsl: rslVote,
  };

  /** @type {PolicyConflict[]} */
  const conflicts = [];

  if (cuRaw !== "unset" && robotsVote !== cuRaw) {
    conflicts.push({
      code: "ROBOTS_VS_CONTENT_USAGE",
      severity: mode === "restrictive-intersection" ? "error" : "warning",
      purpose,
      sources: ["robots.txt", "Content-Usage"],
      summary: `robots.txt (${p.robots}) contradicts Content-Usage (${purpose}=${p.contentUsage[purpose]})`,
      resolution:
        mode === "specific-overrides-robots"
          ? "Specific-Overrides-Robots applies Content-Usage over path-level robots.txt."
          : "Restrictive rule keeps the denial active despite permissive override.",
    });
  }

  if (cuRaw !== "unset" && csRaw !== "unset" && cuRaw !== csRaw) {
    conflicts.push({
      code: "CONTENT_USAGE_VS_CONTENT_SIGNAL",
      severity: "error",
      purpose,
      sources: ["Content-Usage", "Content-Signal"],
      summary: `Content-Usage (${purpose}=${p.contentUsage[purpose]}) contradicts Content-Signal (${purpose === "train-ai" ? "ai-train" : purpose}=${p.contentSignal[purpose]})`,
      resolution: "Fail-closed intersection applies denial when HTTP headers contradict each other.",
    });
  }

  const effectiveHeader = cuRaw !== "unset" ? cuRaw : csRaw;
  if (
    effectiveHeader !== "unset" &&
    rslVote !== "unset" &&
    ((effectiveHeader === "deny" && (rslVote === "allow" || rslVote === "licensed")) ||
      (effectiveHeader === "allow" && rslVote === "deny"))
  ) {
    conflicts.push({
      code: "HEADER_VS_RSL",
      severity: mode === "license-aware" && rslVote === "licensed" ? "warning" : "error",
      purpose,
      sources: [cuRaw !== "unset" ? "Content-Usage" : "Content-Signal", "RSL 1.0"],
      summary: `HTTP preference (${effectiveHeader}) conflicts with RSL 1.0 (${p.rsl.usage[purpose]}, payment=${p.rsl.payment})`,
      resolution:
        mode === "license-aware" && rslVote === "licensed"
          ? hasValidLicenseToken
            ? "License-Aware mode accepts valid X-RSL-License-Token over unlicensed default."
            : "License-Aware mode returns HTTP 402 LICENSE_REQUIRED pointing to /rsl.json."
          : "Strict intersection denies unless all signals permit.",
    });
  }

  /** @type {"ALLOW" | "DENY" | "PAYMENT_REQUIRED"} */
  let decision = "ALLOW";
  /** @type {200 | 402 | 403} */
  let httpStatus = 200;
  /** @type {"POLICY_ALLOWED" | "AIPREF_DENIED" | "LICENSE_REQUIRED"} */
  let code = "POLICY_ALLOWED";
  let reason = `All active signals permit purpose "${purpose}".`;

  if (mode === "restrictive-intersection") {
    const deniers = [];
    if (robotsVote === "deny") deniers.push("robots.txt (Disallow)");
    if (cuRaw === "deny") deniers.push(`Content-Usage (${purpose}=n)`);
    if (csRaw === "deny") deniers.push(`Content-Signal (${purpose}=no)`);
    if (rslVote === "deny") deniers.push(`RSL 1.0 (${purpose}=prohibited)`);

    if (deniers.length > 0) {
      decision = "DENY";
      httpStatus = 403;
      code = "AIPREF_DENIED";
      reason = `Restrictive Intersection denied "${purpose}" via: ${deniers.join(", ")}.`;
    } else if (rslVote === "licensed" && !hasValidLicenseToken) {
      decision = "PAYMENT_REQUIRED";
      httpStatus = 402;
      code = "LICENSE_REQUIRED";
      reason = `RSL 1.0 requires a ${p.rsl.payment} license token (X-RSL-License-Token) for "${purpose}".`;
    }
  } else if (mode === "specific-overrides-robots") {
    /** @type {NormalizedVote} */
    let headerDecision = "unset";
    if (cuRaw !== "unset" && csRaw !== "unset") {
      headerDecision = cuRaw === "deny" || csRaw === "deny" ? "deny" : "allow";
    } else if (cuRaw !== "unset") {
      headerDecision = cuRaw;
    } else if (csRaw !== "unset") {
      headerDecision = csRaw;
    }

    if (headerDecision === "deny") {
      decision = "DENY";
      httpStatus = 403;
      code = "AIPREF_DENIED";
      reason = `Resource HTTP headers (Content-Usage / Content-Signal) denied "${purpose}".`;
    } else if (headerDecision === "unset" && robotsVote === "deny") {
      decision = "DENY";
      httpStatus = 403;
      code = "AIPREF_DENIED";
      reason = `No resource header override set; robots.txt Disallow denied "${purpose}".`;
    } else if (rslVote === "deny") {
      decision = "DENY";
      httpStatus = 403;
      code = "AIPREF_DENIED";
      reason = `RSL 1.0 explicitly prohibits "${purpose}".`;
    } else if (rslVote === "licensed" && !hasValidLicenseToken) {
      decision = "PAYMENT_REQUIRED";
      httpStatus = 402;
      code = "LICENSE_REQUIRED";
      reason = `RSL 1.0 requires a ${p.rsl.payment} license token for "${purpose}".`;
    } else if (robotsVote === "deny" && headerDecision === "allow") {
      decision = "ALLOW";
      httpStatus = 200;
      code = "POLICY_ALLOWED";
      reason = `Specific-Overrides-Robots permitted "${purpose}" via Content-Usage/Content-Signal despite robots.txt Disallow (conflict flagged).`;
    }
  } else if (mode === "license-aware") {
    if (rslVote === "licensed") {
      if (hasValidLicenseToken) {
        decision = "ALLOW";
        httpStatus = 200;
        code = "POLICY_ALLOWED";
        reason = `Valid X-RSL-License-Token satisfied RSL 1.0 (${p.rsl.payment}) for "${purpose}".`;
      } else {
        decision = "PAYMENT_REQUIRED";
        httpStatus = 402;
        code = "LICENSE_REQUIRED";
        reason = `Purpose "${purpose}" is licensed under RSL 1.0 (${p.rsl.payment}); present X-RSL-License-Token or inspect /rsl.json.`;
      }
    } else {
      const deniers = [];
      if (robotsVote === "deny") deniers.push("robots.txt (Disallow)");
      if (cuRaw === "deny") deniers.push(`Content-Usage (${purpose}=n)`);
      if (csRaw === "deny") deniers.push(`Content-Signal (${purpose}=no)`);
      if (rslVote === "deny") deniers.push(`RSL 1.0 (${purpose}=prohibited)`);
      if (deniers.length > 0) {
        decision = "DENY";
        httpStatus = 403;
        code = "AIPREF_DENIED";
        reason = `License-Aware mode found no active license for "${purpose}"; denied via ${deniers.join(", ")}.`;
      }
    }
  }

  return {
    decision,
    httpStatus,
    code,
    mode,
    purpose,
    resourcePath: input.resourcePath,
    hasValidLicenseToken,
    votes,
    conflicts,
    reason,
    headers: {
      contentUsage: formatContentUsageHeader(p.contentUsage),
      contentSignal: formatContentSignalHeader(p.contentSignal),
      rslLink: '</rsl.json>; rel="license"',
    },
  };
}

/**
 * Evaluate all 3 purposes for a resource to render the Policy Conflict Matrix.
 * @param {{
 *   resourcePath: string,
 *   policy: ResourcePolicy,
 *   mode: PrecedenceMode,
 *   hasValidLicenseToken?: boolean
 * }} input
 * @returns {Record<BotPurpose, PolicyEvaluationResult>}
 */
export function evaluatePolicyMatrix(input) {
  return {
    "ai-input": evaluatePolicyForPurpose({ ...input, purpose: "ai-input" }),
    "train-ai": evaluatePolicyForPurpose({ ...input, purpose: "train-ai" }),
    search: evaluatePolicyForPurpose({ ...input, purpose: "search" }),
  };
}
