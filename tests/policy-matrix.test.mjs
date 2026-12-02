import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  PROTECTED_RESOURCES,
  buildRslDescriptor,
  evaluatePolicyForPurpose,
  evaluatePolicyMatrix,
  formatContentSignalHeader,
  formatContentUsageHeader,
  getProtectedResource,
  parseContentSignalHeader,
  parseContentUsageHeader,
  parseRobotsTxt,
  renderRobotsTxt,
} from "../src/policy-matrix.ts";

describe("aipref, Content-Signal, RSL 1.0, and robots.txt Policy Engine", () => {
  it("parses and formats Content-Usage (comma and semicolon) and Content-Signal headers", () => {
    const parsedSemi = parseContentUsageHeader("train-ai=n; search=y; ai-input=y");
    assert.deepEqual(parsedSemi, { "train-ai": "n", search: "y", "ai-input": "y" });
    assert.equal(formatContentUsageHeader(parsedSemi), "train-ai=n, ai-input=y, search=y");

    const parsedSignal = parseContentSignalHeader("ai-train=no, ai-input=yes, search=yes");
    assert.deepEqual(parsedSignal, { "train-ai": "no", "ai-input": "yes", search: "yes" });
    assert.equal(
      formatContentSignalHeader(parsedSignal),
      "ai-train=no, ai-input=yes, search=yes"
    );
  });

  it("renders and parses robots.txt with RFC 9309 longest-match precedence", () => {
    const robots = renderRobotsTxt(
      PROTECTED_RESOURCES.map((r) => ({ path: r.path, policy: r.defaultPolicy })),
      "https://gate.example"
    );
    assert.match(robots, /Disallow: \/protected\/robots-disallowed/);
    assert.match(robots, /Allow: \/protected\/article/);
    assert.match(robots, /Content-Usage: \/protected\/article train-ai=n, ai-input=y, search=y/);
    assert.match(robots, /License: https:\/\/gate\.example\/rsl\.json/);

    const articleCheck = parseRobotsTxt(robots, "TestBot", "/protected/article");
    assert.equal(articleCheck.allowed, true);
    assert.equal(articleCheck.contentUsage?.["train-ai"], "n");
    assert.equal(articleCheck.contentUsage?.["ai-input"], "y");

    const disallowedCheck = parseRobotsTxt(robots, "TestBot", "/protected/robots-disallowed");
    assert.equal(disallowedCheck.allowed, false);
    assert.equal(disallowedCheck.matchedRule, "Disallow: /protected/robots-disallowed");
  });

  it("detects Content-Usage vs Content-Signal contradiction on /protected/ai-dataset", () => {
    const dataset = getProtectedResource("ai-dataset");
    assert.ok(dataset);
    const res = evaluatePolicyForPurpose({
      resourcePath: dataset.path,
      policy: dataset.defaultPolicy,
      purpose: "train-ai",
      mode: "restrictive-intersection",
    });

    assert.equal(res.httpStatus, 403);
    assert.equal(res.code, "AIPREF_DENIED");
    assert.ok(res.conflicts.some((c) => c.code === "CONTENT_USAGE_VS_CONTENT_SIGNAL"));
    assert.ok(res.conflicts.some((c) => c.code === "HEADER_VS_RSL"));
  });

  it("diverges between Restrictive Intersection and Specific-Overrides-Robots on /protected/robots-disallowed", () => {
    const archive = getProtectedResource("robots-disallowed");
    assert.ok(archive);

    const restrictive = evaluatePolicyForPurpose({
      resourcePath: archive.path,
      policy: archive.defaultPolicy,
      purpose: "ai-input",
      mode: "restrictive-intersection",
    });
    assert.equal(restrictive.httpStatus, 403);
    assert.equal(restrictive.code, "AIPREF_DENIED");
    assert.ok(restrictive.conflicts.some((c) => c.code === "ROBOTS_VS_CONTENT_USAGE"));

    const specificWins = evaluatePolicyForPurpose({
      resourcePath: archive.path,
      policy: archive.defaultPolicy,
      purpose: "ai-input",
      mode: "specific-overrides-robots",
    });
    assert.equal(specificWins.httpStatus, 200);
    assert.equal(specificWins.code, "POLICY_ALLOWED");
    assert.ok(specificWins.conflicts.some((c) => c.code === "ROBOTS_VS_CONTENT_USAGE"));
  });

  it("enforces RSL 1.0 license-aware 402 LICENSE_REQUIRED and 200 with license token", () => {
    const article = getProtectedResource("article");
    assert.ok(article);

    const unlicensed = evaluatePolicyForPurpose({
      resourcePath: article.path,
      policy: article.defaultPolicy,
      purpose: "train-ai",
      mode: "license-aware",
      hasValidLicenseToken: false,
    });
    assert.equal(unlicensed.httpStatus, 402);
    assert.equal(unlicensed.code, "LICENSE_REQUIRED");

    const licensed = evaluatePolicyForPurpose({
      resourcePath: article.path,
      policy: article.defaultPolicy,
      purpose: "train-ai",
      mode: "license-aware",
      hasValidLicenseToken: true,
    });
    assert.equal(licensed.httpStatus, 200);
    assert.equal(licensed.code, "POLICY_ALLOWED");

    const matrix = evaluatePolicyMatrix({
      resourcePath: article.path,
      policy: article.defaultPolicy,
      mode: "restrictive-intersection",
    });
    assert.equal(matrix["ai-input"].httpStatus, 200);
    assert.equal(matrix.search.httpStatus, 200);
    assert.equal(matrix["train-ai"].httpStatus, 403);
  });

  it("serializes valid RSL 1.0 JSON and XML descriptors", () => {
    const rsl = buildRslDescriptor(
      "https://gate.example",
      PROTECTED_RESOURCES.map((r) => ({
        path: r.path,
        title: r.title,
        policy: r.defaultPolicy,
      }))
    );
    assert.equal(rsl.json.rsl_version, "1.0");
    assert.equal(rsl.json.contents.length, 3);
    assert.match(rsl.xml, /<rsl xmlns="https:\/\/rslstandard\.org\/rsl" version="1\.0">/);
    assert.match(rsl.xml, /<payment type="pay-per-crawl" \/>/);
  });
});
