import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..");

function listSourceFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === "node_modules" || entry.name === ".git" || entry.name === ".wrangler") {
      continue;
    }
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...listSourceFiles(full));
    } else if (/\.(html|js|ts|css|md)$/.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

describe("Repository Hygiene & Security Invariants", () => {
  it("contains zero unsafe DOM sinks, eval, inline scripts, or inline event handlers", () => {
    const codeFiles = listSourceFiles(path.join(ROOT, "public")).concat(
      listSourceFiles(path.join(ROOT, "src"))
    );
    const forbidden = [
      /\binnerHTML\b/,
      /\bouterHTML\b/,
      /\binsertAdjacentHTML\b/,
      /\bsetHTMLUnsafe\b/,
      /\bdocument\.write\b/,
      /\beval\s*\(/,
      /\bnew\s+Function\b/,
    ];
    for (const file of codeFiles) {
      const text = fs.readFileSync(file, "utf8");
      for (const re of forbidden) {
        assert.equal(
          re.test(text),
          false,
          `Forbidden sink ${re} found in ${path.relative(ROOT, file)}`
        );
      }
    }

    const html = fs.readFileSync(path.join(ROOT, "public", "index.html"), "utf8");
    // No inline scripts (only <script type="module" src="...">)
    const scriptTags = html.match(/<script\b[^>]*>/gi) ?? [];
    for (const tag of scriptTags) {
      assert.match(tag, /\bsrc=/, `Inline <script> found: ${tag}`);
    }
    // No inline on*= handlers
    assert.equal(/\son[a-z]+\s*=/i.test(html), false, "Inline on*= attribute found in HTML");
    // Zero <text> inside <svg>
    assert.equal(/<text\b/i.test(html), false, "Forbidden <text> element inside <svg>");
    // All external links have rel="noopener noreferrer"
    const extLinks = html.match(/<a\b[^>]*href="https?:\/\/[^"]+"[^>]*>/gi) ?? [];
    assert.ok(extLinks.length >= 5);
    for (const link of extLinks) {
      assert.match(
        link,
        /rel="noopener noreferrer"/,
        `External link missing rel="noopener noreferrer": ${link}`
      );
    }
  });

  it("contains zero anthropomorphism terms in prose and source files", () => {
    const files = listSourceFiles(path.join(ROOT, "public"))
      .concat(listSourceFiles(path.join(ROOT, "src")))
      .concat([path.join(ROOT, "README.md")]);
    const banned = /\b(thinks|believes|knows|understands|wants|learns|remembers|brain)\b/i;
    for (const file of files) {
      const text = fs.readFileSync(file, "utf8");
      const match = text.match(banned);
      assert.equal(
        match,
        null,
        `Anthropomorphic term "${match?.[0]}" found in ${path.relative(ROOT, file)}`
      );
    }
  });

  it("keeps package-lock.json clean of airlock-proxy references", () => {
    const lock = fs.readFileSync(path.join(ROOT, "package-lock.json"), "utf8");
    assert.equal(lock.includes("airlock-proxy"), false);
  });
});
