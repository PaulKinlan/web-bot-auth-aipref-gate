import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { ReplayGuardCore } from "../src/replay-guard-core.ts";
import { handleRouterRequest } from "../src/router.ts";
import {
  bytesToBase64Url,
  generateEd25519KeyPair,
  signEd25519Request,
  verifyDirectoryResponse,
} from "../src/rfc9421.ts";
import { DEMO_VALID_RSL_TOKEN, getProtectedResource } from "../src/policy-matrix.ts";

function createSqliteAdapter(db = new DatabaseSync(":memory:")) {
  let inTransaction = false;
  return {
    exec(query, ...bindings) {
      if (bindings.length === 0 && query.includes(";")) {
        const statements = query
          .split(";")
          .map((s) => s.trim())
          .filter(Boolean);
        if (statements.length > 1) {
          db.exec(query);
          return {
            toArray: () => [],
            one: () => {
              throw new Error("Multi-statement exec has no rows");
            },
          };
        }
      }
      const stmt = db.prepare(query);
      const upper = query.trimStart().toUpperCase();
      if (upper.startsWith("SELECT") || upper.startsWith("PRAGMA")) {
        const rows = stmt.all(...bindings);
        return {
          toArray: () => rows,
          one: () => {
            if (rows.length !== 1) {
              throw new Error(`Expected 1 row, got ${rows.length}`);
            }
            return rows[0];
          },
        };
      }
      stmt.run(...bindings);
      return {
        toArray: () => [],
        one: () => {
          throw new Error("Non-SELECT statement has no rows");
        },
      };
    },
    transactionSync(fn) {
      if (inTransaction) return fn();
      inTransaction = true;
      db.exec("BEGIN IMMEDIATE");
      try {
        const result = fn();
        db.exec("COMMIT");
        return result;
      } catch (err) {
        db.exec("ROLLBACK");
        throw err;
      } finally {
        inTransaction = false;
      }
    },
  };
}

function createHarness(initialNowSec = 1764667200) {
  let clock = initialNowSec;
  const db = new DatabaseSync(":memory:");
  const core = new ReplayGuardCore(createSqliteAdapter(db), () => clock);
  core.initSchema();

  const stub = {
    getDirectoryBundle: (kind) => core.getDirectoryBundle(kind),
    enrollPublicKey: (params) => core.enrollPublicKey(params),
    checkAndConsumeNonce: async (params) => core.checkAndConsumeNonce(params),
    recordGateOutcome: (params) => core.recordGateOutcome(params),
    getSnapshot: () => core.getSnapshot(),
    resetState: () => core.resetState(),
  };

  const deps = {
    getGuard: () => stub,
    fetchAsset: async (req) => {
      const url = new URL(req.url);
      if (url.pathname === "/index.html") {
        return new Response("<!doctype html><html><body>ok</body></html>", {
          status: 200,
          headers: { "Content-Type": "text/html; charset=utf-8" },
        });
      }
      return new Response("asset", { status: 200 });
    },
    nowSec: () => clock,
  };

  return {
    deps,
    advanceClock(sec) {
      clock += sec;
    },
    getClock: () => clock,
  };
}

describe("ReplayGuard SQLite Durable Object & Worker Router", () => {
  const origin = "https://web-bot-auth-aipref-gate.example";

  it("serves strict CSP with frame-ancestors, no-cache, nosniff, and no X-Frame-Options on /", async () => {
    const h = createHarness();
    const res = await handleRouterRequest(new Request(`${origin}/`), h.deps);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("Cache-Control"), "no-cache");
    assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
    assert.equal(res.headers.get("X-Frame-Options"), null);
    const csp = res.headers.get("Content-Security-Policy") ?? "";
    assert.match(csp, /frame-ancestors 'self' https:\/\/aifoc\.us/);
    assert.match(csp, /script-src 'self'/);
  });

  it("persists Ed25519 directory keys in SQLite and serves verifiable /.well-known/http-message-signatures-directory", async () => {
    const h = createHarness();
    const res1 = await handleRouterRequest(
      new Request(`${origin}/.well-known/http-message-signatures-directory`),
      h.deps
    );
    const res2 = await handleRouterRequest(
      new Request(`${origin}/.well-known/http-message-signatures-directory`),
      h.deps
    );
    assert.equal(res1.status, 200);
    assert.equal(
      res1.headers.get("Content-Type"),
      "application/http-message-signatures-directory+json"
    );
    const body1 = await res1.json();
    const body2 = await res2.json();
    assert.equal(body1.keys[0].kid, body2.keys[0].kid);
    assert.equal(body1.keys[0].x, body2.keys[0].x);

    const verified = await verifyDirectoryResponse({
      authority: "web-bot-auth-aipref-gate.example",
      signatureInputHeader: res1.headers.get("Signature-Input"),
      signatureHeader: res1.headers.get("Signature"),
      directoryBody: body1,
    });
    assert.equal(verified.valid, true);
  });

  it("rejects enrollment containing private key material 'd'", async () => {
    const h = createHarness();
    const kp = await generateEd25519KeyPair({ extractable: true });
    const res = await handleRouterRequest(
      new Request(`${origin}/api/directory/enroll`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ publicJwk: kp.privateJwk, trusted: true }),
      }),
      h.deps
    );
    assert.equal(res.status, 400);
  });

  it("executes full 5 red-team attacks + valid RAG + sliding window expiry + policy override live", async () => {
    const h = createHarness(1764667200);
    const trustedKp = await generateEd25519KeyPair({ extractable: false });
    const rogueKp = await generateEd25519KeyPair({ extractable: false });

    // Enroll public JWKs
    const enrollTrusted = await handleRouterRequest(
      new Request(`${origin}/api/directory/enroll`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          publicJwk: trustedKp.publicJwk,
          label: "browser-trusted",
          trusted: true,
        }),
      }),
      h.deps
    );
    assert.equal(enrollTrusted.status, 200);

    const enrollRogue = await handleRouterRequest(
      new Request(`${origin}/api/directory/enroll`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          publicJwk: rogueKp.publicJwk,
          label: "browser-rogue",
          trusted: false,
        }),
      }),
      h.deps
    );
    assert.equal(enrollRogue.status, 200);

    const trustedDirUrl = `${origin}/.well-known/http-message-signatures-directory`;
    const rogueDirUrl = `${origin}/.well-known/rogue-bot-directory`;

    // Valid signed ai-input -> 200 OK
    const validSig = await signEd25519Request({
      privateKey: trustedKp.keyPair.privateKey,
      keyid: trustedKp.kid,
      authority: "web-bot-auth-aipref-gate.example",
      method: "GET",
      targetUri: `${origin}/protected/article`,
      signatureAgentUrl: trustedDirUrl,
      created: h.getClock(),
      expires: h.getClock() + 120,
    });
    const okRes = await handleRouterRequest(
      new Request(`${origin}/protected/article`, {
        headers: {
          "Signature-Agent": validSig.signatureAgent,
          "Signature-Input": validSig.signatureInput,
          Signature: validSig.signature,
          "X-Bot-Purpose": "ai-input",
        },
      }),
      h.deps
    );
    assert.equal(okRes.status, 200);
    assert.equal(okRes.headers.get("X-Bot-Auth-Status"), "VERIFIED");
    assert.equal(okRes.headers.get("Content-Usage"), "train-ai=n, ai-input=y, search=y");

    // Attack 1: Exact replay of identical signature + nonce -> 409 REPLAY_DETECTED
    const replayRes = await handleRouterRequest(
      new Request(`${origin}/protected/article`, {
        headers: {
          "Signature-Agent": validSig.signatureAgent,
          "Signature-Input": validSig.signatureInput,
          Signature: validSig.signature,
          "X-Bot-Purpose": "ai-input",
        },
      }),
      h.deps
    );
    assert.equal(replayRes.status, 409);
    const replayBody = await replayRes.json();
    assert.equal(replayBody.code, "REPLAY_DETECTED");

    // Attack 2: Tampered @authority / path spoofing -> 401 SIG_INVALID
    const forgedSig = await signEd25519Request({
      privateKey: trustedKp.keyPair.privateKey,
      keyid: trustedKp.kid,
      authority: "spoofed-host.invalid",
      method: "GET",
      targetUri: `${origin}/protected/article`,
      signatureAgentUrl: trustedDirUrl,
      created: h.getClock(),
      expires: h.getClock() + 120,
    });
    const tamperRes = await handleRouterRequest(
      new Request(`${origin}/protected/ai-dataset`, {
        headers: {
          "Signature-Agent": forgedSig.signatureAgent,
          "Signature-Input": forgedSig.signatureInput,
          Signature: forgedSig.signature,
          "X-Bot-Purpose": "ai-input",
        },
      }),
      h.deps
    );
    assert.equal(tamperRes.status, 401);
    assert.equal((await tamperRes.json()).code, "SIG_INVALID");

    // Attack 3: Rogue Signature-Agent directory key -> 403 KEY_UNTRUSTED
    const rogueSig = await signEd25519Request({
      privateKey: rogueKp.keyPair.privateKey,
      keyid: rogueKp.kid,
      authority: "web-bot-auth-aipref-gate.example",
      method: "GET",
      targetUri: `${origin}/protected/article`,
      signatureAgentUrl: rogueDirUrl,
      created: h.getClock(),
      expires: h.getClock() + 120,
    });
    const rogueRes = await handleRouterRequest(
      new Request(`${origin}/protected/article`, {
        headers: {
          "Signature-Agent": rogueSig.signatureAgent,
          "Signature-Input": rogueSig.signatureInput,
          Signature: rogueSig.signature,
          "X-Bot-Purpose": "ai-input",
        },
      }),
      h.deps
    );
    assert.equal(rogueRes.status, 403);
    assert.equal((await rogueRes.json()).code, "KEY_UNTRUSTED");

    // Attack 4: Expired expires timestamp -> 401 SIG_EXPIRED
    const expiredSig = await signEd25519Request({
      privateKey: trustedKp.keyPair.privateKey,
      keyid: trustedKp.kid,
      authority: "web-bot-auth-aipref-gate.example",
      method: "GET",
      targetUri: `${origin}/protected/article`,
      signatureAgentUrl: trustedDirUrl,
      created: h.getClock() - 600,
      expires: h.getClock() - 300,
    });
    const expiredRes = await handleRouterRequest(
      new Request(`${origin}/protected/article`, {
        headers: {
          "Signature-Agent": expiredSig.signatureAgent,
          "Signature-Input": expiredSig.signatureInput,
          Signature: expiredSig.signature,
          "X-Bot-Purpose": "ai-input",
        },
      }),
      h.deps
    );
    assert.equal(expiredRes.status, 401);
    assert.equal((await expiredRes.json()).code, "SIG_EXPIRED");

    // Attack 5: Fresh valid signature violating Content-Usage: train-ai=n -> 403 AIPREF_DENIED
    const trainSig = await signEd25519Request({
      privateKey: trustedKp.keyPair.privateKey,
      keyid: trustedKp.kid,
      authority: "web-bot-auth-aipref-gate.example",
      method: "GET",
      targetUri: `${origin}/protected/article`,
      signatureAgentUrl: trustedDirUrl,
      created: h.getClock(),
      expires: h.getClock() + 120,
    });
    const trainRes = await handleRouterRequest(
      new Request(`${origin}/protected/article`, {
        headers: {
          "Signature-Agent": trainSig.signatureAgent,
          "Signature-Input": trainSig.signatureInput,
          Signature: trainSig.signature,
          "X-Bot-Purpose": "train-ai",
        },
      }),
      h.deps
    );
    assert.equal(trainRes.status, 403);
    assert.equal((await trainRes.json()).code, "AIPREF_DENIED");

    // License-aware RSL 1.0 override with X-RSL-License-Token -> 200 OK
    const licensedSig = await signEd25519Request({
      privateKey: trustedKp.keyPair.privateKey,
      keyid: trustedKp.kid,
      authority: "web-bot-auth-aipref-gate.example",
      method: "GET",
      targetUri: `${origin}/protected/article`,
      signatureAgentUrl: trustedDirUrl,
      created: h.getClock(),
      expires: h.getClock() + 120,
    });
    const licensedRes = await handleRouterRequest(
      new Request(`${origin}/protected/article`, {
        headers: {
          "Signature-Agent": licensedSig.signatureAgent,
          "Signature-Input": licensedSig.signatureInput,
          Signature: licensedSig.signature,
          "X-Bot-Purpose": "train-ai",
          "X-Policy-Mode": "license-aware",
          "X-RSL-License-Token": DEMO_VALID_RSL_TOKEN,
        },
      }),
      h.deps
    );
    assert.equal(licensedRes.status, 200);

    // Specific-Overrides-Robots on /protected/robots-disallowed with X-Policy-Override -> 200 + conflict header
    const archiveDef = getProtectedResource("robots-disallowed");
    assert.ok(archiveDef);
    const overrideHeader = bytesToBase64Url(
      new TextEncoder().encode(JSON.stringify(archiveDef.defaultPolicy))
    );
    const robotsOverrideSig = await signEd25519Request({
      privateKey: trustedKp.keyPair.privateKey,
      keyid: trustedKp.kid,
      authority: "web-bot-auth-aipref-gate.example",
      method: "GET",
      targetUri: `${origin}/protected/robots-disallowed`,
      signatureAgentUrl: trustedDirUrl,
      created: h.getClock(),
      expires: h.getClock() + 120,
    });
    const overrideRes = await handleRouterRequest(
      new Request(`${origin}/protected/robots-disallowed`, {
        headers: {
          "Signature-Agent": robotsOverrideSig.signatureAgent,
          "Signature-Input": robotsOverrideSig.signatureInput,
          Signature: robotsOverrideSig.signature,
          "X-Bot-Purpose": "ai-input",
          "X-Policy-Mode": "specific-overrides-robots",
          "X-Policy-Override": overrideHeader,
        },
      }),
      h.deps
    );
    assert.equal(overrideRes.status, 200);
    assert.equal(overrideRes.headers.get("X-Policy-Conflicts"), "1");

    // Verify DO counters reflect all events accurately
    const stateRes = await handleRouterRequest(
      new Request(`${origin}/api/gate/state`),
      h.deps
    );
    const stateBody = await stateRes.json();
    assert.equal(stateBody.stats.verifiedAllowed, 3);
    assert.equal(stateBody.stats.rejectedReplay, 1);
    assert.equal(stateBody.stats.rejectedSigInvalid, 1);
    assert.equal(stateBody.stats.rejectedKeyUntrusted, 1);
    assert.equal(stateBody.stats.rejectedSigExpired, 1);
    assert.equal(stateBody.stats.rejectedAiprefDenied, 1);
    assert.equal(stateBody.activeNonces.length, 4);

    // Advance clock past 120s window -> expired nonces prune automatically
    h.advanceClock(200);
    const afterPrune = await (
      await handleRouterRequest(new Request(`${origin}/api/gate/state`), h.deps)
    ).json();
    assert.equal(afterPrune.activeNonces.length, 0);

    // Reset DO state zeroes counters while keeping directory keys intact
    const resetRes = await handleRouterRequest(
      new Request(`${origin}/api/gate/reset`, { method: "POST" }),
      h.deps
    );
    const resetBody = await resetRes.json();
    assert.equal(resetBody.stats.verifiedAllowed, 0);
    assert.equal(resetBody.stats.totalRejected, 0);
    assert.ok(resetBody.trustedKeys.length >= 2);
  });

  it("serves /robots.txt, /rsl.json, /rsl.json?format=xml, and /api/health", async () => {
    const h = createHarness();
    const [robotsRes, rslJsonRes, rslXmlRes, healthRes] = await Promise.all([
      handleRouterRequest(new Request(`${origin}/robots.txt`), h.deps),
      handleRouterRequest(new Request(`${origin}/rsl.json`), h.deps),
      handleRouterRequest(new Request(`${origin}/rsl.json?format=xml`), h.deps),
      handleRouterRequest(new Request(`${origin}/api/health`), h.deps),
    ]);

    assert.equal(robotsRes.status, 200);
    assert.match(await robotsRes.text(), /Disallow: \/protected\/robots-disallowed/);
    assert.equal(rslJsonRes.status, 200);
    assert.equal((await rslJsonRes.json()).rsl_version, "1.0");
    assert.equal(rslXmlRes.status, 200);
    assert.match(await rslXmlRes.text(), /<rsl xmlns=/);
    assert.equal(healthRes.status, 200);
    assert.equal((await healthRes.json()).ok, true);
  });
});
