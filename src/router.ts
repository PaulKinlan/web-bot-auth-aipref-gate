import {
  DEMO_VALID_RSL_TOKEN,
  PROTECTED_RESOURCES,
  buildRslDescriptor,
  cloneResourcePolicy,
  evaluatePolicyForPurpose,
  evaluatePolicyMatrix,
  getProtectedResource,
  normalizePrecedenceMode,
  normalizePurpose,
  renderRobotsTxt,
  sanitizePolicyOverride,
  type ResourcePolicy,
} from "./policy-matrix.ts";
import {
  base64UrlToBytes,
  signDirectoryPayload,
  verifyIncomingBotRequest,
} from "./rfc9421.ts";
import type {
  DirectoryBundle,
  DirectoryKeyEntry,
  GateSnapshot,
  GateStatCategory,
  NonceCheckResult,
} from "./replay-guard-core.ts";

export interface ReplayGuardStubLike {
  getDirectoryBundle(kind: "trusted" | "rogue"): Promise<DirectoryBundle>;
  enrollPublicKey(params: {
    publicJwk: JsonWebKey;
    label: string;
    trusted: boolean;
  }): Promise<DirectoryKeyEntry>;
  checkAndConsumeNonce(params: {
    kid: string;
    nonce: string;
    signatureAgent: string;
    resourcePath: string;
    createdTs: number;
    expiresTs: number;
  }): Promise<NonceCheckResult>;
  recordGateOutcome(params: {
    category: GateStatCategory;
    method: string;
    resourcePath: string;
    purpose: string;
    keyid: string | null;
    nonce: string | null;
    signatureAgent: string | null;
    statusCode: number;
    code: string;
    policyMode: string;
    conflictCount: number;
    verifyMs: number;
    detail: string;
  }): Promise<GateSnapshot>;
  getSnapshot(): Promise<GateSnapshot>;
  resetState(): Promise<GateSnapshot>;
}

export interface RouterDeps {
  getGuard(): ReplayGuardStubLike;
  fetchAsset(request: Request): Promise<Response>;
  nowSec?: () => number;
}

export const HTML_CSP_HEADER = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "font-src 'self'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*",
].join("; ");

const MAX_JSON_BODY_BYTES = 16384;
const TEXT_DECODER = new TextDecoder();

export function applySecurityHeaders(headers: Headers, isHtml = false): void {
  headers.delete("X-Frame-Options");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  if (isHtml) {
    headers.set("Content-Security-Policy", HTML_CSP_HEADER);
  }
}

function jsonResponse(
  body: unknown,
  status: number,
  extraHeaders: Record<string, string> = {},
  method = "GET"
): Response {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  applySecurityHeaders(headers, false);
  const payload = method === "HEAD" ? null : JSON.stringify(body, null, 2);
  return new Response(payload, { status, headers });
}

function textResponse(
  body: string,
  contentType: string,
  status: number,
  extraHeaders: Record<string, string> = {},
  method = "GET"
): Response {
  const headers = new Headers({
    "Content-Type": contentType,
    "Cache-Control": "no-cache",
    ...extraHeaders,
  });
  applySecurityHeaders(headers, false);
  return new Response(method === "HEAD" ? null : body, { status, headers });
}

async function readJsonBody(request: Request): Promise<
  { ok: true; value: Record<string, unknown> } | { ok: false; response: Response }
> {
  const declared = request.headers.get("Content-Length");
  if (declared) {
    const n = Number(declared);
    if (Number.isFinite(n) && n > MAX_JSON_BODY_BYTES) {
      return {
        ok: false,
        response: jsonResponse(
          { ok: false, error: `Request body exceeds ${MAX_JSON_BODY_BYTES} bytes` },
          413
        ),
      };
    }
  }
  const bytes = new Uint8Array(await request.arrayBuffer());
  if (bytes.byteLength > MAX_JSON_BODY_BYTES) {
    return {
      ok: false,
      response: jsonResponse(
        { ok: false, error: `Request body exceeds ${MAX_JSON_BODY_BYTES} bytes` },
        413
      ),
    };
  }
  if (bytes.byteLength === 0) {
    return { ok: true, value: {} };
  }
  try {
    const parsed = JSON.parse(TEXT_DECODER.decode(bytes));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {
        ok: false,
        response: jsonResponse({ ok: false, error: "JSON body must be an object" }, 400),
      };
    }
    return { ok: true, value: parsed as Record<string, unknown> };
  } catch {
    return {
      ok: false,
      response: jsonResponse({ ok: false, error: "Malformed JSON body" }, 400),
    };
  }
}

function decodePolicyOverrideHeader(
  headerValue: string | null,
  fallback: ResourcePolicy
): ResourcePolicy {
  if (!headerValue) return cloneResourcePolicy(fallback);
  try {
    const rawJson = TEXT_DECODER.decode(base64UrlToBytes(headerValue.trim()));
    const parsed: unknown = JSON.parse(rawJson);
    return sanitizePolicyOverride(parsed, fallback);
  } catch {
    return cloneResourcePolicy(fallback);
  }
}

function failureCodeToStatCategory(
  code:
    | "MISSING_SIGNATURE"
    | "SIG_INVALID"
    | "SIG_EXPIRED"
    | "SIG_NOT_YET_VALID"
    | "KEY_UNTRUSTED"
): GateStatCategory {
  if (code === "MISSING_SIGNATURE") return "rejected_missing_sig";
  if (code === "SIG_EXPIRED" || code === "SIG_NOT_YET_VALID") return "rejected_sig_expired";
  if (code === "KEY_UNTRUSTED") return "rejected_key_untrusted";
  return "rejected_sig_invalid";
}

export async function handleRouterRequest(
  request: Request,
  deps: RouterDeps
): Promise<Response> {
  const url = new URL(request.url);
  const { pathname } = url;
  const nowSec = deps.nowSec ? deps.nowSec() : Math.floor(Date.now() / 1000);

  // 1. Root HTML shell
  if (pathname === "/" || pathname === "/index.html") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonResponse({ ok: false, error: "Method not allowed" }, 405, {
        Allow: "GET, HEAD",
      });
    }
    const assetReq = new Request(new URL("/index.html", url.origin).toString(), {
      method: request.method,
      headers: request.headers,
    });
    const assetRes = await deps.fetchAsset(assetReq);
    const headers = new Headers(assetRes.headers);
    headers.set("Cache-Control", "no-cache");
    applySecurityHeaders(headers, true);
    return new Response(request.method === "HEAD" ? null : assetRes.body, {
      status: assetRes.status,
      statusText: assetRes.statusText,
      headers,
    });
  }

  // 2. Signed IETF Web Bot Auth Directory (trusted & rogue fixture)
  if (
    pathname === "/.well-known/http-message-signatures-directory" ||
    pathname === "/.well-known/rogue-bot-directory"
  ) {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonResponse({ ok: false, error: "Method not allowed" }, 405, {
        Allow: "GET, HEAD",
      });
    }
    const kind =
      pathname === "/.well-known/http-message-signatures-directory" ? "trusted" : "rogue";
    const guard = deps.getGuard();
    const bundle = await guard.getDirectoryBundle(kind);
    const signed = await signDirectoryPayload({
      authority: url.host,
      signingPrivateJwk: bundle.signingKey.privateJwk,
      signingKid: bundle.signingKey.kid,
      keys: bundle.keys.map((k) => k.publicJwk),
      nowSec,
    });
    return jsonResponse(
      signed.body,
      200,
      {
        "Content-Type": "application/http-message-signatures-directory+json",
        "Cache-Control": "no-cache",
        "Signature-Input": signed.signatureInput,
        Signature: signed.signature,
        "X-Directory-Trust": kind,
        "X-Directory-Key-Count": String(bundle.keys.length),
      },
      request.method
    );
  }

  // 3. Live /robots.txt
  if (pathname === "/robots.txt") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonResponse({ ok: false, error: "Method not allowed" }, 405, {
        Allow: "GET, HEAD",
      });
    }
    const body = renderRobotsTxt(
      PROTECTED_RESOURCES.map((r) => ({ path: r.path, policy: r.defaultPolicy })),
      url.origin
    );
    return textResponse(body, "text/plain; charset=utf-8", 200, {}, request.method);
  }

  // 4. Live /rsl.json (RSL 1.0 JSON or ?format=xml)
  if (pathname === "/rsl.json") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonResponse({ ok: false, error: "Method not allowed" }, 405, {
        Allow: "GET, HEAD",
      });
    }
    const rsl = buildRslDescriptor(
      url.origin,
      PROTECTED_RESOURCES.map((r) => ({
        path: r.path,
        title: r.title,
        policy: r.defaultPolicy,
      }))
    );
    if (url.searchParams.get("format") === "xml") {
      return textResponse(rsl.xml, "application/rsl+xml; charset=utf-8", 200, {}, request.method);
    }
    return jsonResponse(
      { ...rsl.json, xml: rsl.xml },
      200,
      { "Cache-Control": "no-cache" },
      request.method
    );
  }

  // 5. Protected routes: /protected/article, /protected/ai-dataset, /protected/robots-disallowed
  if (pathname.startsWith("/protected/")) {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonResponse({ ok: false, error: "Method not allowed" }, 405, {
        Allow: "GET, HEAD",
      });
    }
    const resource = getProtectedResource(pathname);
    if (!resource) {
      return jsonResponse(
        {
          ok: false,
          code: "RESOURCE_NOT_FOUND",
          error: `Unknown protected resource: ${pathname}`,
          available: PROTECTED_RESOURCES.map((r) => r.path),
        },
        404,
        {},
        request.method
      );
    }

    const totalStart = performance.now();
    const purpose = normalizePurpose(
      request.headers.get("X-Bot-Purpose") ?? url.searchParams.get("purpose")
    );
    const policyMode = normalizePrecedenceMode(
      request.headers.get("X-Policy-Mode") ?? url.searchParams.get("mode")
    );
    const hasValidLicenseToken =
      (request.headers.get("X-RSL-License-Token") ?? "").trim() === DEMO_VALID_RSL_TOKEN;
    const effectivePolicy = decodePolicyOverrideHeader(
      request.headers.get("X-Policy-Override"),
      resource.defaultPolicy
    );

    const guard = deps.getGuard();
    const dirStart = performance.now();
    const [trustedBundle, rogueBundle] = await Promise.all([
      guard.getDirectoryBundle("trusted"),
      guard.getDirectoryBundle("rogue"),
    ]);
    const dirMs = Number((performance.now() - dirStart).toFixed(2));

    // Pre-compute policy headers so even 401/403 responses expose declarative policy metadata
    const policyEval = evaluatePolicyForPurpose({
      resourcePath: resource.path,
      policy: effectivePolicy,
      purpose,
      mode: policyMode,
      hasValidLicenseToken,
    });
    const policyHeaders: Record<string, string> = {
      Link: policyEval.headers.rslLink,
      "X-Policy-Mode": policyMode,
      "X-Bot-Purpose": purpose,
      "X-Policy-Conflicts": String(policyEval.conflicts.length),
    };
    if (policyEval.headers.contentUsage) {
      policyHeaders["Content-Usage"] = policyEval.headers.contentUsage;
    }
    if (policyEval.headers.contentSignal) {
      policyHeaders["Content-Signal"] = policyEval.headers.contentSignal;
    }

    // Step A: Verify RFC 9421 Ed25519 signature
    const verification = await verifyIncomingBotRequest({
      request,
      expectedOrigin: url.origin,
      trustedDirectoryKeys: trustedBundle.keys.map((k) => ({
        kid: k.kid,
        label: k.label,
        publicJwk: k.publicJwk,
      })),
      rogueDirectoryKeys: rogueBundle.keys.map((k) => ({
        kid: k.kid,
        label: k.label,
        publicJwk: k.publicJwk,
      })),
      nowSec,
    });

    if (!verification.ok) {
      const totalMs = Number((performance.now() - totalStart).toFixed(2));
      const snapshot = await guard.recordGateOutcome({
        category: failureCodeToStatCategory(verification.code),
        method: request.method,
        resourcePath: resource.path,
        purpose,
        keyid: verification.keyid,
        nonce: verification.nonce,
        signatureAgent: verification.signatureAgent,
        statusCode: verification.httpStatus,
        code: verification.code,
        policyMode,
        conflictCount: policyEval.conflicts.length,
        verifyMs: verification.verifyMs,
        detail: verification.reason,
      });

      return jsonResponse(
        {
          ok: false,
          stage: "web-bot-auth",
          status: verification.httpStatus,
          code: verification.code,
          error: verification.reason,
          resource: { id: resource.id, path: resource.path, title: resource.title },
          auth: {
            verified: false,
            keyid: verification.keyid,
            nonce: verification.nonce,
            signatureAgent: verification.signatureAgent,
            reconstructedSignatureBase: verification.signatureBase,
          },
          timingMs: {
            directory: dirMs,
            verify: verification.verifyMs,
            replay: 0,
            policy: 0,
            total: totalMs,
          },
          policy: policyEval,
          stats: snapshot.stats,
        },
        verification.httpStatus,
        {
          ...policyHeaders,
          "X-Bot-Auth-Status": verification.code,
          "Server-Timing": `dir;dur=${dirMs}, verify;dur=${verification.verifyMs}, total;dur=${totalMs}`,
          ...(verification.httpStatus === 401
            ? {
                "WWW-Authenticate": `Signature realm="web-bot-auth", error="${verification.code}"`,
              }
            : {}),
        },
        request.method
      );
    }

    // Step B: Stateful Durable Object SQLite sliding replay window check
    const replayStart = performance.now();
    const replayCheck = await guard.checkAndConsumeNonce({
      kid: verification.keyid,
      nonce: verification.nonce,
      signatureAgent: verification.signatureAgent,
      resourcePath: resource.path,
      createdTs: verification.created,
      expiresTs: verification.expires,
    });
    const replayMs = Number((performance.now() - replayStart).toFixed(2));

    if (replayCheck.replayed) {
      const totalMs = Number((performance.now() - totalStart).toFixed(2));
      const detail = `Duplicate nonce "${verification.nonce.slice(0, 16)}..." rejected by ReplayGuard SQLite (first seen at ${replayCheck.firstSeenAt}, window expires ${replayCheck.expiresTs})`;
      const snapshot = await guard.recordGateOutcome({
        category: "rejected_replay",
        method: request.method,
        resourcePath: resource.path,
        purpose,
        keyid: verification.keyid,
        nonce: verification.nonce,
        signatureAgent: verification.signatureAgent,
        statusCode: 409,
        code: "REPLAY_DETECTED",
        policyMode,
        conflictCount: policyEval.conflicts.length,
        verifyMs: verification.verifyMs,
        detail,
      });

      return jsonResponse(
        {
          ok: false,
          stage: "replay-guard",
          status: 409,
          code: "REPLAY_DETECTED",
          error: detail,
          resource: { id: resource.id, path: resource.path, title: resource.title },
          auth: {
            verified: true,
            keyid: verification.keyid,
            keyLabel: verification.keyLabel,
            nonce: verification.nonce,
            created: verification.created,
            expires: verification.expires,
            signatureAgent: verification.signatureAgent,
            components: verification.components,
            reconstructedSignatureBase: verification.signatureBase,
          },
          replay: replayCheck,
          timingMs: {
            directory: dirMs,
            verify: verification.verifyMs,
            replay: replayMs,
            policy: 0,
            total: totalMs,
          },
          policy: policyEval,
          stats: snapshot.stats,
        },
        409,
        {
          ...policyHeaders,
          "X-Bot-Auth-Status": "REPLAY_DETECTED",
          "X-Bot-KeyId": verification.keyid,
          "Server-Timing": `dir;dur=${dirMs}, verify;dur=${verification.verifyMs}, replay;dur=${replayMs}, total;dur=${totalMs}`,
        },
        request.method
      );
    }

    // Step C: Policy & Conflict Resolution Engine evaluation
    const policyStart = performance.now();
    const matrix = evaluatePolicyMatrix({
      resourcePath: resource.path,
      policy: effectivePolicy,
      mode: policyMode,
      hasValidLicenseToken,
    });
    const policyMs = Number((performance.now() - policyStart).toFixed(2));
    const totalMs = Number((performance.now() - totalStart).toFixed(2));

    const outcomeCategory: GateStatCategory =
      policyEval.decision === "ALLOW"
        ? "verified_allowed"
        : policyEval.decision === "PAYMENT_REQUIRED"
          ? "rejected_license_required"
          : "rejected_aipref_denied";

    const snapshot = await guard.recordGateOutcome({
      category: outcomeCategory,
      method: request.method,
      resourcePath: resource.path,
      purpose,
      keyid: verification.keyid,
      nonce: verification.nonce,
      signatureAgent: verification.signatureAgent,
      statusCode: policyEval.httpStatus,
      code: policyEval.code,
      policyMode,
      conflictCount: policyEval.conflicts.length,
      verifyMs: verification.verifyMs,
      detail: policyEval.reason,
    });

    const responseHeaders: Record<string, string> = {
      ...policyHeaders,
      "X-Bot-Auth-Status": "VERIFIED",
      "X-Bot-KeyId": verification.keyid,
      "X-Policy-Decision": policyEval.decision,
      "X-Policy-Code": policyEval.code,
      "Server-Timing": `dir;dur=${dirMs}, verify;dur=${verification.verifyMs}, replay;dur=${replayMs}, policy;dur=${policyMs}, total;dur=${totalMs}`,
    };

    return jsonResponse(
      {
        ok: policyEval.decision === "ALLOW",
        stage: "policy-gate",
        status: policyEval.httpStatus,
        code: policyEval.code,
        decision: policyEval.decision,
        reason: policyEval.reason,
        resource: {
          id: resource.id,
          path: resource.path,
          title: resource.title,
          summary: resource.summary,
          content: policyEval.decision === "ALLOW" ? resource.content : null,
        },
        auth: {
          verified: true,
          keyid: verification.keyid,
          keyLabel: verification.keyLabel,
          nonce: verification.nonce,
          created: verification.created,
          expires: verification.expires,
          signatureAgent: verification.signatureAgent,
          components: verification.components,
          reconstructedSignatureBase: verification.signatureBase,
        },
        replay: replayCheck,
        policy: policyEval,
        matrix,
        timingMs: {
          directory: dirMs,
          verify: verification.verifyMs,
          replay: replayMs,
          policy: policyMs,
          total: totalMs,
        },
        stats: snapshot.stats,
      },
      policyEval.httpStatus,
      responseHeaders,
      request.method
    );
  }

  // 6. API: Enroll browser-generated Ed25519 public JWK
  if (pathname === "/api/directory/enroll") {
    if (request.method !== "POST") {
      return jsonResponse({ ok: false, error: "Method not allowed; use POST" }, 405, {
        Allow: "POST",
      });
    }
    const parsed = await readJsonBody(request);
    if (!parsed.ok) return parsed.response;
    const jwk = parsed.value.publicJwk;
    if (!jwk || typeof jwk !== "object" || Array.isArray(jwk)) {
      return jsonResponse(
        { ok: false, error: "publicJwk object (OKP Ed25519) is required" },
        400
      );
    }
    const trusted = parsed.value.trusted !== false;
    const label =
      typeof parsed.value.label === "string"
        ? parsed.value.label
        : trusted
          ? "browser-trusted-crawler"
          : "browser-rogue-crawler";
    try {
      const entry = await deps.getGuard().enrollPublicKey({
        publicJwk: jwk as JsonWebKey,
        label,
        trusted,
      });
      return jsonResponse(
        {
          ok: true,
          enrolled: entry,
          directoryUrl: trusted
            ? `${url.origin}/.well-known/http-message-signatures-directory`
            : `${url.origin}/.well-known/rogue-bot-directory`,
        },
        200
      );
    } catch (err) {
      return jsonResponse(
        {
          ok: false,
          error: err instanceof Error ? err.message : "Invalid Ed25519 public JWK",
        },
        400
      );
    }
  }

  // 7. API: Read ReplayGuard SQLite snapshot
  if (pathname === "/api/gate/state") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonResponse({ ok: false, error: "Method not allowed" }, 405, {
        Allow: "GET, HEAD",
      });
    }
    const snapshot = await deps.getGuard().getSnapshot();
    return jsonResponse(
      {
        ok: true,
        origin: url.origin,
        trustedDirectoryUrl: `${url.origin}/.well-known/http-message-signatures-directory`,
        rogueDirectoryUrl: `${url.origin}/.well-known/rogue-bot-directory`,
        resources: PROTECTED_RESOURCES,
        ...snapshot,
      },
      200,
      {},
      request.method
    );
  }

  // 8. API: Reset ReplayGuard counters and nonce window
  if (pathname === "/api/gate/reset") {
    if (request.method !== "POST") {
      return jsonResponse({ ok: false, error: "Method not allowed; use POST" }, 405, {
        Allow: "POST",
      });
    }
    const snapshot = await deps.getGuard().resetState();
    return jsonResponse({ ok: true, ...snapshot }, 200);
  }

  // 9. API: Health check
  if (pathname === "/api/health") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonResponse({ ok: false, error: "Method not allowed" }, 405, {
        Allow: "GET, HEAD",
      });
    }
    return jsonResponse(
      {
        ok: true,
        service: "web-bot-auth-aipref-gate",
        timestamp: new Date(nowSec * 1000).toISOString(),
        endpoints: [
          "/.well-known/http-message-signatures-directory",
          "/.well-known/rogue-bot-directory",
          "/robots.txt",
          "/rsl.json",
          "/protected/article",
          "/protected/ai-dataset",
          "/protected/robots-disallowed",
        ],
      },
      200,
      {},
      request.method
    );
  }

  if (pathname.startsWith("/api/")) {
    return jsonResponse({ ok: false, error: "Unknown API route", path: pathname }, 404);
  }

  // 10. Static assets (CSS, JS, lib/*)
  const assetResponse = await deps.fetchAsset(request);
  const headers = new Headers(assetResponse.headers);
  applySecurityHeaders(headers, false);
  if (
    pathname === "/app.js" ||
    pathname === "/styles.css" ||
    (pathname.startsWith("/lib/") && pathname.endsWith(".js"))
  ) {
    headers.set("Cache-Control", "no-cache");
  }
  return new Response(request.method === "HEAD" ? null : assetResponse.body, {
    status: assetResponse.status,
    statusText: assetResponse.statusText,
    headers,
  });
}
