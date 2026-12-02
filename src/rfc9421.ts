import {
  DIRECTORY_TAG,
  WEB_BOT_AUTH_TAG,
  buildSignatureBase,
  buildSignatureParams,
  bytesToBase64,
  computeJwkThumbprint,
  generateNonce,
  importEd25519PrivateJwk,
  parseSignatureAgentHeader,
  parseSignatureHeader,
  parseSignatureInputHeader,
  verifyEd25519SignatureBase,
  type Ed25519PublicJwk,
} from "../public/lib/rfc9421-shared.js";

export * from "../public/lib/rfc9421-shared.js";

export interface DirectorySignResult {
  body: { keys: Ed25519PublicJwk[] };
  signatureInput: string;
  signature: string;
  signatureBase: string;
}

/**
 * Build a signed /.well-known/http-message-signatures-directory response
 * using a persisted Ed25519 private key from ReplayGuard SQLite.
 */
export async function signDirectoryPayload(opts: {
  authority: string;
  signingPrivateJwk: JsonWebKey;
  signingKid: string;
  keys: Ed25519PublicJwk[];
  nowSec?: number;
  nonce?: string;
}): Promise<DirectorySignResult> {
  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const nonce = opts.nonce ?? generateNonce(18);
  const components = ["@authority"] as const;
  const signatureParams = buildSignatureParams({
    components,
    alg: "ed25519",
    created: nowSec,
    expires: nowSec + 300,
    keyid: opts.signingKid,
    nonce,
    tag: DIRECTORY_TAG,
  });
  const signatureBase = buildSignatureBase({
    components,
    authority: opts.authority,
    signatureParams,
  });
  const privateKey = await importEd25519PrivateJwk(opts.signingPrivateJwk);
  const sigBuf = await crypto.subtle.sign(
    { name: "Ed25519" },
    privateKey,
    new TextEncoder().encode(signatureBase)
  );
  return {
    body: { keys: opts.keys },
    signatureInput: `sig1=${signatureParams}`,
    signature: `sig1=:${bytesToBase64(new Uint8Array(sigBuf))}:`,
    signatureBase,
  };
}

export interface RequestVerificationFailure {
  ok: false;
  httpStatus: 401 | 403;
  code:
    | "MISSING_SIGNATURE"
    | "SIG_INVALID"
    | "SIG_EXPIRED"
    | "SIG_NOT_YET_VALID"
    | "KEY_UNTRUSTED";
  reason: string;
  keyid: string | null;
  nonce: string | null;
  signatureAgent: string | null;
  signatureBase: string | null;
  verifyMs: number;
}

export interface RequestVerificationSuccess {
  ok: true;
  keyid: string;
  keyLabel: string;
  nonce: string;
  created: number;
  expires: number;
  signatureAgent: string;
  components: string[];
  signatureBase: string;
  verifyMs: number;
}

export type RequestVerificationResult =
  | RequestVerificationSuccess
  | RequestVerificationFailure;

const MAX_SIGNATURE_WINDOW_SEC = 600;
const CLOCK_SKEW_TOLERANCE_SEC = 5;
const FUTURE_CREATED_TOLERANCE_SEC = 30;

/**
 * Verify an incoming HTTP request's IETF Web Bot Auth RFC 9421 Ed25519 signature
 * against the origin's trusted directory keys.
 */
export async function verifyIncomingBotRequest(opts: {
  request: Request;
  expectedOrigin: string;
  trustedDirectoryKeys: Array<{ kid: string; label: string; publicJwk: Ed25519PublicJwk }>;
  rogueDirectoryKeys?: Array<{ kid: string; label: string; publicJwk: Ed25519PublicJwk }>;
  nowSec?: number;
}): Promise<RequestVerificationResult> {
  const startMs = performance.now();
  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const sigAgentHeader = opts.request.headers.get("Signature-Agent");
  const sigInputHeader = opts.request.headers.get("Signature-Input");
  const sigHeader = opts.request.headers.get("Signature");

  if (!sigAgentHeader || !sigInputHeader || !sigHeader) {
    return {
      ok: false,
      httpStatus: 401,
      code: "MISSING_SIGNATURE",
      reason: "Request must include Signature-Agent, Signature-Input, and Signature headers",
      keyid: null,
      nonce: null,
      signatureAgent: sigAgentHeader,
      signatureBase: null,
      verifyMs: Number((performance.now() - startMs).toFixed(2)),
    };
  }

  const parsedAgentUrl = parseSignatureAgentHeader(sigAgentHeader);
  if (!parsedAgentUrl) {
    return {
      ok: false,
      httpStatus: 401,
      code: "SIG_INVALID",
      reason: "Signature-Agent must be an RFC 8941 quoted HTTP(S) URL",
      keyid: null,
      nonce: null,
      signatureAgent: sigAgentHeader,
      signatureBase: null,
      verifyMs: Number((performance.now() - startMs).toFixed(2)),
    };
  }

  const parsedInput = parseSignatureInputHeader(sigInputHeader);
  if (!parsedInput.ok) {
    return {
      ok: false,
      httpStatus: 401,
      code: "SIG_INVALID",
      reason: parsedInput.error,
      keyid: null,
      nonce: null,
      signatureAgent: parsedAgentUrl,
      signatureBase: null,
      verifyMs: Number((performance.now() - startMs).toFixed(2)),
    };
  }

  if (parsedInput.alg !== "ed25519") {
    return {
      ok: false,
      httpStatus: 401,
      code: "SIG_INVALID",
      reason: `Unsupported signature algorithm "${parsedInput.alg}"; expected "ed25519"`,
      keyid: parsedInput.keyid,
      nonce: parsedInput.nonce,
      signatureAgent: parsedAgentUrl,
      signatureBase: null,
      verifyMs: Number((performance.now() - startMs).toFixed(2)),
    };
  }

  if (parsedInput.tag !== WEB_BOT_AUTH_TAG) {
    return {
      ok: false,
      httpStatus: 401,
      code: "SIG_INVALID",
      reason: `Signature tag must be "${WEB_BOT_AUTH_TAG}" (got "${parsedInput.tag}")`,
      keyid: parsedInput.keyid,
      nonce: parsedInput.nonce,
      signatureAgent: parsedAgentUrl,
      signatureBase: null,
      verifyMs: Number((performance.now() - startMs).toFixed(2)),
    };
  }

  if (
    !parsedInput.components.includes("@authority") ||
    !parsedInput.components.includes("signature-agent")
  ) {
    return {
      ok: false,
      httpStatus: 401,
      code: "SIG_INVALID",
      reason: 'Covered components must include at least "@authority" and "signature-agent"',
      keyid: parsedInput.keyid,
      nonce: parsedInput.nonce,
      signatureAgent: parsedAgentUrl,
      signatureBase: null,
      verifyMs: Number((performance.now() - startMs).toFixed(2)),
    };
  }

  if (
    parsedInput.expires <= parsedInput.created ||
    parsedInput.expires - parsedInput.created > MAX_SIGNATURE_WINDOW_SEC
  ) {
    return {
      ok: false,
      httpStatus: 401,
      code: "SIG_INVALID",
      reason: `Invalid signature validity window (${parsedInput.expires - parsedInput.created}s; max ${MAX_SIGNATURE_WINDOW_SEC}s)`,
      keyid: parsedInput.keyid,
      nonce: parsedInput.nonce,
      signatureAgent: parsedAgentUrl,
      signatureBase: null,
      verifyMs: Number((performance.now() - startMs).toFixed(2)),
    };
  }

  if (nowSec > parsedInput.expires + CLOCK_SKEW_TOLERANCE_SEC) {
    return {
      ok: false,
      httpStatus: 401,
      code: "SIG_EXPIRED",
      reason: `Signature expired ${nowSec - parsedInput.expires}s ago (expires=${parsedInput.expires}, now=${nowSec})`,
      keyid: parsedInput.keyid,
      nonce: parsedInput.nonce,
      signatureAgent: parsedAgentUrl,
      signatureBase: null,
      verifyMs: Number((performance.now() - startMs).toFixed(2)),
    };
  }

  if (parsedInput.created > nowSec + FUTURE_CREATED_TOLERANCE_SEC) {
    return {
      ok: false,
      httpStatus: 401,
      code: "SIG_NOT_YET_VALID",
      reason: `Signature created timestamp (${parsedInput.created}) is more than ${FUTURE_CREATED_TOLERANCE_SEC}s in the future`,
      keyid: parsedInput.keyid,
      nonce: parsedInput.nonce,
      signatureAgent: parsedAgentUrl,
      signatureBase: null,
      verifyMs: Number((performance.now() - startMs).toFixed(2)),
    };
  }

  const parsedSig = parseSignatureHeader(sigHeader, parsedInput.label);
  if (!parsedSig.ok) {
    return {
      ok: false,
      httpStatus: 401,
      code: "SIG_INVALID",
      reason: parsedSig.error,
      keyid: parsedInput.keyid,
      nonce: parsedInput.nonce,
      signatureAgent: parsedAgentUrl,
      signatureBase: null,
      verifyMs: Number((performance.now() - startMs).toFixed(2)),
    };
  }

  const trustedDirectoryUrl = `${opts.expectedOrigin}/.well-known/http-message-signatures-directory`;
  if (parsedAgentUrl !== trustedDirectoryUrl) {
    const isKnownRogue = parsedAgentUrl === `${opts.expectedOrigin}/.well-known/rogue-bot-directory`;
    return {
      ok: false,
      httpStatus: 403,
      code: "KEY_UNTRUSTED",
      reason: isKnownRogue
        ? `Signature-Agent references unlisted rogue directory (${parsedAgentUrl}); only ${trustedDirectoryUrl} is trusted by this gate`
        : `Signature-Agent directory (${parsedAgentUrl}) is not in the gate trust allowlist`,
      keyid: parsedInput.keyid,
      nonce: parsedInput.nonce,
      signatureAgent: parsedAgentUrl,
      signatureBase: null,
      verifyMs: Number((performance.now() - startMs).toFixed(2)),
    };
  }

  const matchedKey = opts.trustedDirectoryKeys.find((k) => k.kid === parsedInput.keyid);
  if (!matchedKey) {
    const inRogue = opts.rogueDirectoryKeys?.some((k) => k.kid === parsedInput.keyid) ?? false;
    return {
      ok: false,
      httpStatus: 403,
      code: "KEY_UNTRUSTED",
      reason: inRogue
        ? `keyid "${parsedInput.keyid}" belongs to /.well-known/rogue-bot-directory and is not listed in the trusted directory`
        : `keyid "${parsedInput.keyid}" is not published in /.well-known/http-message-signatures-directory`,
      keyid: parsedInput.keyid,
      nonce: parsedInput.nonce,
      signatureAgent: parsedAgentUrl,
      signatureBase: null,
      verifyMs: Number((performance.now() - startMs).toFixed(2)),
    };
  }

  const thumbprint = await computeJwkThumbprint(matchedKey.publicJwk);
  if (thumbprint !== parsedInput.keyid) {
    return {
      ok: false,
      httpStatus: 403,
      code: "KEY_UNTRUSTED",
      reason: "Directory JWK RFC 7638 thumbprint does not match keyid",
      keyid: parsedInput.keyid,
      nonce: parsedInput.nonce,
      signatureAgent: parsedAgentUrl,
      signatureBase: null,
      verifyMs: Number((performance.now() - startMs).toFixed(2)),
    };
  }

  const reqUrl = new URL(opts.request.url);
  let signatureBase: string;
  try {
    signatureBase = buildSignatureBase({
      components: parsedInput.components,
      authority: reqUrl.host,
      method: opts.request.method,
      targetUri: reqUrl.toString(),
      path: reqUrl.pathname,
      signatureAgent: sigAgentHeader,
      signatureParams: parsedInput.rawParams,
    });
  } catch (err) {
    return {
      ok: false,
      httpStatus: 401,
      code: "SIG_INVALID",
      reason: err instanceof Error ? err.message : "Failed to construct signature base",
      keyid: parsedInput.keyid,
      nonce: parsedInput.nonce,
      signatureAgent: parsedAgentUrl,
      signatureBase: null,
      verifyMs: Number((performance.now() - startMs).toFixed(2)),
    };
  }

  const verified = await verifyEd25519SignatureBase({
    publicJwk: matchedKey.publicJwk,
    signatureBase,
    signatureBytes: parsedSig.signatureBytes,
  });

  const verifyMs = Number((performance.now() - startMs).toFixed(2));
  if (!verified) {
    return {
      ok: false,
      httpStatus: 401,
      code: "SIG_INVALID",
      reason:
        "Ed25519 signature verification failed against received @authority, @method, @target-uri, and Signature-Agent",
      keyid: parsedInput.keyid,
      nonce: parsedInput.nonce,
      signatureAgent: parsedAgentUrl,
      signatureBase,
      verifyMs,
    };
  }

  return {
    ok: true,
    keyid: parsedInput.keyid,
    keyLabel: matchedKey.label,
    nonce: parsedInput.nonce,
    created: parsedInput.created,
    expires: parsedInput.expires,
    signatureAgent: parsedAgentUrl,
    components: parsedInput.components,
    signatureBase,
    verifyMs,
  };
}
