// @ts-check
/**
 * Shared RFC 9421 (HTTP Message Signatures) + IETF Web Bot Auth Ed25519 helpers.
 * Runs identically in browser WebCrypto and Cloudflare Workers / Node 22+.
 */

const TEXT_ENCODER = new TextEncoder();

export const WEB_BOT_AUTH_TAG = "web-bot-auth";
export const DIRECTORY_TAG = "http-message-signatures-directory";
export const DEFAULT_COVERED_COMPONENTS = Object.freeze([
  "@authority",
  "signature-agent",
  "@method",
  "@target-uri",
]);
export const MINIMAL_COVERED_COMPONENTS = Object.freeze([
  "@authority",
  "signature-agent",
]);

/**
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToBase64(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

/**
 * @param {string} base64
 * @returns {Uint8Array}
 */
export function base64ToBytes(base64) {
  const clean = base64.replace(/\s+/g, "");
  const binary = atob(clean);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/**
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

/**
 * @param {string} b64url
 * @returns {Uint8Array}
 */
export function base64UrlToBytes(b64url) {
  const normalized = b64url.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (normalized.length % 4)) % 4;
  return base64ToBytes(normalized + "=".repeat(padLen));
}

/**
 * Generate a URL-safe random nonce for RFC 9421 replay protection.
 * @param {number} [byteLength=24]
 * @returns {string}
 */
export function generateNonce(byteLength = 24) {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return bytesToBase64Url(bytes);
}

/**
 * Compute RFC 7638 SHA-256 JWK thumbprint for an OKP Ed25519 key.
 * Lexicographical order of required OKP members: crv, kty, x.
 * @param {{ kty?: string, crv?: string, x?: string }} jwk
 * @returns {Promise<string>}
 */
export async function computeJwkThumbprint(jwk) {
  if (!jwk || jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || typeof jwk.x !== "string" || jwk.x.length === 0) {
    throw new Error("Expected Ed25519 OKP JWK with crv, kty, and x");
  }
  const canonical = JSON.stringify({
    crv: jwk.crv,
    kty: jwk.kty,
    x: jwk.x,
  });
  const digest = await crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(canonical));
  return bytesToBase64Url(new Uint8Array(digest));
}

/**
 * Format an RFC 8941 Structured Field String for Signature-Agent.
 * @param {string} directoryUrl
 * @returns {string}
 */
export function formatSignatureAgentHeader(directoryUrl) {
  const escaped = directoryUrl.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
  return `"${escaped}"`;
}

/**
 * Parse an RFC 8941 Structured Field String from Signature-Agent.
 * @param {string | null | undefined} headerValue
 * @returns {string | null}
 */
export function parseSignatureAgentHeader(headerValue) {
  if (typeof headerValue !== "string") return null;
  const trimmed = headerValue.trim();
  if (trimmed.length < 2 || !trimmed.startsWith('"') || !trimmed.endsWith('"')) {
    return null;
  }
  let out = "";
  for (let i = 1; i < trimmed.length - 1; i += 1) {
    const ch = trimmed[i];
    if (ch === "\\") {
      if (i + 1 >= trimmed.length - 1) return null;
      i += 1;
      out += trimmed[i];
    } else if (ch === '"') {
      return null;
    } else {
      out += ch;
    }
  }
  try {
    const parsed = new URL(out);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

/**
 * Escape a string for RFC 8941 quoted parameter value.
 * @param {string} val
 * @returns {string}
 */
function sfString(val) {
  return `"${val.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

/**
 * Build RFC 9421 @signature-params value.
 * @param {{
 *   components: readonly string[],
 *   alg?: string,
 *   created: number,
 *   expires: number,
 *   keyid: string,
 *   nonce: string,
 *   tag?: string
 * }} params
 * @returns {string}
 */
export function buildSignatureParams(params) {
  const list = params.components.map((c) => sfString(c.toLowerCase())).join(" ");
  const alg = params.alg ?? "ed25519";
  const tag = params.tag ?? WEB_BOT_AUTH_TAG;
  return `(${list});alg=${sfString(alg)};created=${Math.floor(params.created)};expires=${Math.floor(params.expires)};keyid=${sfString(params.keyid)};nonce=${sfString(params.nonce)};tag=${sfString(tag)}`;
}

/**
 * Build canonical RFC 9421 Signature Base string for HTTP request or directory response.
 * @param {{
 *   components: readonly string[],
 *   authority: string,
 *   method?: string,
 *   targetUri?: string,
 *   path?: string,
 *   signatureAgent?: string,
 *   signatureParams: string
 * }} input
 * @returns {string}
 */
export function buildSignatureBase(input) {
  /** @type {string[]} */
  const lines = [];
  for (const rawComponent of input.components) {
    const comp = rawComponent.toLowerCase();
    if (comp === "@authority") {
      lines.push(`"@authority": ${input.authority.toLowerCase()}`);
    } else if (comp === "@method") {
      if (!input.method) throw new Error("Missing @method for signature base");
      lines.push(`"@method": ${input.method.toUpperCase()}`);
    } else if (comp === "@target-uri") {
      if (!input.targetUri) throw new Error("Missing @target-uri for signature base");
      lines.push(`"@target-uri": ${input.targetUri}`);
    } else if (comp === "@path") {
      if (!input.path) throw new Error("Missing @path for signature base");
      lines.push(`"@path": ${input.path}`);
    } else if (comp === "signature-agent") {
      if (!input.signatureAgent) throw new Error("Missing signature-agent for signature base");
      lines.push(`"signature-agent": ${input.signatureAgent.trim()}`);
    } else {
      throw new Error(`Unsupported covered component: ${comp}`);
    }
  }
  lines.push(`"@signature-params": ${input.signatureParams}`);
  return lines.join("\n");
}

/**
 * Parse RFC 9421 Signature-Input header (single member e.g. sig1=(...);...).
 * @param {string | null | undefined} headerValue
 * @returns {{
 *   ok: true,
 *   label: string,
 *   components: string[],
 *   alg: string,
 *   created: number,
 *   expires: number,
 *   keyid: string,
 *   nonce: string,
 *   tag: string,
 *   rawParams: string
 * } | { ok: false, error: string }}
 */
export function parseSignatureInputHeader(headerValue) {
  if (typeof headerValue !== "string" || headerValue.trim().length === 0) {
    return { ok: false, error: "Missing Signature-Input header" };
  }
  const trimmed = headerValue.trim();
  const eqIdx = trimmed.indexOf("=");
  if (eqIdx <= 0) {
    return { ok: false, error: "Malformed Signature-Input header (missing label=)" };
  }
  const label = trimmed.slice(0, eqIdx).trim();
  if (!/^[a-z][a-z0-9_.-]{0,31}$/i.test(label)) {
    return { ok: false, error: "Invalid Signature-Input label" };
  }
  const rawParams = trimmed.slice(eqIdx + 1).trim();
  if (!rawParams.startsWith("(")) {
    return { ok: false, error: "Signature-Input must start with covered component inner list" };
  }
  const closeIdx = rawParams.indexOf(")");
  if (closeIdx < 0) {
    return { ok: false, error: "Signature-Input missing closing parenthesis" };
  }
  const innerList = rawParams.slice(1, closeIdx).trim();
  /** @type {string[]} */
  const components = [];
  if (innerList.length > 0) {
    const matches = innerList.match(/"([^"\\]+)"/g);
    if (!matches || matches.join(" ") !== innerList.replace(/\s+/g, " ")) {
      return { ok: false, error: "Invalid covered component list in Signature-Input" };
    }
    for (const token of matches) {
      components.push(token.slice(1, -1).toLowerCase());
    }
  }

  const paramPart = rawParams.slice(closeIdx + 1);
  /** @type {Record<string, string>} */
  const params = {};
  const paramSegments = paramPart.split(";").slice(1);
  for (const seg of paramSegments) {
    const part = seg.trim();
    if (!part) continue;
    const pEq = part.indexOf("=");
    if (pEq <= 0) {
      return { ok: false, error: `Malformed parameter in Signature-Input: ${part}` };
    }
    const key = part.slice(0, pEq).trim().toLowerCase();
    const rawVal = part.slice(pEq + 1).trim();
    if (rawVal.startsWith('"') && rawVal.endsWith('"') && rawVal.length >= 2) {
      params[key] = rawVal.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, "\\");
    } else {
      params[key] = rawVal;
    }
  }

  const created = Number(params.created);
  const expires = Number(params.expires);
  if (!Number.isInteger(created) || !Number.isInteger(expires)) {
    return { ok: false, error: "Signature-Input requires integer created and expires parameters" };
  }
  if (!params.keyid || !params.nonce) {
    return { ok: false, error: "Signature-Input requires keyid and nonce parameters" };
  }

  return {
    ok: true,
    label,
    components,
    alg: (params.alg ?? "").toLowerCase(),
    created,
    expires,
    keyid: params.keyid,
    nonce: params.nonce,
    tag: params.tag ?? "",
    rawParams,
  };
}

/**
 * Parse RFC 9421 Signature header (e.g. sig1=:<base64>:).
 * @param {string | null | undefined} headerValue
 * @param {string} expectedLabel
 * @returns {{ ok: true, label: string, base64: string, signatureBytes: Uint8Array } | { ok: false, error: string }}
 */
export function parseSignatureHeader(headerValue, expectedLabel) {
  if (typeof headerValue !== "string" || headerValue.trim().length === 0) {
    return { ok: false, error: "Missing Signature header" };
  }
  const trimmed = headerValue.trim();
  const eqIdx = trimmed.indexOf("=");
  if (eqIdx <= 0) {
    return { ok: false, error: "Malformed Signature header" };
  }
  const label = trimmed.slice(0, eqIdx).trim();
  if (label !== expectedLabel) {
    return { ok: false, error: `Signature label "${label}" does not match Signature-Input label "${expectedLabel}"` };
  }
  const value = trimmed.slice(eqIdx + 1).trim();
  if (!value.startsWith(":") || !value.endsWith(":") || value.length < 3) {
    return { ok: false, error: "Signature value must be an RFC 8941 byte sequence (:base64:)" };
  }
  const b64 = value.slice(1, -1);
  try {
    const bytes = base64ToBytes(b64);
    if (bytes.byteLength !== 64) {
      return { ok: false, error: `Ed25519 signature must be 64 bytes (got ${bytes.byteLength})` };
    }
    return { ok: true, label, base64: b64, signatureBytes: bytes };
  } catch {
    return { ok: false, error: "Signature byte sequence is not valid base64" };
  }
}

/**
 * Generate a WebCrypto Ed25519 keypair with RFC 7638 thumbprint kid.
 * @param {{ extractable?: boolean }} [options]
 * @returns {Promise<{
 *   keyPair: CryptoKeyPair,
 *   publicJwk: JsonWebKey & { kty: "OKP", crv: "Ed25519", x: string, use: "sig", alg: "EdDSA", kid: string },
 *   privateJwk: (JsonWebKey & { d?: string }) | null,
 *   kid: string
 * }>}
 */
export async function generateEd25519KeyPair(options = {}) {
  const extractable = options.extractable ?? true;
  const generated = /** @type {CryptoKeyPair} */ (
    await crypto.subtle.generateKey({ name: "Ed25519" }, extractable, ["sign", "verify"])
  );
  const exportedPub = /** @type {JsonWebKey} */ (
    await crypto.subtle.exportKey("jwk", generated.publicKey)
  );
  const kid = await computeJwkThumbprint({
    kty: exportedPub.kty,
    crv: exportedPub.crv,
    x: exportedPub.x,
  });
  const publicJwk = {
    kty: /** @type {"OKP"} */ ("OKP"),
    crv: /** @type {"Ed25519"} */ ("Ed25519"),
    x: /** @type {string} */ (exportedPub.x),
    use: /** @type {"sig"} */ ("sig"),
    alg: /** @type {"EdDSA"} */ ("EdDSA"),
    kid,
  };
  let privateJwk = null;
  if (extractable) {
    privateJwk = /** @type {JsonWebKey} */ (
      await crypto.subtle.exportKey("jwk", generated.privateKey)
    );
  }
  return { keyPair: generated, publicJwk, privateJwk, kid };
}

/**
 * Import an Ed25519 public JWK for WebCrypto verification.
 * @param {JsonWebKey} publicJwk
 * @returns {Promise<CryptoKey>}
 */
export async function importEd25519PublicJwk(publicJwk) {
  return crypto.subtle.importKey(
    "jwk",
    {
      kty: "OKP",
      crv: "Ed25519",
      x: publicJwk.x,
      ext: true,
    },
    { name: "Ed25519" },
    true,
    ["verify"]
  );
}

/**
 * Import an Ed25519 private JWK for WebCrypto signing.
 * @param {JsonWebKey} privateJwk
 * @returns {Promise<CryptoKey>}
 */
export async function importEd25519PrivateJwk(privateJwk) {
  return crypto.subtle.importKey(
    "jwk",
    {
      kty: "OKP",
      crv: "Ed25519",
      x: privateJwk.x,
      d: privateJwk.d,
      ext: true,
    },
    { name: "Ed25519" },
    true,
    ["sign"]
  );
}

/**
 * Sign an HTTP request using RFC 9421 Web Bot Auth Ed25519.
 * @param {{
 *   privateKey: CryptoKey,
 *   keyid: string,
 *   authority: string,
 *   method: string,
 *   targetUri: string,
 *   signatureAgentUrl: string,
 *   components?: readonly string[],
 *   created?: number,
 *   expires?: number,
 *   nonce?: string,
 *   tag?: string,
 *   label?: string
 * }} opts
 * @returns {Promise<{
 *   label: string,
 *   signatureAgent: string,
 *   signatureInput: string,
 *   signature: string,
 *   signatureBase: string,
 *   signatureParams: string,
 *   nonce: string,
 *   created: number,
 *   expires: number,
 *   keyid: string,
 *   components: string[]
 * }>}
 */
export async function signEd25519Request(opts) {
  const label = opts.label ?? "sig1";
  const components = [...(opts.components ?? DEFAULT_COVERED_COMPONENTS)];
  const nowSec = Math.floor(Date.now() / 1000);
  const created = opts.created ?? nowSec;
  const expires = opts.expires ?? created + 120;
  const nonce = opts.nonce ?? generateNonce(24);
  const tag = opts.tag ?? WEB_BOT_AUTH_TAG;
  const signatureAgent = formatSignatureAgentHeader(opts.signatureAgentUrl);
  const signatureParams = buildSignatureParams({
    components,
    alg: "ed25519",
    created,
    expires,
    keyid: opts.keyid,
    nonce,
    tag,
  });
  const parsedUrl = new URL(opts.targetUri);
  const signatureBase = buildSignatureBase({
    components,
    authority: opts.authority,
    method: opts.method,
    targetUri: opts.targetUri,
    path: parsedUrl.pathname,
    signatureAgent,
    signatureParams,
  });
  const sigBuf = await crypto.subtle.sign(
    { name: "Ed25519" },
    opts.privateKey,
    TEXT_ENCODER.encode(signatureBase)
  );
  const sigB64 = bytesToBase64(new Uint8Array(sigBuf));
  return {
    label,
    signatureAgent,
    signatureInput: `${label}=${signatureParams}`,
    signature: `${label}=:${sigB64}:`,
    signatureBase,
    signatureParams,
    nonce,
    created,
    expires,
    keyid: opts.keyid,
    components,
  };
}

/**
 * Verify raw Ed25519 signature bytes against a signature base string and public JWK.
 * @param {{
 *   publicJwk: JsonWebKey,
 *   signatureBase: string,
 *   signatureBytes: Uint8Array
 * }} opts
 * @returns {Promise<boolean>}
 */
export async function verifyEd25519SignatureBase(opts) {
  const pubKey = await importEd25519PublicJwk(opts.publicJwk);
  const bytesCopy = new Uint8Array(opts.signatureBytes.byteLength);
  bytesCopy.set(opts.signatureBytes);
  return crypto.subtle.verify(
    { name: "Ed25519" },
    pubKey,
    bytesCopy,
    TEXT_ENCODER.encode(opts.signatureBase)
  );
}

/**
 * Verify a /.well-known/http-message-signatures-directory response's self-signature.
 * @param {{
 *   authority: string,
 *   signatureInputHeader: string | null,
 *   signatureHeader: string | null,
 *   directoryBody: { keys?: Array<JsonWebKey & { kid?: string }> }
 * }} opts
 * @returns {Promise<{
 *   valid: boolean,
 *   keyid: string | null,
 *   keyCount: number,
 *   reason: string,
 *   signatureBase: string | null
 * }>}
 */
export async function verifyDirectoryResponse(opts) {
  const keys = Array.isArray(opts.directoryBody?.keys) ? opts.directoryBody.keys : [];
  const parsedInput = parseSignatureInputHeader(opts.signatureInputHeader);
  if (!parsedInput.ok) {
    return { valid: false, keyid: null, keyCount: keys.length, reason: parsedInput.error, signatureBase: null };
  }
  if (parsedInput.alg !== "ed25519") {
    return { valid: false, keyid: parsedInput.keyid, keyCount: keys.length, reason: "Directory alg must be ed25519", signatureBase: null };
  }
  if (parsedInput.tag !== DIRECTORY_TAG) {
    return { valid: false, keyid: parsedInput.keyid, keyCount: keys.length, reason: `Unexpected directory tag: ${parsedInput.tag}`, signatureBase: null };
  }
  const parsedSig = parseSignatureHeader(opts.signatureHeader, parsedInput.label);
  if (!parsedSig.ok) {
    return { valid: false, keyid: parsedInput.keyid, keyCount: keys.length, reason: parsedSig.error, signatureBase: null };
  }
  const matchedKey = keys.find((k) => k.kid === parsedInput.keyid);
  if (!matchedKey) {
    return { valid: false, keyid: parsedInput.keyid, keyCount: keys.length, reason: "Signing keyid not found in directory keys[]", signatureBase: null };
  }
  const computedThumbprint = await computeJwkThumbprint({
    kty: matchedKey.kty,
    crv: matchedKey.crv,
    x: matchedKey.x,
  });
  if (computedThumbprint !== parsedInput.keyid) {
    return { valid: false, keyid: parsedInput.keyid, keyCount: keys.length, reason: "Directory JWK RFC 7638 thumbprint mismatch", signatureBase: null };
  }
  const signatureBase = buildSignatureBase({
    components: parsedInput.components,
    authority: opts.authority,
    signatureParams: parsedInput.rawParams,
  });
  const ok = await verifyEd25519SignatureBase({
    publicJwk: matchedKey,
    signatureBase,
    signatureBytes: parsedSig.signatureBytes,
  });
  return {
    valid: ok,
    keyid: parsedInput.keyid,
    keyCount: keys.length,
    reason: ok ? "Verified RFC 9421 Ed25519 directory self-signature and RFC 7638 thumbprint" : "Directory Ed25519 signature verification failed",
    signatureBase,
  };
}
