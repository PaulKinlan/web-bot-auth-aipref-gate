export declare const WEB_BOT_AUTH_TAG: "web-bot-auth";
export declare const DIRECTORY_TAG: "http-message-signatures-directory";
export declare const DEFAULT_COVERED_COMPONENTS: readonly [
  "@authority",
  "signature-agent",
  "@method",
  "@target-uri"
];
export declare const MINIMAL_COVERED_COMPONENTS: readonly [
  "@authority",
  "signature-agent"
];

export interface Ed25519PublicJwk extends JsonWebKey {
  kty: "OKP";
  crv: "Ed25519";
  x: string;
  use: "sig";
  alg: "EdDSA";
  kid: string;
}

export interface ParsedSignatureInputOk {
  ok: true;
  label: string;
  components: string[];
  alg: string;
  created: number;
  expires: number;
  keyid: string;
  nonce: string;
  tag: string;
  rawParams: string;
}

export interface ParsedSignatureError {
  ok: false;
  error: string;
}

export type ParsedSignatureInput = ParsedSignatureInputOk | ParsedSignatureError;

export interface ParsedSignatureOk {
  ok: true;
  label: string;
  base64: string;
  signatureBytes: Uint8Array;
}

export type ParsedSignature = ParsedSignatureOk | ParsedSignatureError;

export interface SignedRequestArtifacts {
  label: string;
  signatureAgent: string;
  signatureInput: string;
  signature: string;
  signatureBase: string;
  signatureParams: string;
  nonce: string;
  created: number;
  expires: number;
  keyid: string;
  components: string[];
}

export declare function bytesToBase64(bytes: Uint8Array): string;
export declare function base64ToBytes(base64: string): Uint8Array;
export declare function bytesToBase64Url(bytes: Uint8Array): string;
export declare function base64UrlToBytes(b64url: string): Uint8Array;
export declare function generateNonce(byteLength?: number): string;
export declare function computeJwkThumbprint(jwk: {
  kty?: string;
  crv?: string;
  x?: string;
}): Promise<string>;
export declare function formatSignatureAgentHeader(directoryUrl: string): string;
export declare function parseSignatureAgentHeader(
  headerValue: string | null | undefined
): string | null;
export declare function buildSignatureParams(params: {
  components: readonly string[];
  alg?: string;
  created: number;
  expires: number;
  keyid: string;
  nonce: string;
  tag?: string;
}): string;
export declare function buildSignatureBase(input: {
  components: readonly string[];
  authority: string;
  method?: string;
  targetUri?: string;
  path?: string;
  signatureAgent?: string;
  signatureParams: string;
}): string;
export declare function parseSignatureInputHeader(
  headerValue: string | null | undefined
): ParsedSignatureInput;
export declare function parseSignatureHeader(
  headerValue: string | null | undefined,
  expectedLabel: string
): ParsedSignature;
export declare function generateEd25519KeyPair(options?: {
  extractable?: boolean;
}): Promise<{
  keyPair: CryptoKeyPair;
  publicJwk: Ed25519PublicJwk;
  privateJwk: (JsonWebKey & { d?: string }) | null;
  kid: string;
}>;
export declare function importEd25519PublicJwk(
  publicJwk: JsonWebKey
): Promise<CryptoKey>;
export declare function importEd25519PrivateJwk(
  privateJwk: JsonWebKey
): Promise<CryptoKey>;
export declare function signEd25519Request(opts: {
  privateKey: CryptoKey;
  keyid: string;
  authority: string;
  method: string;
  targetUri: string;
  signatureAgentUrl: string;
  components?: readonly string[];
  created?: number;
  expires?: number;
  nonce?: string;
  tag?: string;
  label?: string;
}): Promise<SignedRequestArtifacts>;
export declare function verifyEd25519SignatureBase(opts: {
  publicJwk: JsonWebKey;
  signatureBase: string;
  signatureBytes: Uint8Array;
}): Promise<boolean>;
export declare function verifyDirectoryResponse(opts: {
  authority: string;
  signatureInputHeader: string | null;
  signatureHeader: string | null;
  directoryBody: { keys?: Array<JsonWebKey & { kid?: string }> };
}): Promise<{
  valid: boolean;
  keyid: string | null;
  keyCount: number;
  reason: string;
  signatureBase: string | null;
}>;
