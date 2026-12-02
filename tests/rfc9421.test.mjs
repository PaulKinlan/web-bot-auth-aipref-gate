import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  DEFAULT_COVERED_COMPONENTS,
  MINIMAL_COVERED_COMPONENTS,
  computeJwkThumbprint,
  formatSignatureAgentHeader,
  generateEd25519KeyPair,
  parseSignatureAgentHeader,
  parseSignatureHeader,
  parseSignatureInputHeader,
  signDirectoryPayload,
  signEd25519Request,
  verifyDirectoryResponse,
  verifyIncomingBotRequest,
} from "../src/rfc9421.ts";

describe("RFC 9421 Ed25519 Web Bot Auth", () => {
  it("computes deterministic RFC 7638 thumbprints and parses Signature-Agent", async () => {
    const kp = await generateEd25519KeyPair({ extractable: true });
    const thumb = await computeJwkThumbprint(kp.publicJwk);
    assert.equal(thumb, kp.kid);
    assert.match(thumb, /^[A-Za-z0-9_-]{43}$/);

    const formatted = formatSignatureAgentHeader(
      "https://example.test/.well-known/http-message-signatures-directory"
    );
    assert.equal(
      formatted,
      '"https://example.test/.well-known/http-message-signatures-directory"'
    );
    assert.equal(
      parseSignatureAgentHeader(formatted),
      "https://example.test/.well-known/http-message-signatures-directory"
    );
    assert.equal(parseSignatureAgentHeader("https://unquoted.example"), null);
  });

  it("signs and verifies a request covering full components and minimal components", async () => {
    const origin = "https://gate.example";
    const dirUrl = `${origin}/.well-known/http-message-signatures-directory`;
    const kp = await generateEd25519KeyPair({ extractable: true });
    const nowSec = 1764667200;

    for (const components of [DEFAULT_COVERED_COMPONENTS, MINIMAL_COVERED_COMPONENTS]) {
      const targetUri = `${origin}/protected/article`;
      const signed = await signEd25519Request({
        privateKey: kp.keyPair.privateKey,
        keyid: kp.kid,
        authority: "gate.example",
        method: "GET",
        targetUri,
        signatureAgentUrl: dirUrl,
        components,
        created: nowSec,
        expires: nowSec + 120,
      });

      const parsedInput = parseSignatureInputHeader(signed.signatureInput);
      assert.equal(parsedInput.ok, true);
      if (parsedInput.ok) {
        assert.deepEqual(parsedInput.components, [...components]);
        assert.equal(parsedInput.alg, "ed25519");
        assert.equal(parsedInput.tag, "web-bot-auth");
        const parsedSig = parseSignatureHeader(signed.signature, parsedInput.label);
        assert.equal(parsedSig.ok, true);
      }

      const req = new Request(targetUri, {
        method: "GET",
        headers: {
          "Signature-Agent": signed.signatureAgent,
          "Signature-Input": signed.signatureInput,
          Signature: signed.signature,
        },
      });

      const result = await verifyIncomingBotRequest({
        request: req,
        expectedOrigin: origin,
        trustedDirectoryKeys: [
          { kid: kp.kid, label: "test-bot", publicJwk: kp.publicJwk },
        ],
        nowSec: nowSec + 5,
      });

      assert.equal(result.ok, true);
      if (result.ok) {
        assert.equal(result.keyid, kp.kid);
        assert.equal(result.nonce, signed.nonce);
      }
    }
  });

  it("rejects tampered @authority and path mismatch with 401 SIG_INVALID", async () => {
    const origin = "https://gate.example";
    const dirUrl = `${origin}/.well-known/http-message-signatures-directory`;
    const kp = await generateEd25519KeyPair({ extractable: true });
    const nowSec = 1764667200;

    const forged = await signEd25519Request({
      privateKey: kp.keyPair.privateKey,
      keyid: kp.kid,
      authority: "spoofed-host.invalid",
      method: "GET",
      targetUri: `${origin}/protected/article`,
      signatureAgentUrl: dirUrl,
      created: nowSec,
      expires: nowSec + 120,
    });

    const req = new Request(`${origin}/protected/ai-dataset`, {
      method: "GET",
      headers: {
        "Signature-Agent": forged.signatureAgent,
        "Signature-Input": forged.signatureInput,
        Signature: forged.signature,
      },
    });

    const result = await verifyIncomingBotRequest({
      request: req,
      expectedOrigin: origin,
      trustedDirectoryKeys: [
        { kid: kp.kid, label: "test-bot", publicJwk: kp.publicJwk },
      ],
      nowSec: nowSec + 2,
    });

    assert.equal(result.ok, false);
    if (!result.ok) {
      assert.equal(result.httpStatus, 401);
      assert.equal(result.code, "SIG_INVALID");
    }
  });

  it("rejects unlisted rogue Signature-Agent directory with 403 KEY_UNTRUSTED", async () => {
    const origin = "https://gate.example";
    const rogueDirUrl = `${origin}/.well-known/rogue-bot-directory`;
    const trustedKp = await generateEd25519KeyPair({ extractable: true });
    const rogueKp = await generateEd25519KeyPair({ extractable: true });
    const nowSec = 1764667200;

    const signed = await signEd25519Request({
      privateKey: rogueKp.keyPair.privateKey,
      keyid: rogueKp.kid,
      authority: "gate.example",
      method: "GET",
      targetUri: `${origin}/protected/article`,
      signatureAgentUrl: rogueDirUrl,
      created: nowSec,
      expires: nowSec + 120,
    });

    const req = new Request(`${origin}/protected/article`, {
      method: "GET",
      headers: {
        "Signature-Agent": signed.signatureAgent,
        "Signature-Input": signed.signatureInput,
        Signature: signed.signature,
      },
    });

    const result = await verifyIncomingBotRequest({
      request: req,
      expectedOrigin: origin,
      trustedDirectoryKeys: [
        { kid: trustedKp.kid, label: "trusted", publicJwk: trustedKp.publicJwk },
      ],
      rogueDirectoryKeys: [
        { kid: rogueKp.kid, label: "rogue", publicJwk: rogueKp.publicJwk },
      ],
      nowSec: nowSec + 2,
    });

    assert.equal(result.ok, false);
    if (!result.ok) {
      assert.equal(result.httpStatus, 403);
      assert.equal(result.code, "KEY_UNTRUSTED");
    }
  });

  it("rejects expired timestamps with 401 SIG_EXPIRED and missing headers with 401 MISSING_SIGNATURE", async () => {
    const origin = "https://gate.example";
    const dirUrl = `${origin}/.well-known/http-message-signatures-directory`;
    const kp = await generateEd25519KeyPair({ extractable: true });
    const nowSec = 1764667200;

    const missing = await verifyIncomingBotRequest({
      request: new Request(`${origin}/protected/article`),
      expectedOrigin: origin,
      trustedDirectoryKeys: [
        { kid: kp.kid, label: "trusted", publicJwk: kp.publicJwk },
      ],
      nowSec,
    });
    assert.equal(missing.ok, false);
    if (!missing.ok) {
      assert.equal(missing.httpStatus, 401);
      assert.equal(missing.code, "MISSING_SIGNATURE");
    }

    const expiredSig = await signEd25519Request({
      privateKey: kp.keyPair.privateKey,
      keyid: kp.kid,
      authority: "gate.example",
      method: "GET",
      targetUri: `${origin}/protected/article`,
      signatureAgentUrl: dirUrl,
      created: nowSec - 600,
      expires: nowSec - 300,
    });

    const expiredRes = await verifyIncomingBotRequest({
      request: new Request(`${origin}/protected/article`, {
        headers: {
          "Signature-Agent": expiredSig.signatureAgent,
          "Signature-Input": expiredSig.signatureInput,
          Signature: expiredSig.signature,
        },
      }),
      expectedOrigin: origin,
      trustedDirectoryKeys: [
        { kid: kp.kid, label: "trusted", publicJwk: kp.publicJwk },
      ],
      nowSec,
    });
    assert.equal(expiredRes.ok, false);
    if (!expiredRes.ok) {
      assert.equal(expiredRes.httpStatus, 401);
      assert.equal(expiredRes.code, "SIG_EXPIRED");
    }
  });

  it("self-signs and cryptographically verifies /.well-known/http-message-signatures-directory", async () => {
    const kp = await generateEd25519KeyPair({ extractable: true });
    assert.ok(kp.privateJwk);

    const signed = await signDirectoryPayload({
      authority: "gate.example",
      signingPrivateJwk: kp.privateJwk,
      signingKid: kp.kid,
      keys: [kp.publicJwk],
      nowSec: 1764667200,
    });

    const verified = await verifyDirectoryResponse({
      authority: "gate.example",
      signatureInputHeader: signed.signatureInput,
      signatureHeader: signed.signature,
      directoryBody: signed.body,
    });
    assert.equal(verified.valid, true);
    assert.equal(verified.keyid, kp.kid);

    const wrongHost = await verifyDirectoryResponse({
      authority: "other.example",
      signatureInputHeader: signed.signatureInput,
      signatureHeader: signed.signature,
      directoryBody: signed.body,
    });
    assert.equal(wrongHost.valid, false);
  });
});
