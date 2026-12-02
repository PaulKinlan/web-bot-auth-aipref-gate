import {
  DEFAULT_COVERED_COMPONENTS,
  MINIMAL_COVERED_COMPONENTS,
  bytesToBase64Url,
  generateEd25519KeyPair,
  signEd25519Request,
  verifyDirectoryResponse,
} from "/lib/rfc9421-shared.js";
import {
  BOT_PURPOSES,
  DEMO_VALID_RSL_TOKEN,
  PROTECTED_RESOURCES,
  buildRslDescriptor,
  cloneResourcePolicy,
  evaluatePolicyMatrix,
  formatContentSignalHeader,
  formatContentUsageHeader,
  getProtectedResource,
  renderRobotsTxt,
} from "/lib/policy-matrix.js";
import { highlightElement } from "/lib/syntax-highlight.js";

// Embed chrome collapse + rAF ResizeObserver height reporting for aifoc.us/labs/
const isEmbedMode = new URLSearchParams(window.location.search).get("embed") === "1";
if (isEmbedMode) {
  document.documentElement.dataset.embed = "1";
}

if (window.parent !== window || isEmbedMode) {
  let lastPostedHeight = 0;
  let heightRaf = 0;
  const postHeight = () => {
    heightRaf = 0;
    const height = Math.ceil(document.documentElement.scrollHeight);
    if (Math.abs(height - lastPostedHeight) >= 4) {
      lastPostedHeight = height;
      window.parent.postMessage({ type: "aifocus:lab-height", height }, "*");
    }
  };
  const scheduleHeightPost = () => {
    if (!heightRaf) {
      heightRaf = window.requestAnimationFrame(postHeight);
    }
  };
  if (typeof ResizeObserver === "function" && document.body) {
    const observer = new ResizeObserver(scheduleHeightPost);
    observer.observe(document.body);
  }
  window.addEventListener("load", scheduleHeightPost);
  scheduleHeightPost();
}

const TEXT_ENCODER = new TextEncoder();

const state = {
  trustedKey: null,
  rogueKey: null,
  trustedDirectoryUrl: `${window.location.origin}/.well-known/http-message-signatures-directory`,
  rogueDirectoryUrl: `${window.location.origin}/.well-known/rogue-bot-directory`,
  lastCapturedRequest: null,
  policyMode: "restrictive-intersection",
  editedPolicies: new Map(
    PROTECTED_RESOURCES.map((r) => [r.id, cloneResourcePolicy(r.defaultPolicy)])
  ),
  attackResults: new Map(),
};

const dom = {
  keyStatusPill: document.getElementById("key-status-pill"),
  dirStatusPill: document.getElementById("dir-status-pill"),
  doStatusPill: document.getElementById("do-status-pill"),
  tryFeedback: document.getElementById("try-feedback"),
  tryStep1Btn: document.getElementById("try-step-1"),
  tryStep2Btn: document.getElementById("try-step-2"),
  tryStep3Btn: document.getElementById("try-step-3"),
  runAllAttacksBtn: document.getElementById("run-all-attacks-btn"),
  attackSummaryPill: document.getElementById("attack-summary-pill"),
  attack1Btn: document.getElementById("attack-1-btn"),
  attack2Btn: document.getElementById("attack-2-btn"),
  attack3Btn: document.getElementById("attack-3-btn"),
  attack4Btn: document.getElementById("attack-4-btn"),
  attack5Btn: document.getElementById("attack-5-btn"),
  attackResultsTbody: document.getElementById("attack-results-tbody"),
  rotateKeyBtn: document.getElementById("rotate-key-btn"),
  verifyDirBtn: document.getElementById("verify-dir-btn"),
  trustedKidDisplay: document.getElementById("trusted-kid-display"),
  rogueKidDisplay: document.getElementById("rogue-kid-display"),
  signerForm: document.getElementById("signer-form"),
  reqResource: document.getElementById("req-resource"),
  reqPurpose: document.getElementById("req-purpose"),
  reqComponents: document.getElementById("req-components"),
  reqKeyProfile: document.getElementById("req-key-profile"),
  reqRslToken: document.getElementById("req-rsl-token"),
  replayLastBtn: document.getElementById("replay-last-btn"),
  probeStatusPill: document.getElementById("probe-status-pill"),
  probeMetaLabel: document.getElementById("probe-meta-label"),
  latSign: document.getElementById("lat-sign"),
  latVerify: document.getElementById("lat-verify"),
  latReplay: document.getElementById("lat-replay"),
  latEdge: document.getElementById("lat-edge"),
  latRtt: document.getElementById("lat-rtt"),
  probeHeadersGrid: document.getElementById("probe-headers-grid"),
  probeResponseBody: document.getElementById("probe-response-body"),
  refreshDoBtn: document.getElementById("refresh-do-btn"),
  resetDoBtn: document.getElementById("reset-do-btn"),
  statAllowed: document.getElementById("stat-allowed"),
  statReplay: document.getElementById("stat-replay"),
  statSigFail: document.getElementById("stat-sig-fail"),
  statUntrusted: document.getElementById("stat-untrusted"),
  statPolicy: document.getElementById("stat-policy"),
  noncesTbody: document.getElementById("nonces-tbody"),
  policyResourceLabel: document.getElementById("policy-resource-label"),
  resetPolicyBtn: document.getElementById("reset-policy-btn"),
  testPolicyLiveBtn: document.getElementById("test-policy-live-btn"),
  policyModeSelect: document.getElementById("policy-mode-select"),
  polRobots: document.getElementById("pol-robots"),
  polCuAiInput: document.getElementById("pol-cu-ai-input"),
  polCuTrainAi: document.getElementById("pol-cu-train-ai"),
  polCuSearch: document.getElementById("pol-cu-search"),
  polCsAiInput: document.getElementById("pol-cs-ai-input"),
  polCsTrainAi: document.getElementById("pol-cs-train-ai"),
  polCsSearch: document.getElementById("pol-cs-search"),
  polRslAiInput: document.getElementById("pol-rsl-ai-input"),
  polRslTrainAi: document.getElementById("pol-rsl-train-ai"),
  polRslSearch: document.getElementById("pol-rsl-search"),
  polRslPayment: document.getElementById("pol-rsl-payment"),
  policyMatrixTbody: document.getElementById("policy-matrix-tbody"),
  policyConflictsBox: document.getElementById("policy-conflicts-box"),
  policyHeadersPreview: document.getElementById("policy-headers-preview"),
  wireCountLabel: document.getElementById("wire-count-label"),
  wireTraceOutput: document.getElementById("wire-trace-output"),
  directoryVerifyBadge: document.getElementById("directory-verify-badge"),
  reloadDirectoryBtn: document.getElementById("reload-directory-btn"),
  directoryJsonOutput: document.getElementById("directory-json-output"),
  robotsRslOutput: document.getElementById("robots-rsl-output"),
  doEventsOutput: document.getElementById("do-events-output"),
};

function setPill(el, text, variant) {
  if (!el) return;
  el.textContent = text;
  el.className = `pill pill-${variant}`;
}

function setCode(el, text, lang = "auto") {
  if (!el) return;
  highlightElement(el, text, lang);
}

function encodePolicyOverride(policy) {
  return bytesToBase64Url(TEXT_ENCODER.encode(JSON.stringify(policy)));
}

function getCurrentResourceId() {
  return dom.reqResource ? dom.reqResource.value : "article";
}

function getCurrentPolicy() {
  const id = getCurrentResourceId();
  return state.editedPolicies.get(id) ?? cloneResourcePolicy(PROTECTED_RESOURCES[0].defaultPolicy);
}

async function enrollBrowserKeys() {
  setPill(dom.keyStatusPill, "Ed25519: Generating…", "warn");
  const [trusted, rogue] = await Promise.all([
    generateEd25519KeyPair({ extractable: false }),
    generateEd25519KeyPair({ extractable: false }),
  ]);
  state.trustedKey = trusted;
  state.rogueKey = rogue;
  if (dom.trustedKidDisplay) dom.trustedKidDisplay.textContent = trusted.kid;
  if (dom.rogueKidDisplay) dom.rogueKidDisplay.textContent = rogue.kid;

  const [resTrusted, resRogue] = await Promise.all([
    fetch("/api/directory/enroll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        publicJwk: trusted.publicJwk,
        label: "browser-webcrypto-crawler",
        trusted: true,
      }),
    }),
    fetch("/api/directory/enroll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        publicJwk: rogue.publicJwk,
        label: "browser-rogue-crawler",
        trusted: false,
      }),
    }),
  ]);

  if (!resTrusted.ok || !resRogue.ok) {
    setPill(dom.keyStatusPill, "Ed25519: Enroll Failed", "danger");
    throw new Error("Failed to enroll browser Ed25519 public JWKs");
  }

  const trustedData = await resTrusted.json();
  const rogueData = await resRogue.json();
  state.trustedDirectoryUrl = trustedData.directoryUrl;
  state.rogueDirectoryUrl = rogueData.directoryUrl;
  setPill(dom.keyStatusPill, `Ed25519: ${trusted.kid.slice(0, 10)}…`, "ok");
}

async function fetchAndVerifyDirectory() {
  setPill(dom.dirStatusPill, "Directory: Verifying…", "warn");
  const res = await fetch("/.well-known/http-message-signatures-directory", {
    cache: "no-store",
  });
  const sigInput = res.headers.get("Signature-Input");
  const sig = res.headers.get("Signature");
  const body = await res.json();

  const verification = await verifyDirectoryResponse({
    authority: window.location.host,
    signatureInputHeader: sigInput,
    signatureHeader: sig,
    directoryBody: body,
  });

  if (verification.valid) {
    setPill(dom.dirStatusPill, `Directory: Verified (${verification.keyCount} keys)`, "ok");
    setPill(dom.directoryVerifyBadge, `VALID Ed25519 · kid=${verification.keyid.slice(0, 12)}…`, "ok");
  } else {
    setPill(dom.dirStatusPill, "Directory: Sig Invalid", "danger");
    setPill(dom.directoryVerifyBadge, `INVALID: ${verification.reason}`, "danger");
  }

  const displayPayload = {
    endpoint: "/.well-known/http-message-signatures-directory",
    contentType: res.headers.get("Content-Type"),
    signatureInput: sigInput,
    signature: sig,
    browserWebCryptoVerification: verification,
    directoryBody: body,
  };
  setCode(dom.directoryJsonOutput, JSON.stringify(displayPayload, null, 2), "json");
  return verification;
}

async function fetchRobotsAndRsl() {
  const [robotsRes, rslRes] = await Promise.all([
    fetch("/robots.txt", { cache: "no-store" }),
    fetch("/rsl.json?format=xml", { cache: "no-store" }),
  ]);
  const [robotsText, rslXml] = await Promise.all([robotsRes.text(), rslRes.text()]);
  const combined = [
    "# GET /robots.txt",
    robotsText.trim(),
    "",
    "# GET /rsl.json?format=xml (RSL 1.0 XML Descriptor)",
    rslXml.trim(),
  ].join("\n");
  setCode(dom.robotsRslOutput, combined, "wire");
}

function renderDoState(snapshot) {
  if (!snapshot || !snapshot.stats) return;
  const s = snapshot.stats;
  if (dom.statAllowed) dom.statAllowed.textContent = String(s.verifiedAllowed ?? 0);
  if (dom.statReplay) dom.statReplay.textContent = String(s.rejectedReplay ?? 0);
  if (dom.statSigFail) {
    dom.statSigFail.textContent = String(
      (s.rejectedSigInvalid ?? 0) + (s.rejectedSigExpired ?? 0) + (s.rejectedMissingSig ?? 0)
    );
  }
  if (dom.statUntrusted) dom.statUntrusted.textContent = String(s.rejectedKeyUntrusted ?? 0);
  if (dom.statPolicy) {
    dom.statPolicy.textContent = String(
      (s.rejectedAiprefDenied ?? 0) + (s.rejectedLicenseRequired ?? 0)
    );
  }

  const activeNonces = Array.isArray(snapshot.activeNonces) ? snapshot.activeNonces : [];
  if (dom.noncesTbody) {
    dom.noncesTbody.replaceChildren();
    if (activeNonces.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 4;
      td.className = "mono-label";
      td.textContent = "No active nonces in sliding window.";
      tr.appendChild(td);
      dom.noncesTbody.appendChild(tr);
    } else {
      const nowSec = Math.floor(Date.now() / 1000);
      for (const row of activeNonces.slice(0, 10)) {
        const tr = document.createElement("tr");
        const tdNonce = document.createElement("td");
        tdNonce.textContent = `${row.nonce.slice(0, 14)}…`;
        const tdKid = document.createElement("td");
        tdKid.textContent = `${row.kid.slice(0, 10)}…`;
        const tdPath = document.createElement("td");
        tdPath.textContent = row.resourcePath;
        const tdExp = document.createElement("td");
        const remaining = Math.max(0, row.expiresTs - nowSec);
        tdExp.textContent = `${remaining}s`;
        tr.append(tdNonce, tdKid, tdPath, tdExp);
        dom.noncesTbody.appendChild(tr);
      }
    }
  }

  const events = Array.isArray(snapshot.events) ? snapshot.events : [];
  if (dom.wireCountLabel) {
    dom.wireCountLabel.textContent = `${events.length} DO audit events (${activeNonces.length} active nonces)`;
  }
  setCode(dom.doEventsOutput, JSON.stringify(events.slice(0, 12), null, 2), "json");
  setPill(
    dom.doStatusPill,
    `ReplayGuard DO: ${s.verifiedAllowed} ok / ${s.totalRejected} rej`,
    "ok"
  );
}

async function refreshDoState() {
  const res = await fetch("/api/gate/state", { cache: "no-store" });
  if (!res.ok) {
    setPill(dom.doStatusPill, "ReplayGuard DO: Error", "danger");
    return null;
  }
  const data = await res.json();
  renderDoState(data);
  return data;
}

function syncPolicyEditorFromState() {
  const id = getCurrentResourceId();
  const def = getProtectedResource(id) ?? PROTECTED_RESOURCES[0];
  const policy = getCurrentPolicy();
  if (dom.policyResourceLabel) dom.policyResourceLabel.textContent = def.path;
  if (dom.policyModeSelect) dom.policyModeSelect.value = state.policyMode;
  if (dom.polRobots) dom.polRobots.value = policy.robots;
  if (dom.polCuAiInput) dom.polCuAiInput.value = policy.contentUsage["ai-input"];
  if (dom.polCuTrainAi) dom.polCuTrainAi.value = policy.contentUsage["train-ai"];
  if (dom.polCuSearch) dom.polCuSearch.value = policy.contentUsage.search;
  if (dom.polCsAiInput) dom.polCsAiInput.value = policy.contentSignal["ai-input"];
  if (dom.polCsTrainAi) dom.polCsTrainAi.value = policy.contentSignal["train-ai"];
  if (dom.polCsSearch) dom.polCsSearch.value = policy.contentSignal.search;
  if (dom.polRslAiInput) dom.polRslAiInput.value = policy.rsl.usage["ai-input"];
  if (dom.polRslTrainAi) dom.polRslTrainAi.value = policy.rsl.usage["train-ai"];
  if (dom.polRslSearch) dom.polRslSearch.value = policy.rsl.usage.search;
  if (dom.polRslPayment) dom.polRslPayment.value = policy.rsl.payment;
  renderPolicyMatrix();
}

function readPolicyEditorIntoState() {
  const id = getCurrentResourceId();
  const next = {
    robots: dom.polRobots.value,
    contentUsage: {
      "ai-input": dom.polCuAiInput.value,
      "train-ai": dom.polCuTrainAi.value,
      search: dom.polCuSearch.value,
    },
    contentSignal: {
      "ai-input": dom.polCsAiInput.value,
      "train-ai": dom.polCsTrainAi.value,
      search: dom.polCsSearch.value,
    },
    rsl: {
      payment: dom.polRslPayment.value,
      usage: {
        "ai-input": dom.polRslAiInput.value,
        "train-ai": dom.polRslTrainAi.value,
        search: dom.polRslSearch.value,
      },
    },
  };
  state.policyMode = dom.policyModeSelect.value;
  state.editedPolicies.set(id, next);
  renderPolicyMatrix();
}

function createVoteBadge(vote) {
  const span = document.createElement("span");
  span.className = `vote-badge ${
    vote === "allow"
      ? "vote-allow"
      : vote === "deny"
        ? "vote-deny"
        : vote === "licensed"
          ? "vote-licensed"
          : ""
  }`;
  span.textContent = vote;
  return span;
}

function renderPolicyMatrix() {
  const id = getCurrentResourceId();
  const def = getProtectedResource(id) ?? PROTECTED_RESOURCES[0];
  const policy = getCurrentPolicy();
  const hasValidLicenseToken = Boolean(dom.reqRslToken?.checked);
  const matrix = evaluatePolicyMatrix({
    resourcePath: def.path,
    policy,
    mode: state.policyMode,
    hasValidLicenseToken,
  });

  if (dom.policyMatrixTbody) {
    dom.policyMatrixTbody.replaceChildren();
    for (const purpose of BOT_PURPOSES) {
      const row = matrix[purpose];
      const tr = document.createElement("tr");

      const tdPurpose = document.createElement("td");
      const code = document.createElement("code");
      code.textContent = purpose;
      tdPurpose.appendChild(code);

      const tdRobots = document.createElement("td");
      tdRobots.appendChild(createVoteBadge(row.votes.robots));

      const tdCu = document.createElement("td");
      tdCu.appendChild(createVoteBadge(row.votes.contentUsage));

      const tdCs = document.createElement("td");
      tdCs.appendChild(createVoteBadge(row.votes.contentSignal));

      const tdRsl = document.createElement("td");
      tdRsl.appendChild(createVoteBadge(row.votes.rsl));

      const tdOutcome = document.createElement("td");
      const pill = document.createElement("span");
      pill.className = `pill ${
        row.httpStatus === 200
          ? "pill-ok"
          : row.httpStatus === 402
            ? "pill-warn"
            : "pill-danger"
      }`;
      pill.textContent = `${row.httpStatus} ${row.code}`;
      tdOutcome.appendChild(pill);

      tr.append(tdPurpose, tdRobots, tdCu, tdCs, tdRsl, tdOutcome);
      dom.policyMatrixTbody.appendChild(tr);
    }
  }

  if (dom.policyConflictsBox) {
    dom.policyConflictsBox.replaceChildren();
    const allConflicts = BOT_PURPOSES.flatMap((p) => matrix[p].conflicts);
    if (allConflicts.length === 0) {
      const div = document.createElement("div");
      div.className = "conflict-alert is-clean";
      div.textContent =
        "No signal contradictions detected across robots.txt, Content-Usage, Content-Signal, and RSL 1.0.";
      dom.policyConflictsBox.appendChild(div);
    } else {
      for (const c of allConflicts) {
        const div = document.createElement("div");
        div.className = `conflict-alert ${c.severity === "error" ? "is-error" : ""}`;
        const strong = document.createElement("strong");
        strong.textContent = `[${c.code} · ${c.purpose}] `;
        div.appendChild(strong);
        div.appendChild(document.createTextNode(`${c.summary} — ${c.resolution}`));
        dom.policyConflictsBox.appendChild(div);
      }
    }
  }

  const rsl = buildRslDescriptor(window.location.origin, [
    { path: def.path, title: def.title, policy },
  ]);
  const robotsSnippet = renderRobotsTxt([{ path: def.path, policy }], window.location.origin);
  const cuHeader = formatContentUsageHeader(policy.contentUsage) || "(unset)";
  const csHeader = formatContentSignalHeader(policy.contentSignal) || "(unset)";
  const previewText = [
    `# Resource: ${def.path} (Mode: ${state.policyMode})`,
    `Content-Usage: ${cuHeader}`,
    `Content-Signal: ${csHeader}`,
    `Link: </rsl.json>; rel="license"`,
    "",
    robotsSnippet.trim(),
    "",
    rsl.xml,
  ].join("\n");
  setCode(dom.policyHeadersPreview, previewText, "wire");
}

function renderProbeOutcome(result) {
  const { status, code, urlPath, headers, body, timing, wireText } = result;
  const variant = status === 200 ? "ok" : status === 402 ? "warn" : "danger";
  setPill(dom.probeStatusPill, `HTTP ${status} · ${code}`, variant);
  if (dom.probeMetaLabel) dom.probeMetaLabel.textContent = `GET ${urlPath}`;

  if (dom.latSign) dom.latSign.textContent = `${timing.clientSignMs.toFixed(2)} ms`;
  if (dom.latVerify) dom.latVerify.textContent = `${timing.edgeVerifyMs.toFixed(2)} ms`;
  if (dom.latReplay) dom.latReplay.textContent = `${timing.edgeReplayMs.toFixed(2)} ms`;
  if (dom.latEdge) dom.latEdge.textContent = `${timing.edgeTotalMs.toFixed(2)} ms`;
  if (dom.latRtt) dom.latRtt.textContent = `${timing.rttMs.toFixed(1)} ms`;

  if (dom.probeHeadersGrid) {
    dom.probeHeadersGrid.replaceChildren();
    const interesting = [
      "X-Bot-Auth-Status",
      "X-Bot-Purpose",
      "X-Policy-Mode",
      "X-Policy-Decision",
      "X-Policy-Conflicts",
      "Content-Usage",
      "Content-Signal",
      "Link",
      "Server-Timing",
    ];
    for (const name of interesting) {
      const val = headers.get(name);
      if (!val) continue;
      const chip = document.createElement("span");
      chip.className = "header-chip";
      chip.textContent = `${name}: ${val}`;
      dom.probeHeadersGrid.appendChild(chip);
    }
  }

  setCode(dom.probeResponseBody, JSON.stringify(body, null, 2), "json");
  setCode(dom.wireTraceOutput, wireText, "wire");
}

function formatWireTrace({
  method,
  requestUrl,
  reqHeaders,
  signatureBase,
  resStatus,
  resHeaders,
  body,
}) {
  const lines = [`> ${method} ${requestUrl} HTTP/2`];
  for (const [k, v] of Object.entries(reqHeaders)) {
    lines.push(`> ${k}: ${v}`);
  }
  if (signatureBase) {
    lines.push("", "# Client-Signed RFC 9421 Signature Base", signatureBase);
  }
  lines.push("", `< HTTP/2 ${resStatus}`);
  for (const h of [
    "X-Bot-Auth-Status",
    "X-Policy-Decision",
    "X-Policy-Mode",
    "X-Policy-Conflicts",
    "Content-Usage",
    "Content-Signal",
    "Link",
    "WWW-Authenticate",
    "Server-Timing",
  ]) {
    const val = resHeaders.get(h);
    if (val) lines.push(`< ${h}: ${val}`);
  }
  if (body?.auth?.reconstructedSignatureBase) {
    lines.push(
      "",
      "# Edge-Reconstructed RFC 9421 Signature Base",
      body.auth.reconstructedSignatureBase
    );
  }
  return lines.join("\n");
}

/**
 * Sign and send a live HTTP request to /protected/:resource.
 */
async function executeSignedFetch(options) {
  if (!state.trustedKey || !state.rogueKey) {
    await enrollBrowserKeys();
  }
  const resourceId = options.resourceId ?? getCurrentResourceId();
  const def = getProtectedResource(resourceId) ?? PROTECTED_RESOURCES[0];
  const purpose = options.purpose ?? (dom.reqPurpose ? dom.reqPurpose.value : "ai-input");
  const policyMode = options.policyMode ?? state.policyMode;
  const keyProfile = options.keyProfile ?? (dom.reqKeyProfile ? dom.reqKeyProfile.value : "trusted");
  const components =
    options.components ??
    (dom.reqComponents?.value === "minimal"
      ? MINIMAL_COVERED_COMPONENTS
      : DEFAULT_COVERED_COMPONENTS);
  const attachRslToken = options.attachRslToken ?? Boolean(dom.reqRslToken?.checked);
  const policyOverride = options.policyOverride ?? getCurrentPolicy();

  const targetUrl = new URL(def.path, window.location.origin).toString();
  const reqHeaders = {
    "X-Bot-Purpose": purpose,
    "X-Policy-Mode": policyMode,
    "X-Policy-Override": encodePolicyOverride(policyOverride),
  };
  if (attachRslToken) {
    reqHeaders["X-RSL-License-Token"] = DEMO_VALID_RSL_TOKEN;
  }

  let clientSignMs = 0;
  let signatureBase = null;

  if (options.replayHeaders) {
    Object.assign(reqHeaders, options.replayHeaders);
    signatureBase = options.replaySignatureBase ?? null;
  } else if (keyProfile !== "unsigned") {
    const activeKey = keyProfile === "rogue" ? state.rogueKey : state.trustedKey;
    const sigAgentUrl =
      options.signatureAgentUrl ??
      (keyProfile === "rogue" ? state.rogueDirectoryUrl : state.trustedDirectoryUrl);
    const signAuthority = options.signAuthority ?? window.location.host;
    const signTargetUri = options.signTargetUri ?? targetUrl;

    const t0 = performance.now();
    const signed = await signEd25519Request({
      privateKey: activeKey.keyPair.privateKey,
      keyid: activeKey.kid,
      authority: signAuthority,
      method: "GET",
      targetUri: signTargetUri,
      signatureAgentUrl: sigAgentUrl,
      components,
      created: options.created,
      expires: options.expires,
      nonce: options.nonce,
    });
    clientSignMs = performance.now() - t0;
    reqHeaders["Signature-Agent"] = signed.signatureAgent;
    reqHeaders["Signature-Input"] = signed.signatureInput;
    reqHeaders.Signature = signed.signature;
    signatureBase = signed.signatureBase;

    if (!options.skipCapture) {
      state.lastCapturedRequest = {
        resourceId,
        purpose,
        policyMode,
        attachRslToken,
        policyOverride: cloneResourcePolicy(policyOverride),
        replayHeaders: {
          "Signature-Agent": signed.signatureAgent,
          "Signature-Input": signed.signatureInput,
          Signature: signed.signature,
        },
        replaySignatureBase: signed.signatureBase,
      };
      if (dom.replayLastBtn) dom.replayLastBtn.disabled = false;
    }
  }

  const fetchStart = performance.now();
  const res = await fetch(targetUrl, {
    method: "GET",
    headers: reqHeaders,
    cache: "no-store",
  });
  const rttMs = performance.now() - fetchStart;
  const body = await res.json();

  const wireText = formatWireTrace({
    method: "GET",
    requestUrl: targetUrl,
    reqHeaders,
    signatureBase,
    resStatus: res.status,
    resHeaders: res.headers,
    body,
  });

  const timing = {
    clientSignMs,
    edgeVerifyMs: Number(body?.timingMs?.verify ?? 0),
    edgeReplayMs: Number(body?.timingMs?.replay ?? 0),
    edgeTotalMs: Number(body?.timingMs?.total ?? 0),
    rttMs,
  };

  const outcome = {
    status: res.status,
    code: body?.code ?? `HTTP_${res.status}`,
    stage: body?.stage ?? "gate",
    urlPath: def.path,
    headers: res.headers,
    body,
    timing,
    wireText,
  };

  renderProbeOutcome(outcome);
  await refreshDoState();
  return outcome;
}

function renderAttackTable() {
  if (!dom.attackResultsTbody) return;
  dom.attackResultsTbody.replaceChildren();

  const orderedIds = ["attack-1", "attack-2", "attack-3", "attack-4", "attack-5"];
  const entries = orderedIds
    .map((id) => state.attackResults.get(id))
    .filter(Boolean);

  if (entries.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 5;
    td.className = "mono-label";
    td.textContent =
      "Run any attack button above to execute live verification failures against the Worker and ReplayGuard DO.";
    tr.appendChild(td);
    dom.attackResultsTbody.appendChild(tr);
    setPill(dom.attackSummaryPill, "0 / 5 executed", "neutral");
    return;
  }

  let passedCount = 0;
  for (const item of entries) {
    if (item.passed) passedCount += 1;
    const tr = document.createElement("tr");

    const tdName = document.createElement("td");
    tdName.textContent = item.label;

    const tdExpected = document.createElement("td");
    tdExpected.textContent = item.expected;

    const tdObserved = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = `pill ${item.passed ? "pill-ok" : "pill-danger"}`;
    badge.textContent = `${item.status} ${item.code}`;
    tdObserved.appendChild(badge);

    const tdStage = document.createElement("td");
    tdStage.textContent = `${item.stage}: ${item.detail}`;

    const tdTime = document.createElement("td");
    tdTime.textContent = `${item.edgeMs.toFixed(2)} ms edge / ${item.rttMs.toFixed(0)} ms RTT`;

    tr.append(tdName, tdExpected, tdObserved, tdStage, tdTime);
    dom.attackResultsTbody.appendChild(tr);
  }

  setPill(
    dom.attackSummaryPill,
    `${passedCount} / 5 blocked as expected`,
    passedCount === 5 ? "ok" : "warn"
  );
}

async function runAttack1Replay() {
  if (dom.tryFeedback) dom.tryFeedback.textContent = "Attack 1: sending initial signed request then replaying exact nonce…";
  const first = await executeSignedFetch({
    resourceId: "article",
    purpose: "ai-input",
    policyMode: "restrictive-intersection",
    keyProfile: "trusted",
    attachRslToken: false,
    policyOverride: PROTECTED_RESOURCES[0].defaultPolicy,
  });
  const captured = state.lastCapturedRequest;
  const second = await executeSignedFetch({
    resourceId: "article",
    purpose: "ai-input",
    policyMode: "restrictive-intersection",
    attachRslToken: false,
    policyOverride: PROTECTED_RESOURCES[0].defaultPolicy,
    replayHeaders: captured.replayHeaders,
    replaySignatureBase: captured.replaySignatureBase,
    skipCapture: true,
  });
  state.attackResults.set("attack-1", {
    label: "1. Replay Captured Nonce",
    expected: "409 REPLAY_DETECTED",
    status: second.status,
    code: second.code,
    stage: second.stage,
    detail: `First request=${first.status}, replay blocked by ReplayGuard SQLite`,
    edgeMs: second.timing.edgeTotalMs,
    rttMs: second.timing.rttMs,
    passed: first.status === 200 && second.status === 409 && second.code === "REPLAY_DETECTED",
  });
  renderAttackTable();
  if (dom.tryFeedback) dom.tryFeedback.textContent = `Attack 1 result: first=${first.status}, replay=${second.status} ${second.code}`;
}

async function runAttack2AuthorityTamper() {
  if (dom.tryFeedback) dom.tryFeedback.textContent = "Attack 2: signing forged @authority & mismatched path…";
  const res = await executeSignedFetch({
    resourceId: "ai-dataset",
    purpose: "ai-input",
    policyMode: "restrictive-intersection",
    keyProfile: "trusted",
    signAuthority: "spoofed-host.invalid",
    signTargetUri: `${window.location.origin}/protected/article`,
    policyOverride: PROTECTED_RESOURCES[1].defaultPolicy,
    skipCapture: true,
  });
  state.attackResults.set("attack-2", {
    label: "2. Tampered @authority / Path Spoof",
    expected: "401 SIG_INVALID",
    status: res.status,
    code: res.code,
    stage: res.stage,
    detail: "Signed for spoofed-host.invalid/protected/article; sent to real host /protected/ai-dataset",
    edgeMs: res.timing.edgeTotalMs,
    rttMs: res.timing.rttMs,
    passed: res.status === 401 && res.code === "SIG_INVALID",
  });
  renderAttackTable();
  if (dom.tryFeedback) dom.tryFeedback.textContent = `Attack 2 result: ${res.status} ${res.code}`;
}

async function runAttack3RogueKey() {
  if (dom.tryFeedback) dom.tryFeedback.textContent = "Attack 3: signing with unlisted rogue Signature-Agent key…";
  const res = await executeSignedFetch({
    resourceId: "article",
    purpose: "ai-input",
    policyMode: "restrictive-intersection",
    keyProfile: "rogue",
    policyOverride: PROTECTED_RESOURCES[0].defaultPolicy,
    skipCapture: true,
  });
  state.attackResults.set("attack-3", {
    label: "3. Rogue Signature-Agent Key",
    expected: "403 KEY_UNTRUSTED",
    status: res.status,
    code: res.code,
    stage: res.stage,
    detail: "Valid Ed25519 signature from /.well-known/rogue-bot-directory rejected",
    edgeMs: res.timing.edgeTotalMs,
    rttMs: res.timing.rttMs,
    passed: res.status === 403 && res.code === "KEY_UNTRUSTED",
  });
  renderAttackTable();
  if (dom.tryFeedback) dom.tryFeedback.textContent = `Attack 3 result: ${res.status} ${res.code}`;
}

async function runAttack4Expired() {
  if (dom.tryFeedback) dom.tryFeedback.textContent = "Attack 4: signing request with expired timestamp…";
  const nowSec = Math.floor(Date.now() / 1000);
  const res = await executeSignedFetch({
    resourceId: "article",
    purpose: "ai-input",
    policyMode: "restrictive-intersection",
    keyProfile: "trusted",
    created: nowSec - 600,
    expires: nowSec - 300,
    policyOverride: PROTECTED_RESOURCES[0].defaultPolicy,
    skipCapture: true,
  });
  state.attackResults.set("attack-4", {
    label: "4. Expired expires Timestamp",
    expected: "401 SIG_EXPIRED",
    status: res.status,
    code: res.code,
    stage: res.stage,
    detail: "created=now-600s, expires=now-300s rejected prior to replay insert",
    edgeMs: res.timing.edgeTotalMs,
    rttMs: res.timing.rttMs,
    passed: res.status === 401 && res.code === "SIG_EXPIRED",
  });
  renderAttackTable();
  if (dom.tryFeedback) dom.tryFeedback.textContent = `Attack 4 result: ${res.status} ${res.code}`;
}

async function runAttack5AiprefDenied() {
  if (dom.tryFeedback) dom.tryFeedback.textContent = "Attack 5: sending valid signed train-ai crawl against train-ai=n…";
  const res = await executeSignedFetch({
    resourceId: "article",
    purpose: "train-ai",
    policyMode: "restrictive-intersection",
    keyProfile: "trusted",
    attachRslToken: false,
    policyOverride: PROTECTED_RESOURCES[0].defaultPolicy,
    skipCapture: true,
  });
  state.attackResults.set("attack-5", {
    label: "5. Signed train-ai=n Policy Violation",
    expected: "403 AIPREF_DENIED",
    status: res.status,
    code: res.code,
    stage: res.stage,
    detail: "Ed25519 auth + DO replay passed; Content-Usage: train-ai=n denied crawl",
    edgeMs: res.timing.edgeTotalMs,
    rttMs: res.timing.rttMs,
    passed: res.status === 403 && res.code === "AIPREF_DENIED",
  });
  renderAttackTable();
  if (dom.tryFeedback) dom.tryFeedback.textContent = `Attack 5 result: ${res.status} ${res.code}`;
}

async function runAllAttacks() {
  await runAttack1Replay();
  await runAttack2AuthorityTamper();
  await runAttack3RogueKey();
  await runAttack4Expired();
  await runAttack5AiprefDenied();
}

function wireEvents() {
  dom.tryStep1Btn?.addEventListener("click", async () => {
    if (dom.reqResource) dom.reqResource.value = "article";
    if (dom.reqPurpose) dom.reqPurpose.value = "ai-input";
    if (dom.reqKeyProfile) dom.reqKeyProfile.value = "trusted";
    syncPolicyEditorFromState();
    const res = await executeSignedFetch({
      resourceId: "article",
      purpose: "ai-input",
      keyProfile: "trusted",
      policyOverride: PROTECTED_RESOURCES[0].defaultPolicy,
    });
    if (dom.tryFeedback) {
      dom.tryFeedback.textContent = `Step 1 complete: HTTP ${res.status} ${res.code} (${res.timing.edgeTotalMs.toFixed(2)} ms edge)`;
    }
  });

  dom.tryStep2Btn?.addEventListener("click", async () => {
    if (!state.lastCapturedRequest) {
      await runAttack1Replay();
      return;
    }
    const cap = state.lastCapturedRequest;
    const res = await executeSignedFetch({
      resourceId: cap.resourceId,
      purpose: cap.purpose,
      policyMode: cap.policyMode,
      attachRslToken: cap.attachRslToken,
      policyOverride: cap.policyOverride,
      replayHeaders: cap.replayHeaders,
      replaySignatureBase: cap.replaySignatureBase,
      skipCapture: true,
    });
    if (dom.tryFeedback) {
      dom.tryFeedback.textContent = `Step 2 replay result: HTTP ${res.status} ${res.code}`;
    }
  });

  dom.tryStep3Btn?.addEventListener("click", async () => {
    await runAttack5AiprefDenied();
  });

  dom.attack1Btn?.addEventListener("click", () => void runAttack1Replay());
  dom.attack2Btn?.addEventListener("click", () => void runAttack2AuthorityTamper());
  dom.attack3Btn?.addEventListener("click", () => void runAttack3RogueKey());
  dom.attack4Btn?.addEventListener("click", () => void runAttack4Expired());
  dom.attack5Btn?.addEventListener("click", () => void runAttack5AiprefDenied());
  dom.runAllAttacksBtn?.addEventListener("click", () => void runAllAttacks());

  dom.signerForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await executeSignedFetch({});
    if (dom.tryFeedback) {
      dom.tryFeedback.textContent = `Signed request -> HTTP ${res.status} ${res.code} (${res.timing.edgeTotalMs.toFixed(2)} ms edge)`;
    }
  });

  dom.replayLastBtn?.addEventListener("click", async () => {
    if (!state.lastCapturedRequest) return;
    const cap = state.lastCapturedRequest;
    const res = await executeSignedFetch({
      resourceId: cap.resourceId,
      purpose: cap.purpose,
      policyMode: cap.policyMode,
      attachRslToken: cap.attachRslToken,
      policyOverride: cap.policyOverride,
      replayHeaders: cap.replayHeaders,
      replaySignatureBase: cap.replaySignatureBase,
      skipCapture: true,
    });
    if (dom.tryFeedback) {
      dom.tryFeedback.textContent = `Replay of last signature -> HTTP ${res.status} ${res.code}`;
    }
  });

  dom.rotateKeyBtn?.addEventListener("click", async () => {
    await enrollBrowserKeys();
    await fetchAndVerifyDirectory();
    await refreshDoState();
    if (dom.tryFeedback) {
      dom.tryFeedback.textContent = `Rotated browser Ed25519 key -> kid=${state.trustedKey.kid.slice(0, 12)}…`;
    }
  });

  dom.verifyDirBtn?.addEventListener("click", async () => {
    const v = await fetchAndVerifyDirectory();
    if (dom.tryFeedback) {
      dom.tryFeedback.textContent = v.valid
        ? `Directory RFC 9421 self-signature verified (${v.keyCount} keys)`
        : `Directory verification failed: ${v.reason}`;
    }
  });

  dom.reloadDirectoryBtn?.addEventListener("click", () => void fetchAndVerifyDirectory());

  dom.refreshDoBtn?.addEventListener("click", () => void refreshDoState());

  dom.resetDoBtn?.addEventListener("click", async () => {
    const res = await fetch("/api/gate/reset", { method: "POST" });
    if (res.ok) {
      const data = await res.json();
      renderDoState(data);
      state.attackResults.clear();
      renderAttackTable();
      if (dom.tryFeedback) dom.tryFeedback.textContent = "ReplayGuard DO counters and sig_nonces window reset.";
    }
  });

  dom.reqResource?.addEventListener("change", () => {
    syncPolicyEditorFromState();
  });

  dom.reqRslToken?.addEventListener("change", () => {
    renderPolicyMatrix();
  });

  const policyInputs = [
    dom.policyModeSelect,
    dom.polRobots,
    dom.polCuAiInput,
    dom.polCuTrainAi,
    dom.polCuSearch,
    dom.polCsAiInput,
    dom.polCsTrainAi,
    dom.polCsSearch,
    dom.polRslAiInput,
    dom.polRslTrainAi,
    dom.polRslSearch,
    dom.polRslPayment,
  ];
  for (const el of policyInputs) {
    el?.addEventListener("change", () => readPolicyEditorIntoState());
  }

  dom.resetPolicyBtn?.addEventListener("click", () => {
    const id = getCurrentResourceId();
    const def = getProtectedResource(id) ?? PROTECTED_RESOURCES[0];
    state.editedPolicies.set(id, cloneResourcePolicy(def.defaultPolicy));
    state.policyMode = "restrictive-intersection";
    syncPolicyEditorFromState();
    if (dom.tryFeedback) dom.tryFeedback.textContent = `Restored default policy for ${def.path}.`;
  });

  dom.testPolicyLiveBtn?.addEventListener("click", async () => {
    const res = await executeSignedFetch({
      resourceId: getCurrentResourceId(),
      purpose: dom.reqPurpose ? dom.reqPurpose.value : "ai-input",
      policyMode: state.policyMode,
      keyProfile: "trusted",
      policyOverride: getCurrentPolicy(),
    });
    if (dom.tryFeedback) {
      dom.tryFeedback.textContent = `Live Worker evaluated edited policy -> HTTP ${res.status} ${res.code} (${res.body?.policy?.conflicts?.length ?? 0} conflicts)`;
    }
  });
}

async function init() {
  wireEvents();
  syncPolicyEditorFromState();
  try {
    await enrollBrowserKeys();
    await Promise.all([fetchAndVerifyDirectory(), fetchRobotsAndRsl(), refreshDoState()]);
    if (dom.tryFeedback) {
      dom.tryFeedback.textContent =
        "Browser Ed25519 keypair enrolled in ReplayGuard DO. Ready to sign requests.";
    }
  } catch (err) {
    if (dom.tryFeedback) {
      dom.tryFeedback.textContent = `Initialization error: ${
        err instanceof Error ? err.message : String(err)
      }`;
    }
  }
}

void init();
