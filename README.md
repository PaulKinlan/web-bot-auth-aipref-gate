# Web Bot Auth & aipref Gate

Standalone Track 5 (`web-protocols`) Cloudflare Worker + SQLite Durable Object workbench testing request-side IETF Web Bot Auth (`RFC 9421` Ed25519), stateful replay rejection, and deterministic policy conflict resolution across `robots.txt`, IETF `aipref` (`Content-Usage`), `Content-Signal`, and RSL 1.0.

## Architecture

- **`ReplayGuard` SQLite Durable Object (`src/replay-guard-core.ts`, `src/worker.ts`)**: Persists the origin's Ed25519 directory signing keypairs (`trusted-root` and `rogue-root`) plus browser-enrolled crawler public JWKs across isolates, enforces an atomic sliding replay window in `sig_nonces`, and tracks verified vs. rejected request counters in `gate_stats`.
- **Request-Side RFC 9421 Ed25519 Verification (`src/rfc9421.ts`, `public/lib/rfc9421-shared.js`)**: Hosts RFC 9421 self-signed `/.well-known/http-message-signatures-directory` and an unlisted `/.well-known/rogue-bot-directory` fixture, and verifies incoming `Signature-Agent`, `Signature-Input`, and `Signature` headers over `("@authority" "signature-agent" "@method" "@target-uri")` or `("@authority" "signature-agent")`.
- **Policy & Conflict Resolution Engine (`src/policy-matrix.ts`, `public/lib/policy-matrix.js`)**: Shared pure module resolving `robots.txt` (RFC 9309), IETF `Content-Usage`, `Content-Signal`, and RSL 1.0 (`/rsl.json` JSON + XML) under three explicit precedence modes (`restrictive-intersection`, `specific-overrides-robots`, `license-aware`) with pairwise conflict diagnostics.
- **Interactive Browser Workbench (`public/index.html`, `public/app.js`)**: Generates an Ed25519 keypair in WebCrypto (keeping the private key in browser RAM), enrolls only the public JWK, executes 5 live red-team attacks (`409 REPLAY_DETECTED`, `401 SIG_INVALID`, `403 KEY_UNTRUSTED`, `401 SIG_EXPIRED`, `403 AIPREF_DENIED`), and provides an interactive Policy Conflict Matrix Editor backed by live Worker evaluation.

## Endpoints

- `GET /` — Interactive workbench UI (`?embed=1` collapses header/hero chrome and posts `aifocus:lab-height`)
- `GET /.well-known/http-message-signatures-directory` — Signed trusted JWK directory (`application/http-message-signatures-directory+json`)
- `GET /.well-known/rogue-bot-directory` — Unlisted rogue JWK directory fixture
- `GET /robots.txt` — Generated RFC 9309 + `Content-Usage` robots file
- `GET /rsl.json` (`?format=xml`) — RSL 1.0 JSON and XML license descriptor
- `GET /protected/article`, `/protected/ai-dataset`, `/protected/robots-disallowed` — RFC 9421 + DO replay + policy-gated routes
- `POST /api/directory/enroll` — Enrolls a browser-generated Ed25519 public JWK
- `GET /api/gate/state`, `POST /api/gate/reset`, `GET /api/health` — Durable Object inspection and health routes

## Verification

```bash
npx wrangler types
npm run check
npx wrangler deploy
```
