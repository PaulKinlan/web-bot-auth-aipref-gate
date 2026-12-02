import {
  computeJwkThumbprint,
  generateEd25519KeyPair,
  type Ed25519PublicJwk,
} from "./rfc9421.ts";

export interface ReplaySqlCursor<T extends Record<string, unknown>> {
  toArray(): T[];
  one(): T;
}

export interface ReplayStorageAdapter {
  exec<T extends Record<string, unknown> = Record<string, unknown>>(
    query: string,
    ...bindings: unknown[]
  ): ReplaySqlCursor<T>;
  transactionSync<T>(fn: () => T): T;
}

export type GateStatCategory =
  | "verified_allowed"
  | "rejected_replay"
  | "rejected_sig_invalid"
  | "rejected_sig_expired"
  | "rejected_key_untrusted"
  | "rejected_aipref_denied"
  | "rejected_license_required"
  | "rejected_missing_sig";

export interface DirectoryKeyEntry {
  slot: string;
  label: string;
  trusted: boolean;
  kid: string;
  publicJwk: Ed25519PublicJwk;
  createdAt: number;
}

export interface DirectoryBundle {
  signingKey: {
    kid: string;
    label: string;
    publicJwk: Ed25519PublicJwk;
    privateJwk: JsonWebKey;
  };
  keys: DirectoryKeyEntry[];
}

export interface ActiveNonceRow {
  kid: string;
  nonce: string;
  signatureAgent: string;
  resourcePath: string;
  createdTs: number;
  expiresTs: number;
  recordedAt: number;
}

export interface GateEventRow {
  id: number;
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
  createdAt: number;
}

export interface GateStats {
  verifiedAllowed: number;
  rejectedReplay: number;
  rejectedSigInvalid: number;
  rejectedSigExpired: number;
  rejectedKeyUntrusted: number;
  rejectedAiprefDenied: number;
  rejectedLicenseRequired: number;
  rejectedMissingSig: number;
  totalRejected: number;
  updatedAt: number;
}

export interface GateSnapshot {
  stats: GateStats;
  activeNonces: ActiveNonceRow[];
  trustedKeys: DirectoryKeyEntry[];
  rogueKeys: DirectoryKeyEntry[];
  events: GateEventRow[];
}

export interface NonceCheckResult {
  replayed: boolean;
  firstSeenAt: number;
  expiresTs: number;
  activeNonceCount: number;
}

interface KeySqlRow extends Record<string, unknown> {
  slot: string;
  label: string;
  trusted: number;
  kid: string;
  public_jwk: string;
  private_jwk: string | null;
  created_at: number;
}

interface NonceSqlRow extends Record<string, unknown> {
  nonce_key: string;
  kid: string;
  nonce: string;
  signature_agent: string;
  resource_path: string;
  created_ts: number;
  expires_ts: number;
  recorded_at: number;
}

interface StatsSqlRow extends Record<string, unknown> {
  id: number;
  verified_allowed: number;
  rejected_replay: number;
  rejected_sig_invalid: number;
  rejected_sig_expired: number;
  rejected_key_untrusted: number;
  rejected_aipref_denied: number;
  rejected_license_required: number;
  rejected_missing_sig: number;
  updated_at: number;
}

interface EventSqlRow extends Record<string, unknown> {
  id: number;
  method: string;
  resource_path: string;
  purpose: string;
  keyid: string | null;
  nonce: string | null;
  signature_agent: string | null;
  status_code: number;
  code: string;
  policy_mode: string;
  conflict_count: number;
  verify_ms: number;
  detail: string;
  created_at: number;
}

const MAX_BROWSER_KEYS_PER_BUCKET = 40;
const MAX_STORED_NONCES = 500;
const MAX_STORED_EVENTS = 40;

const STAT_COLUMN_BY_CATEGORY: Record<GateStatCategory, string> = {
  verified_allowed: "verified_allowed",
  rejected_replay: "rejected_replay",
  rejected_sig_invalid: "rejected_sig_invalid",
  rejected_sig_expired: "rejected_sig_expired",
  rejected_key_untrusted: "rejected_key_untrusted",
  rejected_aipref_denied: "rejected_aipref_denied",
  rejected_license_required: "rejected_license_required",
  rejected_missing_sig: "rejected_missing_sig",
};

export class ReplayGuardCore {
  private readonly storage: ReplayStorageAdapter;
  private readonly nowSeconds: () => number;

  constructor(storage: ReplayStorageAdapter, nowSeconds?: () => number) {
    this.storage = storage;
    this.nowSeconds = nowSeconds ?? (() => Math.floor(Date.now() / 1000));
  }

  initSchema(): void {
    this.storage.exec(`
      CREATE TABLE IF NOT EXISTS directory_keys (
        slot TEXT PRIMARY KEY,
        label TEXT NOT NULL,
        trusted INTEGER NOT NULL,
        kid TEXT NOT NULL,
        public_jwk TEXT NOT NULL,
        private_jwk TEXT,
        created_at INTEGER NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_directory_keys_trusted_created
        ON directory_keys (trusted, created_at DESC);

      CREATE TABLE IF NOT EXISTS sig_nonces (
        nonce_key TEXT PRIMARY KEY,
        kid TEXT NOT NULL,
        nonce TEXT NOT NULL,
        signature_agent TEXT NOT NULL,
        resource_path TEXT NOT NULL,
        created_ts INTEGER NOT NULL,
        expires_ts INTEGER NOT NULL,
        recorded_at INTEGER NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_sig_nonces_expires
        ON sig_nonces (expires_ts ASC);

      CREATE TABLE IF NOT EXISTS gate_stats (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        verified_allowed INTEGER NOT NULL DEFAULT 0,
        rejected_replay INTEGER NOT NULL DEFAULT 0,
        rejected_sig_invalid INTEGER NOT NULL DEFAULT 0,
        rejected_sig_expired INTEGER NOT NULL DEFAULT 0,
        rejected_key_untrusted INTEGER NOT NULL DEFAULT 0,
        rejected_aipref_denied INTEGER NOT NULL DEFAULT 0,
        rejected_license_required INTEGER NOT NULL DEFAULT 0,
        rejected_missing_sig INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS gate_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        method TEXT NOT NULL,
        resource_path TEXT NOT NULL,
        purpose TEXT NOT NULL,
        keyid TEXT,
        nonce TEXT,
        signature_agent TEXT,
        status_code INTEGER NOT NULL,
        code TEXT NOT NULL,
        policy_mode TEXT NOT NULL,
        conflict_count INTEGER NOT NULL DEFAULT 0,
        verify_ms REAL NOT NULL DEFAULT 0,
        detail TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_gate_events_id_desc
        ON gate_events (id DESC);
    `);

    const nowSec = this.nowSeconds();
    this.storage.exec(
      `INSERT OR IGNORE INTO gate_stats (
        id, verified_allowed, rejected_replay, rejected_sig_invalid,
        rejected_sig_expired, rejected_key_untrusted, rejected_aipref_denied,
        rejected_license_required, rejected_missing_sig, updated_at
      ) VALUES (1, 0, 0, 0, 0, 0, 0, 0, 0, ?)`,
      nowSec
    );
  }

  async ensureDirectoryKeys(): Promise<void> {
    const existing = this.storage
      .exec<{ slot: string }>(
        "SELECT slot FROM directory_keys WHERE slot IN ('trusted-root', 'rogue-root')"
      )
      .toArray();
    const hasTrusted = existing.some((r) => r.slot === "trusted-root");
    const hasRogue = existing.some((r) => r.slot === "rogue-root");

    if (!hasTrusted) {
      const generated = await generateEd25519KeyPair({ extractable: true });
      const nowSec = this.nowSeconds();
      this.storage.exec(
        `INSERT OR IGNORE INTO directory_keys (
          slot, label, trusted, kid, public_jwk, private_jwk, created_at
        ) VALUES ('trusted-root', ?, 1, ?, ?, ?, ?)`,
        "origin-trusted-directory-signer",
        generated.kid,
        JSON.stringify(generated.publicJwk),
        JSON.stringify(generated.privateJwk),
        nowSec
      );
    }

    if (!hasRogue) {
      const generated = await generateEd25519KeyPair({ extractable: true });
      const nowSec = this.nowSeconds();
      this.storage.exec(
        `INSERT OR IGNORE INTO directory_keys (
          slot, label, trusted, kid, public_jwk, private_jwk, created_at
        ) VALUES ('rogue-root', ?, 0, ?, ?, ?, ?)`,
        "unlisted-rogue-directory-signer",
        generated.kid,
        JSON.stringify(generated.publicJwk),
        JSON.stringify(generated.privateJwk),
        nowSec
      );
    }
  }

  async getDirectoryBundle(kind: "trusted" | "rogue"): Promise<DirectoryBundle> {
    await this.ensureDirectoryKeys();
    const trustedFlag = kind === "trusted" ? 1 : 0;
    const rootSlot = kind === "trusted" ? "trusted-root" : "rogue-root";

    const rows = this.storage
      .exec<KeySqlRow>(
        `SELECT slot, label, trusted, kid, public_jwk, private_jwk, created_at
         FROM directory_keys
         WHERE trusted = ?
         ORDER BY CASE WHEN slot = ? THEN 0 ELSE 1 END, created_at DESC`,
        trustedFlag,
        rootSlot
      )
      .toArray();

    const rootRow = rows.find((r) => r.slot === rootSlot);
    if (!rootRow || !rootRow.private_jwk) {
      throw new Error(`Missing persisted ${rootSlot} keypair in ReplayGuard SQLite`);
    }

    return {
      signingKey: {
        kid: rootRow.kid,
        label: rootRow.label,
        publicJwk: JSON.parse(rootRow.public_jwk) as Ed25519PublicJwk,
        privateJwk: JSON.parse(rootRow.private_jwk) as JsonWebKey,
      },
      keys: rows.map((row) => ({
        slot: row.slot,
        label: row.label,
        trusted: Number(row.trusted) === 1,
        kid: row.kid,
        publicJwk: JSON.parse(row.public_jwk) as Ed25519PublicJwk,
        createdAt: Number(row.created_at),
      })),
    };
  }

  async enrollPublicKey(params: {
    publicJwk: JsonWebKey;
    label: string;
    trusted: boolean;
  }): Promise<DirectoryKeyEntry> {
    await this.ensureDirectoryKeys();
    if ("d" in params.publicJwk && params.publicJwk.d) {
      throw new Error("Private key parameter 'd' must never be sent to the directory");
    }
    const kid = await computeJwkThumbprint({
      kty: params.publicJwk.kty,
      crv: params.publicJwk.crv,
      x: params.publicJwk.x,
    });
    const normalizedJwk: Ed25519PublicJwk = {
      kty: "OKP",
      crv: "Ed25519",
      x: String(params.publicJwk.x),
      use: "sig",
      alg: "EdDSA",
      kid,
    };
    const safeLabel = (params.label || (params.trusted ? "browser-crawler" : "rogue-crawler"))
      .replace(/[^a-zA-Z0-9._-]/g, "-")
      .slice(0, 48);
    const trustedFlag = params.trusted ? 1 : 0;
    const prefix = params.trusted ? "browser-trusted:" : "browser-rogue:";
    const slot = `${prefix}${kid}`;
    const nowSec = this.nowSeconds();

    this.storage.transactionSync(() => {
      this.storage.exec(
        `INSERT OR REPLACE INTO directory_keys (
          slot, label, trusted, kid, public_jwk, private_jwk, created_at
        ) VALUES (?, ?, ?, ?, ?, NULL, ?)`,
        slot,
        safeLabel,
        trustedFlag,
        kid,
        JSON.stringify(normalizedJwk),
        nowSec
      );

      this.storage.exec(
        `DELETE FROM directory_keys
         WHERE trusted = ?
           AND slot LIKE ?
           AND slot NOT IN (
             SELECT slot FROM directory_keys
             WHERE trusted = ? AND slot LIKE ?
             ORDER BY created_at DESC
             LIMIT ?
           )`,
        trustedFlag,
        `${prefix}%`,
        trustedFlag,
        `${prefix}%`,
        MAX_BROWSER_KEYS_PER_BUCKET
      );
    });

    return {
      slot,
      label: safeLabel,
      trusted: params.trusted,
      kid,
      publicJwk: normalizedJwk,
      createdAt: nowSec,
    };
  }

  checkAndConsumeNonce(params: {
    kid: string;
    nonce: string;
    signatureAgent: string;
    resourcePath: string;
    createdTs: number;
    expiresTs: number;
  }): NonceCheckResult {
    const nowSec = this.nowSeconds();
    const nonceKey = `${params.kid}:${params.nonce}`;

    return this.storage.transactionSync(() => {
      // Prune expired entries from the sliding replay window
      this.storage.exec("DELETE FROM sig_nonces WHERE expires_ts < ?", nowSec);

      const existing = this.storage
        .exec<{ recorded_at: number; expires_ts: number }>(
          "SELECT recorded_at, expires_ts FROM sig_nonces WHERE nonce_key = ?",
          nonceKey
        )
        .toArray();

      if (existing.length > 0) {
        const countRow = this.storage
          .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM sig_nonces")
          .one();
        return {
          replayed: true,
          firstSeenAt: Number(existing[0].recorded_at),
          expiresTs: Number(existing[0].expires_ts),
          activeNonceCount: Number(countRow.cnt),
        };
      }

      this.storage.exec(
        `INSERT INTO sig_nonces (
          nonce_key, kid, nonce, signature_agent, resource_path,
          created_ts, expires_ts, recorded_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        nonceKey,
        params.kid,
        params.nonce,
        params.signatureAgent,
        params.resourcePath,
        Math.floor(params.createdTs),
        Math.floor(params.expiresTs),
        nowSec
      );

      this.storage.exec(
        `DELETE FROM sig_nonces
         WHERE nonce_key NOT IN (
           SELECT nonce_key FROM sig_nonces ORDER BY recorded_at DESC LIMIT ?
         )`,
        MAX_STORED_NONCES
      );

      const countRow = this.storage
        .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM sig_nonces")
        .one();
      return {
        replayed: false,
        firstSeenAt: nowSec,
        expiresTs: Math.floor(params.expiresTs),
        activeNonceCount: Number(countRow.cnt),
      };
    });
  }

  async recordGateOutcome(params: {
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
  }): Promise<GateSnapshot> {
    await this.ensureDirectoryKeys();
    const nowSec = this.nowSeconds();
    const statCol = STAT_COLUMN_BY_CATEGORY[params.category];

    this.storage.transactionSync(() => {
      this.storage.exec(
        `UPDATE gate_stats SET ${statCol} = ${statCol} + 1, updated_at = ? WHERE id = 1`,
        nowSec
      );
      this.storage.exec(
        `INSERT INTO gate_events (
          method, resource_path, purpose, keyid, nonce, signature_agent,
          status_code, code, policy_mode, conflict_count, verify_ms, detail, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        params.method.slice(0, 12),
        params.resourcePath.slice(0, 128),
        params.purpose.slice(0, 32),
        params.keyid ? params.keyid.slice(0, 96) : null,
        params.nonce ? params.nonce.slice(0, 96) : null,
        params.signatureAgent ? params.signatureAgent.slice(0, 256) : null,
        params.statusCode,
        params.code.slice(0, 64),
        params.policyMode.slice(0, 48),
        Math.max(0, Math.floor(params.conflictCount)),
        Number(params.verifyMs.toFixed(2)),
        params.detail.slice(0, 320),
        nowSec
      );
      this.storage.exec(
        `DELETE FROM gate_events
         WHERE id NOT IN (SELECT id FROM gate_events ORDER BY id DESC LIMIT ?)`,
        MAX_STORED_EVENTS
      );
    });

    return this.readSnapshotSync();
  }

  private readSnapshotSync(): GateSnapshot {
    const nowSec = this.nowSeconds();
    this.storage.exec("DELETE FROM sig_nonces WHERE expires_ts < ?", nowSec);

    const statsRow = this.storage
      .exec<StatsSqlRow>("SELECT * FROM gate_stats WHERE id = 1")
      .one();

    const verifiedAllowed = Number(statsRow.verified_allowed);
    const rejectedReplay = Number(statsRow.rejected_replay);
    const rejectedSigInvalid = Number(statsRow.rejected_sig_invalid);
    const rejectedSigExpired = Number(statsRow.rejected_sig_expired);
    const rejectedKeyUntrusted = Number(statsRow.rejected_key_untrusted);
    const rejectedAiprefDenied = Number(statsRow.rejected_aipref_denied);
    const rejectedLicenseRequired = Number(statsRow.rejected_license_required);
    const rejectedMissingSig = Number(statsRow.rejected_missing_sig);

    const totalRejected =
      rejectedReplay +
      rejectedSigInvalid +
      rejectedSigExpired +
      rejectedKeyUntrusted +
      rejectedAiprefDenied +
      rejectedLicenseRequired +
      rejectedMissingSig;

    const nonceRows = this.storage
      .exec<NonceSqlRow>(
        `SELECT nonce_key, kid, nonce, signature_agent, resource_path,
                created_ts, expires_ts, recorded_at
         FROM sig_nonces
         ORDER BY recorded_at DESC
         LIMIT 20`
      )
      .toArray();

    const keyRows = this.storage
      .exec<KeySqlRow>(
        `SELECT slot, label, trusted, kid, public_jwk, NULL AS private_jwk, created_at
         FROM directory_keys
         ORDER BY created_at DESC`
      )
      .toArray();

    const eventRows = this.storage
      .exec<EventSqlRow>(
        `SELECT id, method, resource_path, purpose, keyid, nonce, signature_agent,
                status_code, code, policy_mode, conflict_count, verify_ms, detail, created_at
         FROM gate_events
         ORDER BY id DESC
         LIMIT 25`
      )
      .toArray();

    const parsedKeys: DirectoryKeyEntry[] = keyRows.map((row) => ({
      slot: row.slot,
      label: row.label,
      trusted: Number(row.trusted) === 1,
      kid: row.kid,
      publicJwk: JSON.parse(row.public_jwk) as Ed25519PublicJwk,
      createdAt: Number(row.created_at),
    }));

    return {
      stats: {
        verifiedAllowed,
        rejectedReplay,
        rejectedSigInvalid,
        rejectedSigExpired,
        rejectedKeyUntrusted,
        rejectedAiprefDenied,
        rejectedLicenseRequired,
        rejectedMissingSig,
        totalRejected,
        updatedAt: Number(statsRow.updated_at),
      },
      activeNonces: nonceRows.map((row) => ({
        kid: row.kid,
        nonce: row.nonce,
        signatureAgent: row.signature_agent,
        resourcePath: row.resource_path,
        createdTs: Number(row.created_ts),
        expiresTs: Number(row.expires_ts),
        recordedAt: Number(row.recorded_at),
      })),
      trustedKeys: parsedKeys.filter((k) => k.trusted),
      rogueKeys: parsedKeys.filter((k) => !k.trusted),
      events: eventRows.map((row) => ({
        id: Number(row.id),
        method: row.method,
        resourcePath: row.resource_path,
        purpose: row.purpose,
        keyid: row.keyid,
        nonce: row.nonce,
        signatureAgent: row.signature_agent,
        statusCode: Number(row.status_code),
        code: row.code,
        policyMode: row.policy_mode,
        conflictCount: Number(row.conflict_count),
        verifyMs: Number(row.verify_ms),
        detail: row.detail,
        createdAt: Number(row.created_at),
      })),
    };
  }

  async getSnapshot(): Promise<GateSnapshot> {
    await this.ensureDirectoryKeys();
    return this.readSnapshotSync();
  }

  async resetState(): Promise<GateSnapshot> {
    await this.ensureDirectoryKeys();
    const nowSec = this.nowSeconds();
    this.storage.transactionSync(() => {
      this.storage.exec("DELETE FROM sig_nonces");
      this.storage.exec("DELETE FROM gate_events");
      this.storage.exec(
        `UPDATE gate_stats SET
          verified_allowed = 0,
          rejected_replay = 0,
          rejected_sig_invalid = 0,
          rejected_sig_expired = 0,
          rejected_key_untrusted = 0,
          rejected_aipref_denied = 0,
          rejected_license_required = 0,
          rejected_missing_sig = 0,
          updated_at = ?
         WHERE id = 1`,
        nowSec
      );
    });
    return this.readSnapshotSync();
  }
}
