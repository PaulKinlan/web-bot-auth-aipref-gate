import { DurableObject } from "cloudflare:workers";
import {
  ReplayGuardCore,
  type DirectoryBundle,
  type DirectoryKeyEntry,
  type GateSnapshot,
  type GateStatCategory,
  type NonceCheckResult,
  type ReplayStorageAdapter,
} from "./replay-guard-core.ts";
import { handleRouterRequest } from "./router.ts";

export class ReplayGuard extends DurableObject<Env> {
  private readonly core: ReplayGuardCore;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    const storageAdapter: ReplayStorageAdapter = {
      exec: <T extends Record<string, unknown> = Record<string, unknown>>(
        query: string,
        ...bindings: unknown[]
      ) =>
        this.ctx.storage.sql.exec<T & Record<string, SqlStorageValue>>(
          query,
          ...bindings
        ),
      transactionSync: <T>(fn: () => T) => this.ctx.storage.transactionSync(fn),
    };
    this.core = new ReplayGuardCore(storageAdapter);
    ctx.blockConcurrencyWhile(async () => {
      this.core.initSchema();
      await this.core.ensureDirectoryKeys();
    });
  }

  async getDirectoryBundle(kind: "trusted" | "rogue"): Promise<DirectoryBundle> {
    return this.core.getDirectoryBundle(kind);
  }

  async enrollPublicKey(params: {
    publicJwk: JsonWebKey;
    label: string;
    trusted: boolean;
  }): Promise<DirectoryKeyEntry> {
    return this.core.enrollPublicKey(params);
  }

  async checkAndConsumeNonce(params: {
    kid: string;
    nonce: string;
    signatureAgent: string;
    resourcePath: string;
    createdTs: number;
    expiresTs: number;
  }): Promise<NonceCheckResult> {
    return this.core.checkAndConsumeNonce(params);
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
    return this.core.recordGateOutcome(params);
  }

  async getSnapshot(): Promise<GateSnapshot> {
    return this.core.getSnapshot();
  }

  async resetState(): Promise<GateSnapshot> {
    return this.core.resetState();
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
      return await handleRouterRequest(request, {
        getGuard() {
          const id = env.REPLAY_GUARD.idFromName("global-replay-guard");
          return env.REPLAY_GUARD.get(id);
        },
        fetchAsset(req: Request) {
          return env.ASSETS.fetch(req);
        },
      });
    } catch (error) {
      console.error(
        JSON.stringify({
          message: "unhandled worker error",
          error: error instanceof Error ? error.message : String(error),
        })
      );
      return new Response(
        JSON.stringify({ ok: false, error: "Internal server error" }),
        {
          status: 500,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
          },
        }
      );
    }
  },
} satisfies ExportedHandler<Env>;
