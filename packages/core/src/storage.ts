/**
 * Pluggable OAuth state storage adapters: Memory, Cloudflare KV, and Cloudflare D1.
 */

import { sha256Hex } from './crypto.js';
import type { D1LikeDatabase } from './security.js';
import type { OAuthStore } from './types.js';

/**
 * Hashes sensitive key suffixes (tokens, auth codes, consent handles) so raw bearer secrets
 * never appear in KV key listings or D1 primary keys.
 */
export async function hashStorageKey(namespace: string, rawId: string): Promise<string> {
  return `${namespace}:${await sha256Hex(`${namespace}:${rawId}`)}`;
}

/**
 * In-memory OAuthStore with deterministic clock injection for unit and property tests.
 */
export class MemoryOAuthStore implements OAuthStore {
  private readonly entries = new Map<string, { value: string; expiresAt: number | null }>();
  private readonly nowMs: () => number;

  constructor(nowMs: () => number = () => Date.now()) {
    this.nowMs = nowMs;
  }

  private isExpired(expiresAt: number | null): boolean {
    return expiresAt !== null && this.nowMs() >= expiresAt;
  }

  async get<T = unknown>(key: string): Promise<T | null> {
    const entry = this.entries.get(key);
    if (!entry) return null;
    if (this.isExpired(entry.expiresAt)) {
      this.entries.delete(key);
      return null;
    }
    return JSON.parse(entry.value) as T;
  }

  async put(key: string, value: unknown, ttlSeconds?: number): Promise<void> {
    const expiresAt =
      ttlSeconds !== undefined && ttlSeconds > 0 ? this.nowMs() + ttlSeconds * 1000 : null;
    this.entries.set(key, { value: JSON.stringify(value), expiresAt });
  }

  async delete(key: string): Promise<void> {
    this.entries.delete(key);
  }

  async consumeOnce<T = unknown>(key: string): Promise<T | null> {
    const entry = this.entries.get(key);
    if (!entry) return null;
    this.entries.delete(key);
    if (this.isExpired(entry.expiresAt)) return null;
    return JSON.parse(entry.value) as T;
  }
}

export interface KvNamespaceLike {
  get(key: string, type: 'json'): Promise<unknown>;
  put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void>;
  delete(key: string): Promise<void>;
}

interface KvEnvelope {
  v: unknown;
  exp: number | null;
}

/**
 * Cloudflare KV enforces logical expiry here, but has no atomic read-and-delete and
 * revocation can lag across locations. Use D1OAuthStore for atomic replay prevention.
 */
export class KvOAuthStore implements OAuthStore {
  private readonly kv: KvNamespaceLike;
  private readonly prefix: string;
  private readonly nowMs: () => number;

  constructor(kv: KvNamespaceLike, options?: { prefix?: string; nowMs?: () => number }) {
    this.kv = kv;
    this.prefix = options?.prefix ?? 'cfmcp:';
    this.nowMs = options?.nowMs ?? (() => Date.now());
  }

  private fullKey(key: string): string {
    return `${this.prefix}${key}`;
  }

  async get<T = unknown>(key: string): Promise<T | null> {
    const raw = (await this.kv.get(this.fullKey(key), 'json')) as KvEnvelope | null;
    if (!raw || typeof raw !== 'object' || !('v' in raw)) return null;
    if (raw.exp !== null && this.nowMs() >= raw.exp) {
      return null;
    }
    return raw.v as T;
  }

  async put(key: string, value: unknown, ttlSeconds?: number): Promise<void> {
    const exp = ttlSeconds !== undefined && ttlSeconds > 0 ? this.nowMs() + ttlSeconds * 1000 : null;
    const envelope: KvEnvelope = { v: value, exp };
    // Cloudflare KV minimum expirationTtl is 60 seconds.
    const kvTtl = ttlSeconds !== undefined && ttlSeconds > 0 ? Math.max(60, Math.ceil(ttlSeconds)) : undefined;
    await this.kv.put(
      this.fullKey(key),
      JSON.stringify(envelope),
      kvTtl ? { expirationTtl: kvTtl } : undefined,
    );
  }

  async delete(key: string): Promise<void> {
    await this.kv.delete(this.fullKey(key));
  }

  async consumeOnce<T = unknown>(key: string): Promise<T | null> {
    const value = await this.get<T>(key);
    if (value === null) return null;
    await this.delete(key);
    return value;
  }
}

/**
 * Cloudflare D1 adapter with atomic single-use consumption via `DELETE ... RETURNING`.
 * Ideal for preserving account-wide free KV write quota (1,000/day).
 *
 * Expected table:
 *   CREATE TABLE IF NOT EXISTS oauth_store (
 *     key TEXT PRIMARY KEY,
 *     value TEXT NOT NULL,
 *     expires_at_ms INTEGER
 *   );
 */
export class D1OAuthStore implements OAuthStore {
  private readonly db: D1LikeDatabase;
  private readonly table: string;
  private readonly nowMs: () => number;

  constructor(db: D1LikeDatabase, options?: { tableName?: string; nowMs?: () => number }) {
    const table = options?.tableName ?? 'oauth_store';
    if (!/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(table)) {
      throw new Error('Invalid D1 oauth_store table name');
    }
    this.db = db;
    this.table = table;
    this.nowMs = options?.nowMs ?? (() => Date.now());
  }

  async get<T = unknown>(key: string): Promise<T | null> {
    const row = await this.db
      .prepare(`SELECT value, expires_at_ms FROM ${this.table} WHERE key = ?`)
      .bind(key)
      .first<{ value: string; expires_at_ms: number | null }>();
    if (!row) return null;
    if (row.expires_at_ms !== null && this.nowMs() >= row.expires_at_ms) {
      await this.db.prepare(`DELETE FROM ${this.table} WHERE key = ? AND expires_at_ms <= ?`).bind(key, this.nowMs()).run();
      return null;
    }
    return JSON.parse(row.value) as T;
  }

  async put(key: string, value: unknown, ttlSeconds?: number): Promise<void> {
    const exp = ttlSeconds !== undefined && ttlSeconds > 0 ? this.nowMs() + ttlSeconds * 1000 : null;
    await this.db
      .prepare(
        `INSERT INTO ${this.table} (key, value, expires_at_ms) VALUES (?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, expires_at_ms = excluded.expires_at_ms`,
      )
      .bind(key, JSON.stringify(value), exp)
      .run();
  }

  async delete(key: string): Promise<void> {
    await this.db.prepare(`DELETE FROM ${this.table} WHERE key = ?`).bind(key).run();
  }

  async consumeOnce<T = unknown>(key: string): Promise<T | null> {
    const row = await this.db
      .prepare(`DELETE FROM ${this.table} WHERE key = ? RETURNING value, expires_at_ms`)
      .bind(key)
      .first<{ value: string; expires_at_ms: number | null }>();
    if (!row) return null;
    if (row.expires_at_ms !== null && this.nowMs() >= row.expires_at_ms) {
      return null;
    }
    return JSON.parse(row.value) as T;
  }

  /** Removes expired rows from `oauth_store`. Intended for daily scheduled maintenance. */
  async pruneExpired(now = this.nowMs()): Promise<number> {
    const res = await this.db
      .prepare(`DELETE FROM ${this.table} WHERE expires_at_ms IS NOT NULL AND expires_at_ms <= ?`)
      .bind(now)
      .run();
    return res.meta?.changes ?? 0;
  }
}

/**
 * Convenience daily maintenance helper for Workers using D1OAuthStore and/or createD1RateLimiter.
 * Deletes expired `oauth_store` rows and old `request_guards` windows in one call.
 */
export async function pruneD1Maintenance(
  db: D1LikeDatabase,
  options?: {
    oauthTable?: string;
    guardsTable?: string;
    guardMaxAgeMs?: number;
    nowMs?: number;
  },
): Promise<{ oauthPruned: number; guardsPruned: number }> {
  const oauthTable = options?.oauthTable ?? 'oauth_store';
  const guardsTable = options?.guardsTable ?? 'request_guards';
  if (!/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(oauthTable) || !/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(guardsTable)) {
    throw new Error('Invalid D1 table name');
  }
  const now = options?.nowMs ?? Date.now();
  const guardCutoff = now - (options?.guardMaxAgeMs ?? 2 * 24 * 60 * 60 * 1000);
  const [oauthRes, guardRes] = await Promise.all([
    db
      .prepare(`DELETE FROM ${oauthTable} WHERE expires_at_ms IS NOT NULL AND expires_at_ms <= ?`)
      .bind(now)
      .run(),
    db.prepare(`DELETE FROM ${guardsTable} WHERE window_start_ms < ?`).bind(guardCutoff).run(),
  ]);
  return {
    oauthPruned: oauthRes.meta?.changes ?? 0,
    guardsPruned: guardRes.meta?.changes ?? 0,
  };
}

export const D1_OAUTH_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS oauth_store (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  expires_at_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_oauth_store_exp ON oauth_store (expires_at_ms);

CREATE TABLE IF NOT EXISTS request_guards (
  bucket TEXT PRIMARY KEY,
  window_start_ms INTEGER NOT NULL,
  count INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_request_guards_window ON request_guards (window_start_ms);
`.trim();
