/**
 * Security controls: redirect_uri policy, bounded body reading, security headers,
 * CORS, log redaction, and rate-limit adapters.
 */

import { sha256Hex } from './crypto.js';
import type { CorsPolicy, RateLimitHook, RedirectUriPolicy, SafeLogger } from './types.js';

export class HttpBodyError extends Error {
  constructor(
    readonly status: number,
    readonly code: 'BODY_TOO_LARGE' | 'INVALID_JSON' | 'INVALID_FORM' | 'EMPTY_BODY' | 'UNSUPPORTED_MEDIA_TYPE',
    message: string,
  ) {
    super(message);
    this.name = 'HttpBodyError';
  }
}

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function normalizeOrigin(raw: string): string {
  const url = new URL(raw);
  const isLoopback = isLoopbackHost(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLoopback)) {
    throw new Error('Origin must use https:, or http: on loopback for local development');
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new Error('Origin must not contain credentials, query, or fragment');
  }
  return url.origin;
}

export function isLoopbackHost(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h === 'localhost' || h === '127.0.0.1' || h === '::1' || h === '[::1]';
}

const PRIVATE_SCHEME_RE = /^[a-z][a-z0-9+.-]*\.[a-z0-9+.-]+:$/i;
const DANGEROUS_SCHEMES = new Set([
  'javascript:',
  'data:',
  'vbscript:',
  'file:',
  'blob:',
  'about:',
  'mailto:',
]);

export interface RedirectValidationResult {
  valid: boolean;
  reason?: string;
  normalized?: string;
  isLoopback?: boolean;
}

/**
 * Fail-closed redirect_uri validation.
 * Rejects dangerous schemes, credentials (userinfo), fragments, control chars,
 * non-HTTPS remote URLs, and hosts outside allowedHosts.
 */
export function validateRedirectUri(
  uri: unknown,
  policy: RedirectUriPolicy,
): RedirectValidationResult {
  if (typeof uri !== 'string' || uri.length === 0 || uri.length > 2048) {
    return { valid: false, reason: 'redirect_uri must be a non-empty string' };
  }
  if (/[\u0000-\u001f\u007f\s]/.test(uri)) {
    return { valid: false, reason: 'redirect_uri contains control characters or whitespace' };
  }
  if (uri.includes('#')) {
    return { valid: false, reason: 'redirect_uri must not contain a fragment' };
  }
  if (uri.includes('\\')) {
    return { valid: false, reason: 'redirect_uri must not contain backslashes' };
  }

  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    return { valid: false, reason: 'redirect_uri is not a valid URL' };
  }

  const scheme = parsed.protocol.toLowerCase();
  if (DANGEROUS_SCHEMES.has(scheme)) {
    return { valid: false, reason: `forbidden scheme: ${scheme}` };
  }
  if (parsed.username || parsed.password) {
    return { valid: false, reason: 'redirect_uri must not contain userinfo' };
  }
  if (parsed.hash) {
    return { valid: false, reason: 'redirect_uri must not contain a fragment' };
  }

  if (scheme === 'http:') {
    if (policy.allowLoopbackHttp && isLoopbackHost(parsed.hostname)) {
      return { valid: true, normalized: uri, isLoopback: true };
    }
    return { valid: false, reason: 'http redirect_uri is only allowed on loopback when enabled' };
  }

  if (scheme === 'https:') {
    const host = parsed.hostname.toLowerCase();
    if (!host) {
      return { valid: false, reason: 'missing hostname' };
    }
    if (policy.allowAnyHttpsHost) {
      return { valid: true, normalized: uri, isLoopback: isLoopbackHost(host) };
    }
    const allowed = (policy.allowedHosts ?? [])
      .map((h) => h.trim().toLowerCase().replace(/^\.+/, ''))
      .filter(Boolean);
    if (allowed.length === 0) {
      return { valid: false, reason: 'no allowed redirect hosts configured (fail-closed)' };
    }
    const matched = allowed.some((entry) => host === entry || host.endsWith(`.${entry}`));
    if (!matched) {
      return { valid: false, reason: `redirect host "${host}" is not in allowedHosts` };
    }
    return { valid: true, normalized: uri, isLoopback: isLoopbackHost(host) };
  }

  if (policy.allowPrivateUseSchemes && PRIVATE_SCHEME_RE.test(scheme)) {
    return { valid: true, normalized: uri, isLoopback: false };
  }

  return { valid: false, reason: `unsupported redirect_uri scheme: ${scheme}` };
}

/**
 * Matches a candidate redirect_uri against a client's registered redirect_uris.
 * Exact string match for HTTPS/private schemes; RFC 8252 port-flexible match for loopback HTTP.
 */
export function matchRegisteredRedirectUri(
  candidate: string,
  registeredUris: readonly string[],
  allowLoopbackPortVariance = true,
): boolean {
  if (registeredUris.includes(candidate)) return true;
  if (!allowLoopbackPortVariance) return false;

  let cand: URL;
  try {
    cand = new URL(candidate);
  } catch {
    return false;
  }
  if (cand.protocol !== 'http:' || !isLoopbackHost(cand.hostname)) return false;

  const loopback = /^(http:\/\/(?:localhost|127\.0\.0\.1|\[::1\]))(?::\d+)?([/?].*|$)$/i;
  const match = loopback.exec(candidate);
  if (!match) return false;
  return registeredUris.some((uri) => {
    const registered = loopback.exec(uri);
    return registered && registered[1] === match[1] && registered[2] === match[2];
  });
}

export function buildSecurityHeaders(
  kind: 'json' | 'html' | 'consent' | 'mcp',
  extra?: Record<string, string>,
): Headers {
  const headers = new Headers();
  headers.set('cache-control', 'no-store');
  headers.set('x-content-type-options', 'nosniff');
  headers.set('referrer-policy', 'no-referrer');

  if (kind === 'json' || kind === 'mcp') {
    headers.set('content-type', 'application/json; charset=utf-8');
  } else if (kind === 'html') {
    headers.set('content-type', 'text/html; charset=utf-8');
    headers.set('x-frame-options', 'DENY');
    headers.set(
      'content-security-policy',
      "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
    );
  } else if (kind === 'consent') {
    headers.set('content-type', 'text/html; charset=utf-8');
    headers.set('x-frame-options', 'DENY');
    headers.set(
      'content-security-policy',
      "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https:; frame-ancestors 'none'",
    );
  }

  if (extra) {
    for (const [k, v] of Object.entries(extra)) {
      headers.set(k, v);
    }
  }
  return headers;
}

export function applyCorsHeaders(
  request: Request,
  headers: Headers,
  policy?: CorsPolicy,
): void {
  if (!policy || !policy.allowedOrigins) return;
  const reqOrigin = request.headers.get('origin');
  if (!reqOrigin) return;

  if (policy.allowedOrigins === '*') {
    headers.set('access-control-allow-origin', '*');
  } else if (policy.allowedOrigins.includes(reqOrigin)) {
    headers.set('access-control-allow-origin', reqOrigin);
    headers.append('vary', 'Origin');
  } else {
    return;
  }

  if (policy.exposeHeaders?.length) {
    headers.set('access-control-expose-headers', policy.exposeHeaders.join(', '));
  }
}

export function handleCorsPreflight(request: Request, policy?: CorsPolicy): Response | null {
  if (request.method !== 'OPTIONS') return null;
  const headers = new Headers();
  headers.set('cache-control', 'no-store');
  if (!policy || !policy.allowedOrigins) {
    return new Response(null, { status: 204, headers });
  }
  applyCorsHeaders(request, headers, policy);
  if (headers.has('access-control-allow-origin')) {
    headers.set(
      'access-control-allow-methods',
      (policy.allowMethods ?? ['GET', 'POST', 'OPTIONS']).join(', '),
    );
    headers.set(
      'access-control-allow-headers',
      (
        policy.allowHeaders ?? [
          'Authorization',
          'Content-Type',
          'Accept',
          'Mcp-Session-Id',
          'MCP-Protocol-Version',
        ]
      ).join(', '),
    );
    headers.set('access-control-max-age', String(policy.maxAgeSeconds ?? 600));
  }
  return new Response(null, { status: 204, headers });
}

/**
 * Streams a request body with a strict byte ceiling, aborting early if exceeded.
 * Never buffers arbitrarily large payloads into Worker memory.
 */
export async function readBoundedBytes(request: Request, maxBytes: number): Promise<Uint8Array> {
  const declared = request.headers.get('content-length');
  if (declared !== null) {
    const parsedLen = Number(declared);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      throw new HttpBodyError(413, 'BODY_TOO_LARGE', `Request body exceeds ${maxBytes} bytes`);
    }
  }

  const body = request.body;
  if (!body) {
    return new Uint8Array(0);
  }

  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel('body too large');
        throw new HttpBodyError(413, 'BODY_TOO_LARGE', `Request body exceeds ${maxBytes} bytes`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  if (chunks.length === 0) return new Uint8Array(0);
  if (chunks.length === 1) return chunks[0]!;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

const textDecoder = new TextDecoder();

export async function readBoundedText(request: Request, maxBytes: number): Promise<string> {
  const bytes = await readBoundedBytes(request, maxBytes);
  return textDecoder.decode(bytes);
}

export async function readBoundedJson<T = unknown>(
  request: Request,
  maxBytes: number,
  options?: { requireContentType?: boolean },
): Promise<{ text: string; value: T }> {
  if (options?.requireContentType) {
    const ct = (request.headers.get('content-type') ?? '').split(';', 1)[0]?.trim().toLowerCase();
    if (ct !== 'application/json') {
      throw new HttpBodyError(
        415,
        'UNSUPPORTED_MEDIA_TYPE',
        'Content-Type must be application/json',
      );
    }
  }
  const text = await readBoundedText(request, maxBytes);
  if (text.trim().length === 0) {
    throw new HttpBodyError(400, 'EMPTY_BODY', 'Request body is empty');
  }
  try {
    return { text, value: JSON.parse(text) as T };
  } catch {
    throw new HttpBodyError(400, 'INVALID_JSON', 'Request body is not valid JSON');
  }
}

/* ------------------------------------------------------------------ */
/* Log Redaction                                                       */
/* ------------------------------------------------------------------ */

const SENSITIVE_KEY_RE =
  /^(authorization|cookie|set-cookie|password|passphrase|secret|token|access_token|refresh_token|code|code_verifier|client_secret|api_key|apikey|x-api-key|x-auth-token|cf-access-jwt-assertion)$/i;

const SECRET_VALUE_PATTERNS: RegExp[] = [
  /\bBearer\s+[A-Za-z0-9._~+/-]{8,}=*/gi,
  /\bBasic\s+[A-Za-z0-9+/=]{8,}/gi,
  /\b(?:sk|cfat|ghp|gho|ghu|ghs|ghr|github_pat|xox[baprs])_[A-Za-z0-9_-]{8,}\b/g,
  /\bsk-[A-Za-z0-9_-]{16,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g, // # leak-guard-allow:LG-CCF1466D
  /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g,
  /((?:authorization|x-api-key|x-auth-token|access_token|refresh_token|client_secret|code_verifier|passphrase|password|secret|token)["']?\s*[=:]\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s&;,}"']+)/gi,
];

export function redactString(input: string, extraSecrets: readonly string[] = []): string {
  let out = input;
  for (const secret of extraSecrets) {
    if (secret && secret.length >= 4) {
      out = out.split(secret).join('[REDACTED]');
    }
  }
  for (const pattern of SECRET_VALUE_PATTERNS) {
    pattern.lastIndex = 0;
    out = out.replace(pattern, (match, prefix?: string) => {
      if (typeof prefix === 'string' && prefix.length > 0 && match.startsWith(prefix)) {
        return `${prefix}[REDACTED]`;
      }
      return '[REDACTED]';
    });
  }
  return out;
}

export function redactValue(
  value: unknown,
  extraSecrets: readonly string[] = [],
  depth = 0,
): unknown {
  if (depth > 8) return '[TRUNCATED]';
  if (typeof value === 'string') return redactString(value, extraSecrets);
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) {
    return value.map((item) => redactValue(item, extraSecrets, depth + 1));
  }
  const out: Record<string, unknown> = Object.create(null);
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    const safeKey = redactString(k, extraSecrets);
    if (SENSITIVE_KEY_RE.test(k) || /(secret|token|password|passphrase|verifier|cookie|jwt)/i.test(k)) {
      out[safeKey] = '[REDACTED]';
    } else {
      out[safeKey] = redactValue(v, extraSecrets, depth + 1);
    }
  }
  return out;
}

export function createSafeLogger(options?: {
  sink?: (level: 'info' | 'warn' | 'error', line: string) => void;
  secrets?: () => readonly string[];
}): SafeLogger {
  const sink =
    options?.sink ??
    ((level, line) => {
      if (level === 'error') console.error(line);
      else if (level === 'warn') console.warn(line);
      else console.info(line);
    });

  const emit = (level: 'info' | 'warn' | 'error', event: string, data?: Record<string, unknown>) => {
    const secrets = options?.secrets ? options.secrets() : [];
    const safeRecord = {
      level,
      event: redactString(event, secrets),
      ts: new Date().toISOString(),
      ...(data ? (redactValue(data, secrets) as Record<string, unknown>) : {}),
    };
    sink(level, JSON.stringify(safeRecord));
  };

  return {
    info: (event, data) => emit('info', event, data),
    warn: (event, data) => emit('warn', event, data),
    error: (event, data) => emit('error', event, data),
  };
}

/* ------------------------------------------------------------------ */
/* Rate Limiting Helpers                                               */
/* ------------------------------------------------------------------ */

export async function clientIpKey(request: Request): Promise<string> {
  const ip =
    request.headers.get('cf-connecting-ip') ||
    request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ||
    'local';
  return (await sha256Hex(ip)).slice(0, 24);
}

/**
 * In-memory fixed-window rate limiter (suitable for tests or single-DO execution).
 */
export function createMemoryRateLimiter(
  nowFn: () => number = () => Date.now(),
  maxEntries = 4096,
): RateLimitHook {
  const buckets = new Map<string, { windowStart: number; count: number; windowMs: number }>();
  return ({ bucket, key, limit, windowSeconds }) => {
    if (!Number.isInteger(limit) || limit <= 0) {
      return { allowed: false, remaining: 0, retryAfterSeconds: Math.max(1, windowSeconds) };
    }
    const now = nowFn();
    const windowMs = windowSeconds * 1000;
    const id = `${bucket}:${key}`;
    const entry = buckets.get(id);
    if (!entry || now - entry.windowStart >= windowMs || now < entry.windowStart) {
      if (!entry && buckets.size >= maxEntries) {
        for (const [k, v] of buckets) {
          if (now - v.windowStart >= v.windowMs || now < v.windowStart) buckets.delete(k);
        }
        if (buckets.size >= maxEntries) {
          const oldest = buckets.keys().next().value;
          if (oldest !== undefined) buckets.delete(oldest);
        }
      }
      buckets.set(id, { windowStart: now, count: 1, windowMs });
      return { allowed: true, remaining: limit - 1, retryAfterSeconds: 0 };
    }
    if (entry.count >= limit) {
      const retry = Math.max(1, Math.ceil((windowMs - (now - entry.windowStart)) / 1000));
      return { allowed: false, remaining: 0, retryAfterSeconds: retry };
    }
    entry.count += 1;
    return { allowed: true, remaining: Math.max(0, limit - entry.count), retryAfterSeconds: 0 };
  };
}

export interface D1LikeDatabase {
  prepare(query: string): {
    bind(...values: unknown[]): {
      first<T = Record<string, unknown>>(): Promise<T | null>;
      run(): Promise<{ meta?: { changes?: number } }>;
    };
  };
}

/**
 * Atomic D1 fixed-window rate limiter.
 * Avoids KV write quota exhaustion and eliminates SELECT-then-UPDATE races via single UPSERT.
 *
 * Expected table:
 *   CREATE TABLE IF NOT EXISTS request_guards (
 *     bucket TEXT PRIMARY KEY,
 *     window_start_ms INTEGER NOT NULL,
 *     count INTEGER NOT NULL
 *   );
 */
export function createD1RateLimiter(
  db: D1LikeDatabase,
  options?: { tableName?: string; nowFn?: () => number },
): RateLimitHook {
  const table = options?.tableName ?? 'request_guards';
  if (!/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(table)) {
    throw new Error('Invalid D1 rate-limit table name');
  }
  const nowFn = options?.nowFn ?? (() => Date.now());

  return async ({ bucket, key, limit, windowSeconds }) => {
    if (!Number.isInteger(limit) || limit <= 0) {
      return { allowed: false, remaining: 0, retryAfterSeconds: Math.max(1, windowSeconds) };
    }
    const now = nowFn();
    const windowMs = windowSeconds * 1000;
    const id = `${bucket}:${key}`;
    const row = await db
      .prepare(
        `INSERT INTO ${table} (bucket, window_start_ms, count) VALUES (?, ?, 1)
         ON CONFLICT(bucket) DO UPDATE SET
           window_start_ms = CASE
             WHEN (? - ${table}.window_start_ms) >= ? OR ? < ${table}.window_start_ms THEN ?
             ELSE ${table}.window_start_ms
           END,
           count = CASE
             WHEN (? - ${table}.window_start_ms) >= ? OR ? < ${table}.window_start_ms THEN 1
             ELSE ${table}.count + 1
           END
         RETURNING window_start_ms, count`,
      )
      .bind(id, now, now, windowMs, now, now, now, windowMs, now)
      .first<{ window_start_ms: number; count: number }>();

    if (!row) {
      return { allowed: false, remaining: 0, retryAfterSeconds: Math.max(1, windowSeconds) };
    }
    if (row.count > limit) {
      const retry = Math.max(1, Math.ceil((windowMs - (now - row.window_start_ms)) / 1000));
      return { allowed: false, remaining: 0, retryAfterSeconds: retry };
    }
    return { allowed: true, remaining: Math.max(0, limit - row.count), retryAfterSeconds: 0 };
  };
}
