/**
 * Operator identity gates for /authorize:
 * 1. Cloudflare Access RS256 JWT verification via native WebCrypto + cached JWKS (no jose dependency).
 * 2. Deployment passphrase (supports both PBKDF2-SHA256 hashes and constant-time SHA-256 secrets).
 * Both modes fail closed when unconfigured.
 */

import {
  base64UrlDecode,
  sha256Hex,
  timingSafeEqual,
  verifyPbkdf2Sha256,
} from './crypto.js';
import type { OperatorIdentity } from './types.js';

const JWKS_TTL_MS = 5 * 60 * 1000;
const JWKS_REFRESH_COOLDOWN_MS = 30_000;
const CLOCK_SKEW_SECONDS = 60;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

interface CachedJwks {
  keys: JsonWebKey[];
  cryptoKeys: Map<string, Promise<CryptoKey>>;
  expiresAt: number;
}

const jwksCache = new Map<string, CachedJwks>();

export function clearJwksCache(): void {
  jwksCache.clear();
}

export interface AccessConfig {
  teamDomain: string;
  audience: string;
  allowedEmails?: string[];
  fetchImpl?: typeof fetch;
  nowSeconds?: () => number;
}

export interface OperatorGateConfig {
  /** Subject hash namespace prefix (e.g. "my-mcp-worker"). Preserves stable subject IDs across deployments. */
  subjectPrefix: string;
  access?: {
    teamDomain?: string;
    audience?: string;
    allowedEmails?: string[];
  };
  /** High-entropy plain passphrase secret (checked via domain-separated SHA-256 constant-time compare). */
  passphrase?: string;
  /** PBKDF2-SHA256 hash (`pbkdf2_sha256$100000$<b64salt>$<b64hash>`). */
  passphraseHash?: string;
  /**
   * When true (recommended in production), if Access is configured, passphrase fallback is disabled
   * even if passphrase/passphraseHash is still present in env. Default: true.
   */
  strictAccessMode?: boolean;
  /** Optional custom operator resolver (e.g., upstream OAuth callback). */
  customAuthenticate?: (
    request: Request,
    form?: FormData,
  ) => Promise<OperatorIdentity | null> | OperatorIdentity | null;
  fetchImpl?: typeof fetch;
  nowSeconds?: () => number;
}

export async function deriveSubject(prefix: string, value: string): Promise<string> {
  return (await sha256Hex(`${prefix}:${value}`)).slice(0, 32);
}

export function deriveLabel(emailOrName: string): string {
  const local = emailOrName.split('@')[0] ?? 'operator';
  return local.replace(/[^a-z0-9._-]/gi, '') || 'operator';
}

function normalizeTeamHost(teamDomain: string): string {
  return teamDomain
    .trim()
    .replace(/^https?:\/\//i, '')
    .replace(/\/+$/, '')
    .toLowerCase();
}

function parseCookie(request: Request, name: string): string | null {
  const header = request.headers.get('cookie') ?? '';
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx < 0) continue;
    if (part.slice(0, idx).trim() === name) {
      try {
        return decodeURIComponent(part.slice(idx + 1).trim());
      } catch {
        return part.slice(idx + 1).trim();
      }
    }
  }
  return null;
}

async function fetchJwks(
  teamHost: string,
  forceRefresh: boolean,
  fetchImpl: typeof fetch,
  nowMs: number,
): Promise<CachedJwks> {
  const cached = jwksCache.get(teamHost);
  if (cached && cached.expiresAt > nowMs && (!forceRefresh ||
      nowMs - (cached.expiresAt - JWKS_TTL_MS) < JWKS_REFRESH_COOLDOWN_MS)) {
    return cached;
  }
  const res = await fetchImpl(`https://${teamHost}/cdn-cgi/access/certs`, {
    headers: { accept: 'application/json' },
  });
  if (!res.ok) {
    throw new Error(`Cloudflare Access JWKS fetch failed (${res.status})`);
  }
  const body = (await res.json()) as { keys?: JsonWebKey[] };
  const keys = Array.isArray(body.keys) ? body.keys : [];
  const entry: CachedJwks = { keys, cryptoKeys: new Map(), expiresAt: nowMs + JWKS_TTL_MS };
  jwksCache.set(teamHost, entry);
  return entry;
}

function getImportedRsaKey(entry: CachedJwks, jwk: JsonWebKey, idx: number): Promise<CryptoKey> {
  const cacheId = typeof (jwk as { kid?: string }).kid === 'string'
    ? (jwk as { kid: string }).kid
    : `#${idx}`;
  let keyPromise = entry.cryptoKeys.get(cacheId);
  if (!keyPromise) {
    keyPromise = crypto.subtle.importKey(
      'jwk',
      jwk,
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify'],
    );
    entry.cryptoKeys.set(cacheId, keyPromise);
  }
  return keyPromise;
}

export async function verifyCloudflareAccessJwt(
  token: string,
  config: AccessConfig,
): Promise<{ email: string; sub?: string; claims: Record<string, unknown> } | null> {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];
  if (!headerB64 || !payloadB64 || !sigB64) return null;

  let header: { alg?: unknown; kid?: unknown };
  let payload: Record<string, unknown>;
  let sigBytes: Uint8Array<ArrayBuffer>;
  try {
    header = JSON.parse(decoder.decode(base64UrlDecode(headerB64)));
    payload = JSON.parse(decoder.decode(base64UrlDecode(payloadB64)));
    sigBytes = base64UrlDecode(sigB64);
  } catch {
    return null;
  }

  if (!header || !payload || header.alg !== 'RS256') return null;

  const teamHost = normalizeTeamHost(config.teamDomain);
  if (!teamHost) return null;
  const expectedIssuer = `https://${teamHost}`;
  if (payload.iss !== expectedIssuer) return null;

  const aud = payload.aud;
  const audiences = Array.isArray(aud) ? aud : [aud];
  if (!audiences.includes(config.audience.trim())) return null;

  const now = config.nowSeconds ? config.nowSeconds() : Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp) || payload.exp + CLOCK_SKEW_SECONDS <= now) return null;
  if (payload.nbf !== undefined && (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf) || payload.nbf - CLOCK_SKEW_SECONDS > now)) return null;

  const email = typeof payload.email === 'string' ? payload.email.trim().toLowerCase() : '';
  if (!email) return null;

  if (config.allowedEmails !== undefined) {
    const normalizedAllowed = config.allowedEmails
      .map((e) => e.trim().toLowerCase())
      .filter(Boolean);
    if (normalizedAllowed.length === 0 || !normalizedAllowed.includes(email)) {
      return null;
    }
  }

  const signingInput = encoder.encode(`${headerB64}.${payloadB64}`);
  const fetchImpl = config.fetchImpl ?? fetch;

  for (const force of [false, true]) {
    let entry: CachedJwks;
    try {
      entry = await fetchJwks(teamHost, force, fetchImpl, now * 1000);
    } catch {
      return null;
    }
    const candidates = entry.keys
      .map((jwk, idx) => ({ jwk, idx }))
      .filter(
        ({ jwk }) =>
          jwk.kty === 'RSA' &&
          (typeof header.kid !== 'string' || (jwk as { kid?: string }).kid === header.kid),
      );
    for (const { jwk, idx } of candidates) {
      try {
        const key = await getImportedRsaKey(entry, jwk, idx);
        const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, sigBytes, signingInput);
        if (ok) {
          return {
            email,
            sub: typeof payload.sub === 'string' ? payload.sub : undefined,
            claims: payload,
          };
        }
      } catch {
        // Try next key or refreshed JWKS, then fail closed.
      }
    }
    if (candidates.length) return null;
  }
  return null;
}

export function resolveOperatorMode(
  config: OperatorGateConfig,
): 'cf-access' | 'passphrase' | 'custom' | 'none' {
  if (config.customAuthenticate) return 'custom';
  const team = config.access?.teamDomain?.trim();
  const audience = config.access?.audience?.trim();
  if ((team || audience) && !(team && audience) && (config.strictAccessMode ?? true)) return 'none';
  const hasAccess = Boolean(team && audience);
  const hasPassphrase = Boolean(config.passphrase?.trim() || config.passphraseHash?.trim());
  if (hasAccess) return 'cf-access';
  if (hasPassphrase) return 'passphrase';
  return 'none';
}

export async function authenticateOperator(
  request: Request,
  config: OperatorGateConfig,
  form?: FormData,
): Promise<OperatorIdentity | null> {
  if (config.customAuthenticate) {
    return config.customAuthenticate(request, form);
  }

  if (resolveOperatorMode(config) === 'none') return null;

  const hasAccess = Boolean(config.access?.teamDomain?.trim() && config.access?.audience?.trim());
  const strictAccess = config.strictAccessMode ?? true;

  if (hasAccess) {
    const token =
      request.headers.get('cf-access-jwt-assertion') ?? parseCookie(request, 'CF_Authorization');
    if (token) {
      const verified = await verifyCloudflareAccessJwt(token, {
        teamDomain: config.access!.teamDomain!,
        audience: config.access!.audience!,
        allowedEmails: config.access!.allowedEmails,
        fetchImpl: config.fetchImpl,
        nowSeconds: config.nowSeconds,
      });
      if (verified) {
        return {
          subject: await deriveSubject(config.subjectPrefix, verified.email),
          label: deriveLabel(verified.email),
          email: verified.email,
          method: 'cf-access',
        };
      }
    }
    if (strictAccess) {
      return null;
    }
  }

  const candidate = form ? String(form.get('passphrase') ?? '') : '';
  if (!candidate) return null;

  let matched = false;
  if (config.passphraseHash?.trim()) {
    matched = await verifyPbkdf2Sha256(candidate, config.passphraseHash.trim());
  } else if (config.passphrase?.trim()) {
    matched = await timingSafeEqual(
      candidate,
      config.passphrase.trim(),
      `${config.subjectPrefix}:passphrase`,
    );
  }
  if (!matched) return null;

  const firstEmail = config.access?.allowedEmails
    ?.map((e) => e.trim().toLowerCase())
    .find(Boolean);
  const key = firstEmail ?? 'owner';
  return {
    subject: await deriveSubject(config.subjectPrefix, key),
    label: deriveLabel(firstEmail ?? 'owner'),
    ...(firstEmail ? { email: firstEmail } : {}),
    method: 'passphrase',
  };
}
