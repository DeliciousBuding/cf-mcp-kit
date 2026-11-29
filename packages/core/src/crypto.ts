/**
 * Native WebCrypto primitives for Cloudflare Workers (zero runtime dependencies).
 */

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const HEX_LUT = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));
const HMAC_KEY_CACHE_MAX = 16;
const hmacKeyCache = new Map<string, Promise<CryptoKey>>();

export function base64UrlEncode(bytes: Uint8Array): string {
  const CHUNK = 0x8000;
  let binary = '';
  for (let i = 0; i < bytes.length; i += CHUNK) {
    binary += String.fromCharCode(...bytes.subarray(i, i + CHUNK));
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function toBufferSource(bytes: Uint8Array): ArrayBuffer {
  const copy = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(copy).set(bytes);
  return copy;
}

export function base64UrlDecode(input: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(input)) {
    throw new Error('Invalid base64url characters');
  }
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (normalized.length % 4)) % 4;
  if (padLen === 3) {
    throw new Error('Invalid base64url length');
  }
  const binary = atob(normalized + '='.repeat(padLen));
  const bytes = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  if (padLen && base64UrlEncode(bytes) !== input) throw new Error('Non-canonical base64url encoding');
  return bytes;
}

export function base64ToBytes(value: string): Uint8Array<ArrayBuffer> {
  const binary = atob(value);
  const bytes = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function bytesToBase64(bytes: Uint8Array): string {
  const CHUNK = 0x8000;
  let binary = '';
  for (let i = 0; i < bytes.length; i += CHUNK) {
    binary += String.fromCharCode(...bytes.subarray(i, i + CHUNK));
  }
  return btoa(binary);
}

export function randomToken(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

export async function sha256Bytes(input: string | Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const data = typeof input === 'string' ? encoder.encode(input) : toBufferSource(input);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return new Uint8Array(digest);
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const bytes = await sha256Bytes(input);
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += HEX_LUT[bytes[i]!]!;
  }
  return out;
}

export async function sha256Base64Url(input: string | Uint8Array): Promise<string> {
  return base64UrlEncode(await sha256Bytes(input));
}

/**
 * Constant-time string comparison via domain-separated SHA-256 digests.
 * Hashing normalizes input lengths to 32 bytes, avoiding length timing leaks.
 */
export async function timingSafeEqual(
  candidate: string,
  expected: string,
  domain = 'cf-mcp-kit:cmp',
): Promise<boolean> {
  const [a, b] = await Promise.all([
    sha256Bytes(`${domain}:${candidate}`),
    sha256Bytes(`${domain}:${expected}`),
  ]);
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

export function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

const PKCE_VERIFIER_RE = /^[A-Za-z0-9._~-]{43,128}$/;
const PKCE_CHALLENGE_RE = /^[A-Za-z0-9_-]{43}$/;

export function isValidPkceVerifier(verifier: string): boolean {
  return PKCE_VERIFIER_RE.test(verifier);
}

export function isValidPkceChallenge(challenge: string): boolean {
  return PKCE_CHALLENGE_RE.test(challenge);
}

export async function computeS256Challenge(verifier: string): Promise<string> {
  return sha256Base64Url(verifier);
}

export async function verifyPkceS256(verifier: string, challenge: string): Promise<boolean> {
  if (!isValidPkceVerifier(verifier) || !isValidPkceChallenge(challenge)) {
    return false;
  }
  const computed = await computeS256Challenge(verifier);
  return timingSafeEqual(computed, challenge, 'cf-mcp-kit:pkce');
}

/**
 * Workers WebCrypto enforces a 100,000 iteration cap for PBKDF2.
 * Format: `pbkdf2_sha256$<iterations>$<b64salt>$<b64hash>`.
 */
const PBKDF2_MIN_ITERATIONS = 100_000;
const PBKDF2_MAX_ITERATIONS = 100_000;

export async function hashPbkdf2Sha256(
  password: string,
  iterations = PBKDF2_MAX_ITERATIONS,
): Promise<string> {
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const key = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, [
    'deriveBits',
  ]);
  const derived = new Uint8Array(
    await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, key, 256),
  );
  return `pbkdf2_sha256$${iterations}$${bytesToBase64(salt)}$${bytesToBase64(derived)}`;
}

export async function verifyPbkdf2Sha256(presented: string, stored: string): Promise<boolean> {
  if (!presented) return false;
  const parts = stored.split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2_sha256') return false;
  const iterations = Number(parts[1]);
  if (
    !Number.isInteger(iterations) ||
    iterations < PBKDF2_MIN_ITERATIONS ||
    iterations > PBKDF2_MAX_ITERATIONS
  ) {
    return false;
  }
  let salt: Uint8Array<ArrayBuffer>;
  let expected: Uint8Array<ArrayBuffer>;
  try {
    salt = base64ToBytes(parts[2]!);
    expected = base64ToBytes(parts[3]!);
  } catch {
    return false;
  }
  if (salt.length < 16 || expected.length !== 32) return false;
  const key = await crypto.subtle.importKey('raw', encoder.encode(presented), 'PBKDF2', false, [
    'deriveBits',
  ]);
  const derived = new Uint8Array(
    await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, key, 256),
  );
  return timingSafeEqualBytes(derived, expected);
}

export interface SignedTokenClaims {
  iss: string;
  aud: string;
  sub: string;
  cid: string;
  lbl: string;
  scp: string[];
  iat: number;
  exp: number;
  jti: string;
  gid?: string;
  typ: 'at+hmac';
}

async function importHmacKey(secret: string, domain: string): Promise<CryptoKey> {
  const cacheKey = `${domain}\0${secret}`;
  let cached = hmacKeyCache.get(cacheKey);
  if (cached) return cached;
  if (hmacKeyCache.size >= HMAC_KEY_CACHE_MAX) {
    const oldest = hmacKeyCache.keys().next().value;
    if (oldest !== undefined) hmacKeyCache.delete(oldest);
  }
  cached = (async () => {
    const material = await sha256Bytes(`${domain}:${secret}`);
    return crypto.subtle.importKey('raw', material, { name: 'HMAC', hash: 'SHA-256' }, false, [
      'sign',
      'verify',
    ]);
  })();
  hmacKeyCache.set(cacheKey, cached);
  return cached;
}

export async function signHmacToken(
  claims: SignedTokenClaims,
  secret: string,
  domain = 'cf-mcp-kit:at',
): Promise<string> {
  if (!secret || secret.length < 16) {
    throw new Error('HMAC signing secret must be at least 16 characters');
  }
  const headerB64 = base64UrlEncode(encoder.encode(JSON.stringify({ alg: 'HS256', typ: 'at+hmac' })));
  const payloadB64 = base64UrlEncode(encoder.encode(JSON.stringify(claims)));
  const signingInput = `${headerB64}.${payloadB64}`;
  const key = await importHmacKey(secret, domain);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, encoder.encode(signingInput)));
  return `${signingInput}.${base64UrlEncode(sig)}`;
}

export async function verifyHmacToken(
  token: string,
  secret: string,
  expected: {
    issuer: string;
    audience: string;
    nowSeconds?: number;
    clockSkewSeconds?: number;
    domain?: string;
  },
): Promise<SignedTokenClaims | null> {
  if (!secret || secret.length < 16) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];
  if (!headerB64 || !payloadB64 || !sigB64) return null;

  let header: { alg?: unknown; typ?: unknown };
  let payload: Partial<SignedTokenClaims>;
  let sigBytes: Uint8Array<ArrayBuffer>;
  try {
    header = JSON.parse(decoder.decode(base64UrlDecode(headerB64)));
    payload = JSON.parse(decoder.decode(base64UrlDecode(payloadB64)));
    sigBytes = base64UrlDecode(sigB64);
  } catch {
    return null;
  }

  if (!header || !payload || header.alg !== 'HS256' || header.typ !== 'at+hmac') return null;

  const key = await importHmacKey(secret, expected.domain ?? 'cf-mcp-kit:at');
  const validSig = await crypto.subtle.verify(
    'HMAC',
    key,
    sigBytes,
    encoder.encode(`${headerB64}.${payloadB64}`),
  );
  if (!validSig) return null;

  if (payload.typ !== 'at+hmac') return null;
  if (payload.iss !== expected.issuer) return null;
  if (payload.aud !== expected.audience) return null;
  if (typeof payload.sub !== 'string' || !payload.sub) return null;
  if (typeof payload.cid !== 'string' || !payload.cid) return null;
  if (typeof payload.lbl !== 'string') return null;
  if (typeof payload.jti !== 'string' || !payload.jti) return null;
  if (payload.gid !== undefined && (typeof payload.gid !== 'string' || !payload.gid)) return null;
  if (!Array.isArray(payload.scp) || !payload.scp.every((s) => typeof s === 'string')) return null;

  const now = expected.nowSeconds ?? Math.floor(Date.now() / 1000);
  const skew = expected.clockSkewSeconds ?? 0;
  if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) return null;
  if (typeof payload.iat !== 'number' || !Number.isFinite(payload.iat)) return null;
  if (payload.exp + skew <= now) return null;
  if (payload.iat - skew > now) return null;

  return payload as SignedTokenClaims;
}
