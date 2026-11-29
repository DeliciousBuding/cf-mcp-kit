/**
 * OAuth 2.1 + PKCE (S256 mandatory) + RFC 9728 Protected Resource Metadata +
 * RFC 8414 Authorization Server Metadata + RFC 7591 Dynamic Client Registration +
 * RFC 8707 Resource Indicators + RFC 7009 Token Revocation.
 *
 * Zero runtime dependencies; Cloudflare Workers native WebCrypto.
 */

import {
  isValidPkceChallenge,
  randomToken,
  signHmacToken,
  timingSafeEqual,
  verifyHmacToken,
  verifyPkceS256,
} from './crypto.js';
import {
  authenticateOperator,
  resolveOperatorMode,
  type OperatorGateConfig,
} from './identity.js';
import {
  applyCorsHeaders,
  buildSecurityHeaders,
  clientIpKey,
  escapeHtml,
  handleCorsPreflight,
  HttpBodyError,
  matchRegisteredRedirectUri,
  normalizeOrigin,
  readBoundedJson,
  readBoundedText,
  validateRedirectUri,
} from './security.js';
import { hashStorageKey } from './storage.js';
import type {
  AuthContext,
  CorsPolicy,
  OAuthStore,
  RateLimitHook,
  RedirectUriPolicy,
  SafeLogger,
} from './types.js';

export interface ConsentPageCustomization {
  /** Custom title suffix or brand display (defaults to serviceName) */
  brandName?: string;
  /** Custom footer note shown below Allow/Deny (plain text; automatically HTML-escaped) */
  footerNote?: string;
  /** Optional custom full-HTML renderer. Must still include hidden `handle` input and `decision=approve|deny` buttons. */
  renderHtml?: (params: {
    clientName: string;
    redirectHost: string;
    redirectIsLoopback: boolean;
    handle: string;
    scopes: string[];
    mode: 'cf-access' | 'passphrase' | 'custom';
    operatorLabel?: string;
    authorizeAction: string;
    serviceName: string;
    dataDescription?: string;
  }) => string;
}

export interface OAuthServerConfig {
  /** Canonical public origin, e.g. https://mcp.example.com or http://127.0.0.1:8787 */
  origin: string;
  /** Canonical MCP resource path, e.g. /mcp */
  resourcePath?: string;
  /** Human-readable server name shown on consent page and PRM */
  serviceName: string;
  /** Human-readable description of data accessed, shown on consent page */
  dataDescription?: string;
  /** Scopes supported by the authorization server */
  scopesSupported: string[];
  /** Scopes allowed to be granted right now (e.g. excludes write scope when writeEnabled=false) */
  allowedScopes?: string[];
  /** Scopes required to access the MCP resource (default: first scope in scopesSupported) */
  requiredScopes?: string[];
  /** Default scopes when client omits scope parameter */
  defaultScopes?: string[];
  /** Storage backend for clients, consent handles, auth codes, grants, and opaque/refresh tokens */
  store: OAuthStore;
  /**
   * Optional HMAC signing secret for stateless access tokens (`at+hmac`).
   * If omitted, access tokens are stored as hashed opaque records in `store`.
   * Signed access tokens are verified locally, then checked against stored revocation state.
   */
  tokenSigningSecret?: string;
  /** Strict redirect_uri allowlist policy (fail-closed by default) */
  redirectUriPolicy: RedirectUriPolicy;
  /** Operator identity gate for /authorize */
  operatorGate: OperatorGateConfig;
  /** Endpoint paths (customizable for legacy compatibility) */
  endpoints?: {
    authorize?: string;
    token?: string;
    register?: string;
    revoke?: string;
  };
  /** Token & transaction TTLs (seconds) */
  ttl?: {
    consentSeconds?: number;
    authCodeSeconds?: number;
    accessTokenSeconds?: number;
    refreshTokenSeconds?: number;
    clientRegistrationSeconds?: number;
  };
  /** Request body size limits (bytes) */
  maxBodyBytes?: {
    register?: number;
    token?: number;
    authorizePost?: number;
  };
  /** Optional CORS policy for metadata / OAuth endpoints */
  cors?: CorsPolicy;
  /** Optional rate-limit hook (applied to register, authorize, token, revoke) */
  rateLimit?: RateLimitHook;
  /** Optional safe logger */
  logger?: SafeLogger;
  /** Clock injection (ms) for deterministic testing */
  nowMs?: () => number;
  /** Optional consent page copy/template customization */
  consentPage?: ConsentPageCustomization;
  /**
   * Enable OpenID Connect discovery alias `/.well-known/openid-configuration` returning AS metadata.
   * Default: false (enable only for clients that probe OIDC discovery).
   */
  enableOidcDiscoveryAlias?: boolean;
}

interface ClientRecord {
  clientId: string;
  clientName: string;
  redirectUris: string[];
  tokenEndpointAuthMethod: 'none';
  createdAt: number;
}

interface ConsentTransaction {
  handle: string;
  browserBinding: string;
  clientId: string;
  clientName: string;
  redirectUri: string;
  redirectIsLoopback: boolean;
  state: string;
  codeChallenge: string;
  resource: string;
  scopes: string[];
  createdAt: number;
}

interface AuthCodeRecord {
  codeHash: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  resource: string;
  scopes: string[];
  subject: string;
  label: string;
  grantId: string;
  createdAt: number;
}

interface OpaqueAccessTokenRecord {
  tokenId: string;
  grantId: string;
  clientId: string;
  subject: string;
  label: string;
  scopes: string[];
  audience: string;
  issuer: string;
  exp: number;
}

interface RefreshTokenRecord {
  grantId: string;
  clientId: string;
  subject: string;
  label: string;
  scopes: string[];
  audience: string;
  issuer: string;
  exp: number;
  rotated?: boolean;
}

interface GrantRecord {
  grantId: string;
  clientId: string;
  subject: string;
  revoked: boolean;
  createdAt: number;
}

const CONSENT_COOKIE_NAME = 'cfmcp_consent';

const DEFAULT_ENDPOINTS = {
  authorize: '/authorize',
  token: '/oauth/token',
  register: '/oauth/register',
  revoke: '/oauth/revoke',
} as const;

const DEFAULT_TTL = {
  consentSeconds: 600,
  authCodeSeconds: 300,
  accessTokenSeconds: 3600,
  refreshTokenSeconds: 30 * 24 * 3600,
  clientRegistrationSeconds: 90 * 24 * 3600,
} as const;

const DEFAULT_MAX_BODY = {
  register: 16 * 1024,
  token: 16 * 1024,
  authorizePost: 16 * 1024,
} as const;

function parseScopeList(raw: string | null | undefined): string[] {
  if (!raw) return [];
  return raw
    .trim()
    .split(/\s+/)
    .filter(Boolean);
}

function getCookie(request: Request, name: string): string | null {
  const header = request.headers.get('cookie') ?? '';
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx < 0) continue;
    if (part.slice(0, idx).trim() === name) {
      return part.slice(idx + 1).trim();
    }
  }
  return null;
}

function extractBearerToken(request: Request): string | null {
  const header = request.headers.get('authorization');
  if (!header) return null;
  const match = header.match(/^Bearer\s+([^\s]+)$/i);
  return match?.[1] ?? null;
}

export interface VerifyBearerResult {
  ok: boolean;
  auth?: AuthContext;
  status?: 401 | 403;
  wwwAuthenticate?: string;
  error?: string;
}

export interface OAuthServer {
  readonly origin: string;
  readonly resourceUrl: string;
  readonly prmUrl: string;
  handleRequest(request: Request): Promise<Response | null>;
  verifyBearer(request: Request, requiredScopes?: string[]): Promise<VerifyBearerResult>;
  unauthorizedResponse(request: Request, error?: string, description?: string): Response;
  insufficientScopeResponse(request: Request, scopes: string[]): Response;
}

export function createOAuthServer(config: OAuthServerConfig): OAuthServer {
  const origin = normalizeOrigin(config.origin);
  const resourcePath = (config.resourcePath ?? '/mcp').startsWith('/')
    ? (config.resourcePath ?? '/mcp')
    : `/${config.resourcePath}`;
  const resourceUrl = `${origin}${resourcePath}`;
  const prmSuffixPath = `/.well-known/oauth-protected-resource${resourcePath === '/' ? '' : resourcePath}`;
  const prmUrl = `${origin}${prmSuffixPath}`;

  const endpoints = {
    authorize: config.endpoints?.authorize ?? DEFAULT_ENDPOINTS.authorize,
    token: config.endpoints?.token ?? DEFAULT_ENDPOINTS.token,
    register: config.endpoints?.register ?? DEFAULT_ENDPOINTS.register,
    revoke: config.endpoints?.revoke ?? DEFAULT_ENDPOINTS.revoke,
  };

  const ttl = {
    consentSeconds: config.ttl?.consentSeconds ?? DEFAULT_TTL.consentSeconds,
    authCodeSeconds: config.ttl?.authCodeSeconds ?? DEFAULT_TTL.authCodeSeconds,
    accessTokenSeconds: config.ttl?.accessTokenSeconds ?? DEFAULT_TTL.accessTokenSeconds,
    refreshTokenSeconds: config.ttl?.refreshTokenSeconds ?? DEFAULT_TTL.refreshTokenSeconds,
    clientRegistrationSeconds:
      config.ttl?.clientRegistrationSeconds ?? DEFAULT_TTL.clientRegistrationSeconds,
  };

  const maxBody = {
    register: config.maxBodyBytes?.register ?? DEFAULT_MAX_BODY.register,
    token: config.maxBodyBytes?.token ?? DEFAULT_MAX_BODY.token,
    authorizePost: config.maxBodyBytes?.authorizePost ?? DEFAULT_MAX_BODY.authorizePost,
  };

  const allowedScopesList = (config.allowedScopes ?? config.scopesSupported).filter(
    (s) => s !== 'offline_access',
  );
  const defaultScopesList = (config.defaultScopes ?? allowedScopesList.slice(0, 1)).filter((s) => allowedScopesList.includes(s));
  const requiredScopesList = config.requiredScopes ?? defaultScopesList;
  const nowMs = config.nowMs ?? (() => Date.now());
  const nowSeconds = () => Math.floor(nowMs() / 1000);
  const isHttps = origin.startsWith('https://');
  const consentCookieName = isHttps ? `__Host-${CONSENT_COOKIE_NAME}` : CONSENT_COOKIE_NAME;

  function jsonRes(request: Request, status: number, body: unknown, extra?: Record<string, string>): Response {
    const headers = buildSecurityHeaders('json', extra);
    applyCorsHeaders(request, headers, config.cors);
    return new Response(JSON.stringify(body), { status, headers });
  }

  function oauthError(
    request: Request,
    status: number,
    error: string,
    description?: string,
    extra?: Record<string, string>,
  ): Response {
    return jsonRes(
      request,
      status,
      {
        error,
        ...(description ? { error_description: description } : {}),
      },
      extra,
    );
  }

  function consentErrorPage(status: number, message: string): Response {
    const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex, nofollow"><title>Authorization error · ${escapeHtml(config.serviceName)}</title>
<style>body{font:15px/1.6 system-ui,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1.2rem}.warn{background:#fdd6;border:1px solid #e88;padding:.75rem;border-radius:8px}</style>
</head><body><h1>Authorization could not continue</h1><p class="warn">${escapeHtml(message)}</p>
<p>Return to your MCP client and start the connection again.</p></body></html>`;
    return new Response(html, { status, headers: buildSecurityHeaders('html') });
  }

  function renderConsentHtml(
    tx: ConsentTransaction,
    mode: 'cf-access' | 'passphrase' | 'custom',
    operatorLabel?: string,
  ): string {
    const redirectHostRaw = new URL(tx.redirectUri).host || tx.redirectUri;
    if (config.consentPage?.renderHtml) {
      return config.consentPage.renderHtml({
        clientName: tx.clientName || 'Unknown client',
        redirectHost: redirectHostRaw,
        redirectIsLoopback: tx.redirectIsLoopback,
        handle: tx.handle,
        scopes: tx.scopes,
        mode,
        operatorLabel,
        authorizeAction: endpoints.authorize,
        serviceName: config.consentPage.brandName ?? config.serviceName,
        dataDescription: config.dataDescription,
      });
    }
    const brand = escapeHtml(config.consentPage?.brandName ?? config.serviceName);
    const clientName = escapeHtml(tx.clientName || 'Unknown client');
    const redirectHost = escapeHtml(redirectHostRaw);
    const loopbackWarning = tx.redirectIsLoopback
      ? '<p class="warn">This authorization returns access to a local application on your machine. Continue only if you just initiated it.</p>'
      : '';
    const scopeInputs = tx.scopes
      .map(
        (s) =>
          `<label><input type="checkbox" name="scope" value="${escapeHtml(s)}" checked> <code>${escapeHtml(s)}</code></label>`,
      )
      .join('');
    const identityBlock =
      mode === 'passphrase'
        ? `<div class="card"><label for="passphrase">Operator passphrase</label><input id="passphrase" name="passphrase" type="password" autocomplete="current-password" required></div>`
        : `<p class="muted">Authenticated${operatorLabel ? ` as <strong>${escapeHtml(operatorLabel)}</strong>` : ''}.</p>`;
    const footerBlock = config.consentPage?.footerNote
      ? `<p class="muted" style="margin-top:1.25rem">${escapeHtml(config.consentPage.footerNote)}</p>`
      : '';

    return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex, nofollow"><title>Authorize ${clientName} · ${brand}</title>
<style>:root{color-scheme:light dark}body{font:15px/1.55 system-ui,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1.2rem}
.card{border:1px solid #8884;border-radius:10px;padding:1rem;margin:1rem 0}.warn{background:#fdd6;border:1px solid #e88;padding:.6rem .8rem;border-radius:8px}
.muted{color:#666}label{display:block;margin:.4rem 0}input[type=password]{width:100%;padding:.5rem;box-sizing:border-box}
.actions{display:flex;gap:.6rem;margin-top:1rem}button{font:inherit;padding:.55rem 1.1rem;border-radius:8px;border:1px solid #8886;cursor:pointer}
button.primary{background:#1a6;color:#fff;border-color:#1a6}</style></head>
<body><h1>Allow ${clientName} to access ${brand}?</h1>
${loopbackWarning}
<div class="card">
  <p><strong>Client:</strong> ${clientName}</p>
  <p><strong>Redirect host:</strong> <code>${redirectHost}</code></p>
  ${config.dataDescription ? `<p><strong>Access:</strong> ${escapeHtml(config.dataDescription)}</p>` : ''}
</div>
<form method="post" action="${escapeHtml(endpoints.authorize)}" autocomplete="off">
  <input type="hidden" name="handle" value="${escapeHtml(tx.handle)}">
  <fieldset style="border:0;padding:0;margin:0"><legend class="muted">Scopes</legend>${scopeInputs}</fieldset>
  ${identityBlock}
  <div class="actions">
    <button class="primary" type="submit" name="decision" value="approve">Allow</button>
    <button type="submit" name="decision" value="deny">Deny</button>
  </div>
</form>${footerBlock}</body></html>`;
  }

  async function checkRateLimit(
    request: Request,
    bucket: 'register' | 'authorize' | 'token' | 'revoke',
    limit: number,
    windowSeconds: number,
  ): Promise<Response | null> {
    if (!config.rateLimit) return null;
    const key = await clientIpKey(request);
    const verdict = await config.rateLimit({ request, bucket, key, limit, windowSeconds });
    if (!verdict.allowed) {
      return oauthError(
        request,
        429,
        'temporarily_unavailable',
        'Rate limit exceeded. Retry later.',
        { 'retry-after': String(Math.max(1, verdict.retryAfterSeconds)) },
      );
    }
    return null;
  }

  function resolveScopes(requested: string[]): string[] {
    if (requested.length === 0) return [...defaultScopesList];
    const filtered = requested.filter((s) => allowedScopesList.includes(s));
    return filtered;
  }

  function validateResourceParam(rawResource: string | null | undefined): string | null {
    if (!rawResource) return resourceUrl;
    const trimmed = rawResource.trim();
    if (trimmed === resourceUrl || trimmed === origin) {
      return resourceUrl;
    }
    return null;
  }

  async function issueTokenPair(params: {
    clientId: string;
    subject: string;
    label: string;
    scopes: string[];
    audience: string;
    grantId: string;
  }): Promise<{
    access_token: string;
    token_type: 'Bearer';
    expires_in: number;
    refresh_token: string;
    scope: string;
  }> {
    const iat = nowSeconds();
    const accessExp = iat + ttl.accessTokenSeconds;
    const refreshExp = iat + ttl.refreshTokenSeconds;
    const tokenId = randomToken(16);

    let accessToken: string;
    if (config.tokenSigningSecret) {
      accessToken = await signHmacToken(
        {
          iss: origin,
          aud: params.audience,
          sub: params.subject,
          cid: params.clientId,
          lbl: params.label,
          scp: params.scopes,
          iat,
          exp: accessExp,
          jti: tokenId,
          gid: params.grantId,
          typ: 'at+hmac',
        },
        config.tokenSigningSecret,
      );
    } else {
      accessToken = `at_${randomToken(32)}`;
      const atKey = await hashStorageKey('at', accessToken);
      const record: OpaqueAccessTokenRecord = {
        tokenId,
        grantId: params.grantId,
        clientId: params.clientId,
        subject: params.subject,
        label: params.label,
        scopes: params.scopes,
        audience: params.audience,
        issuer: origin,
        exp: accessExp,
      };
      await config.store.put(atKey, record, ttl.accessTokenSeconds);
    }

    const refreshToken = `rt_${randomToken(32)}`;
    const rtKey = await hashStorageKey('rt', refreshToken);
    const rtRecord: RefreshTokenRecord = {
      grantId: params.grantId,
      clientId: params.clientId,
      subject: params.subject,
      label: params.label,
      scopes: params.scopes,
      audience: params.audience,
      issuer: origin,
      exp: refreshExp,
    };
    await config.store.put(rtKey, rtRecord, ttl.refreshTokenSeconds);

    return {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: ttl.accessTokenSeconds,
      refresh_token: refreshToken,
      scope: params.scopes.join(' '),
    };
  }

  /* ------------------------------------------------------------------ */
  /* Endpoint Handlers                                                   */
  /* ------------------------------------------------------------------ */

  const prmBody = JSON.stringify({
    resource: resourceUrl,
    authorization_servers: [origin],
    scopes_supported: config.scopesSupported,
    bearer_methods_supported: ['header'],
    resource_name: config.serviceName,
  });

  const asMetadataBody = JSON.stringify({
    issuer: origin,
    authorization_endpoint: `${origin}${endpoints.authorize}`,
    token_endpoint: `${origin}${endpoints.token}`,
    registration_endpoint: `${origin}${endpoints.register}`,
    revocation_endpoint: `${origin}${endpoints.revoke}`,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: ['none'],
    scopes_supported: config.scopesSupported,
    authorization_response_iss_parameter_supported: true,
  });

  function rawJsonRes(request: Request, status: number, serialized: string, extra?: Record<string, string>): Response {
    const headers = buildSecurityHeaders('json', extra);
    applyCorsHeaders(request, headers, config.cors);
    return new Response(serialized, { status, headers });
  }

  function handleProtectedResourceMetadata(request: Request): Response {
    if (request.method !== 'GET') {
      return oauthError(request, 405, 'invalid_request', 'Use GET', { allow: 'GET' });
    }
    return rawJsonRes(request, 200, prmBody);
  }

  function handleAuthServerMetadata(request: Request): Response {
    if (request.method !== 'GET') {
      return oauthError(request, 405, 'invalid_request', 'Use GET', { allow: 'GET' });
    }
    return rawJsonRes(request, 200, asMetadataBody);
  }

  async function handleRegister(request: Request): Promise<Response> {
    if (request.method !== 'POST') {
      return oauthError(request, 405, 'invalid_request', 'Use POST', { allow: 'POST' });
    }
    const limited = await checkRateLimit(request, 'register', 10, 3600);
    if (limited) return limited;

    let body: Record<string, unknown>;
    try {
      const parsed = await readBoundedJson<Record<string, unknown>>(request, maxBody.register);
      if (!parsed.value || typeof parsed.value !== 'object' || Array.isArray(parsed.value)) {
        return oauthError(request, 400, 'invalid_client_metadata', 'Body must be a JSON object');
      }
      body = parsed.value;
    } catch (err) {
      if (err instanceof HttpBodyError) {
        return oauthError(request, err.status, 'invalid_client_metadata', err.message);
      }
      return oauthError(request, 400, 'invalid_client_metadata', 'Invalid JSON body');
    }

    const rawUris = body.redirect_uris;
    if (!Array.isArray(rawUris) || rawUris.length === 0 || rawUris.length > 10) {
      return oauthError(
        request,
        400,
        'invalid_redirect_uri',
        'redirect_uris must be a non-empty array of at most 10 URIs',
      );
    }

    const validatedUris: string[] = [];
    for (const uri of rawUris) {
      const check = validateRedirectUri(uri, config.redirectUriPolicy);
      if (!check.valid || !check.normalized) {
        config.logger?.warn('dcr_rejected_redirect', { reason: check.reason });
        return oauthError(
          request,
          400,
          'invalid_redirect_uri',
          check.reason ?? 'redirect_uri rejected by policy',
        );
      }
      validatedUris.push(check.normalized);
    }

    const authMethod = body.token_endpoint_auth_method ?? 'none';
    if (authMethod !== 'none') {
      return oauthError(
        request,
        400,
        'invalid_client_metadata',
        'Only public clients (token_endpoint_auth_method="none") are supported',
      );
    }

    const clientName =
      typeof body.client_name === 'string' && body.client_name.trim()
        ? body.client_name.trim().slice(0, 120)
        : 'MCP Client';

    const clientId = `cl_${randomToken(18)}`;
    const record: ClientRecord = {
      clientId,
      clientName,
      redirectUris: validatedUris,
      tokenEndpointAuthMethod: 'none',
      createdAt: nowSeconds(),
    };
    await config.store.put(`client:${clientId}`, record, ttl.clientRegistrationSeconds);
    config.logger?.info('dcr_registered', { clientId, redirectCount: validatedUris.length });

    return jsonRes(request, 201, {
      client_id: clientId,
      client_name: clientName,
      redirect_uris: validatedUris,
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
      client_id_issued_at: record.createdAt,
    });
  }

  async function handleAuthorize(request: Request): Promise<Response> {
    const mode = resolveOperatorMode(config.operatorGate);
    if (mode === 'none') {
      return consentErrorPage(
        503,
        'Operator authentication is not configured. Configure Cloudflare Access or an operator passphrase.',
      );
    }

    if (request.method === 'GET') {
      const limited = await checkRateLimit(request, 'authorize', 20, 3600);
      if (limited) return limited;

      const url = new URL(request.url);
      for (const key of ['response_type', 'client_id', 'redirect_uri', 'state', 'scope', 'code_challenge', 'code_challenge_method', 'resource']) {
        if (url.searchParams.getAll(key).length > 1) return consentErrorPage(400, 'Duplicate authorization parameter.');
      }
      const responseType = url.searchParams.get('response_type') ?? '';
      const clientId = url.searchParams.get('client_id') ?? '';
      const redirectUri = url.searchParams.get('redirect_uri') ?? '';
      const state = url.searchParams.get('state') ?? '';
      const codeChallenge = url.searchParams.get('code_challenge') ?? '';
      const codeChallengeMethod = url.searchParams.get('code_challenge_method') ?? '';
      const rawResource = url.searchParams.get('resource');
      const rawScopes = parseScopeList(url.searchParams.get('scope'));

      if (responseType !== 'code') {
        return consentErrorPage(400, 'Unsupported response_type; only "code" is supported.');
      }
      if (!clientId) {
        return consentErrorPage(400, 'Missing client_id.');
      }

      const client = await config.store.get<ClientRecord>(`client:${clientId}`);
      if (!client) {
        return consentErrorPage(400, 'Unknown or expired client_id.');
      }

      const redirectCheck = validateRedirectUri(redirectUri, config.redirectUriPolicy);
      if (!redirectCheck.valid || !redirectCheck.normalized) {
        return consentErrorPage(400, 'The requested redirect_uri is not allowed by this server.');
      }
      if (!matchRegisteredRedirectUri(redirectCheck.normalized, client.redirectUris)) {
        return consentErrorPage(400, 'redirect_uri does not match this client registration.');
      }

      // OAuth 2.1 mandatory PKCE S256 for public clients
      if (codeChallengeMethod !== 'S256' || !isValidPkceChallenge(codeChallenge)) {
        return consentErrorPage(
          400,
          'PKCE with code_challenge_method=S256 and a valid SHA-256 code_challenge is required.',
        );
      }

      const targetResource = validateResourceParam(rawResource);
      if (!targetResource) {
        return consentErrorPage(400, 'The requested resource indicator does not match this server.');
      }

      const effectiveScopes = resolveScopes(rawScopes);
      if (effectiveScopes.length === 0) {
        return consentErrorPage(400, 'None of the requested scopes are allowed on this deployment.');
      }

      // If strict Access mode, verify Access JWT on GET too so unauthorized browsers fail closed early.
      let operatorLabel: string | undefined;
      if (mode === 'cf-access') {
        const op = await authenticateOperator(request, config.operatorGate);
        if (!op && (config.operatorGate.strictAccessMode ?? true)) {
          return consentErrorPage(
            403,
            'Cloudflare Access identity is required. Open this authorization URL through the Access-protected host.',
          );
        }
        operatorLabel = op?.label;
      }

      const handle = randomToken(24);
      const browserBinding = randomToken(24);
      const tx: ConsentTransaction = {
        handle,
        browserBinding,
        clientId: client.clientId,
        clientName: client.clientName,
        redirectUri: redirectCheck.normalized,
        redirectIsLoopback: Boolean(redirectCheck.isLoopback),
        state,
        codeChallenge,
        resource: targetResource,
        scopes: effectiveScopes,
        createdAt: nowSeconds(),
      };
      const txKey = await hashStorageKey('consent', handle);
      await config.store.put(txKey, tx, ttl.consentSeconds);

      const headers = buildSecurityHeaders('consent');
      const cookieFlags = [
        `${consentCookieName}=${browserBinding}`,
        'HttpOnly',
        'SameSite=Lax',
        'Path=/',
        `Max-Age=${ttl.consentSeconds}`,
        ...(isHttps ? ['Secure'] : []),
      ];
      headers.append('set-cookie', cookieFlags.join('; '));

      const uiMode = mode === 'cf-access' && !operatorLabel ? 'passphrase' : mode;
      return new Response(renderConsentHtml(tx, uiMode, operatorLabel), {
        status: 200,
        headers,
      });
    }

    if (request.method !== 'POST') {
      return consentErrorPage(405, 'Method not allowed.');
    }

    const limited = await checkRateLimit(request, 'authorize', 20, 3600);
    if (limited) return limited;

    let rawFormText: string;
    try {
      rawFormText = await readBoundedText(request, maxBody.authorizePost);
    } catch (err) {
      if (err instanceof HttpBodyError) {
        return consentErrorPage(err.status, err.message);
      }
      return consentErrorPage(400, 'Invalid authorization submission.');
    }

    const params = new URLSearchParams(rawFormText);
    const form = new FormData();
    params.forEach((v, k) => {
      form.append(k, v);
    });

    const handle = String(form.get('handle') ?? '');
    const decision = String(form.get('decision') ?? '');
    const presentedCookie = getCookie(request, consentCookieName) ?? '';

    if (!handle || !presentedCookie) {
      return consentErrorPage(400, 'Missing consent handle or browser binding cookie.');
    }

    // Consume consent transaction BEFORE running expensive password/JWT verification
    // so CSRF / replay attempts cannot DoS PBKDF2 or reuse handles.
    const txKey = await hashStorageKey('consent', handle);
    const tx = await config.store.consumeOnce<ConsentTransaction>(txKey);
    if (!tx) {
      return consentErrorPage(400, 'This consent request expired or was already used.');
    }

    const cookieMatches = await timingSafeEqual(
      presentedCookie,
      tx.browserBinding,
      'cf-mcp-kit:consent-cookie',
    );
    if (!cookieMatches) {
      return consentErrorPage(403, 'Browser session binding mismatch (CSRF check failed).');
    }

    // Clear consent cookie on response
    const clearCookie = `${consentCookieName}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${isHttps ? '; Secure' : ''}`;

    // Re-validate redirect_uri against current policy before any redirect
    const redirectRecheck = validateRedirectUri(tx.redirectUri, config.redirectUriPolicy);
    if (!redirectRecheck.valid) {
      return consentErrorPage(400, 'Stored redirect_uri is no longer permitted by server policy.');
    }

    if (decision !== 'approve') {
      const back = new URL(tx.redirectUri);
      back.searchParams.set('error', 'access_denied');
      if (tx.state) back.searchParams.set('state', tx.state);
      back.searchParams.set('iss', origin);
      const headers = new Headers({
        location: back.toString(),
        'cache-control': 'no-store',
        'set-cookie': clearCookie,
      });
      return new Response(null, { status: 302, headers });
    }

    const operator = await authenticateOperator(request, config.operatorGate, form);
    if (!operator) {
      config.logger?.warn('authorize_operator_denied', { clientId: tx.clientId });
      return consentErrorPage(403, 'Operator authentication failed. No grant was created.');
    }

    const submittedScopes = form
      .getAll('scope')
      .map(String)
      .filter((s) => tx.scopes.includes(s) && allowedScopesList.includes(s));
    if (!submittedScopes.length || tx.resource !== resourceUrl) {
      return consentErrorPage(400, 'Select a permitted scope for this resource and try again.');
    }
    const grantedScopes = [...new Set(submittedScopes)];

    const grantId = `gr_${randomToken(16)}`;
    const grantRecord: GrantRecord = {
      grantId,
      clientId: tx.clientId,
      subject: operator.subject,
      revoked: false,
      createdAt: nowSeconds(),
    };
    await config.store.put(`grant:${grantId}`, grantRecord, ttl.refreshTokenSeconds);

    const code = `ac_${randomToken(24)}`;
    const codeKey = await hashStorageKey('code', code);
    const codeRecord: AuthCodeRecord = {
      codeHash: codeKey,
      clientId: tx.clientId,
      redirectUri: tx.redirectUri,
      codeChallenge: tx.codeChallenge,
      resource: tx.resource,
      scopes: grantedScopes,
      subject: operator.subject,
      label: operator.label,
      grantId,
      createdAt: nowSeconds(),
    };
    await config.store.put(codeKey, codeRecord, ttl.authCodeSeconds);

    config.logger?.info('authorize_code_issued', {
      clientId: tx.clientId,
      subject: operator.subject,
      scopes: grantedScopes,
    });

    const back = new URL(tx.redirectUri);
    back.searchParams.set('code', code);
    if (tx.state) back.searchParams.set('state', tx.state);
    back.searchParams.set('iss', origin);

    const headers = new Headers({
      location: back.toString(),
      'cache-control': 'no-store',
      'set-cookie': clearCookie,
    });
    return new Response(null, { status: 302, headers });
  }

  async function parseFormOrJsonParams(
    request: Request,
    maxBytes: number,
  ): Promise<Record<string, string>> {
    const text = await readBoundedText(request, maxBytes);
    const ct = (request.headers.get('content-type') ?? '').toLowerCase();
    if (ct.includes('application/json')) {
      const parsed = JSON.parse(text) as Record<string, unknown>;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new HttpBodyError(400, 'INVALID_JSON', 'Body must be a JSON object');
      }
      const out: Record<string, string> = {};
      for (const [k, v] of Object.entries(parsed)) {
        if (typeof v === 'string') out[k] = v;
      }
      return out;
    }
    const sp = new URLSearchParams(text);
    const out: Record<string, string> = Object.create(null);
    sp.forEach((v, k) => {
      if (Object.hasOwn(out, k)) throw new HttpBodyError(400, 'INVALID_FORM', 'Duplicate form parameter');
      out[k] = v;
    });
    return out;
  }

  async function handleToken(request: Request): Promise<Response> {
    if (request.method !== 'POST') {
      return oauthError(request, 405, 'invalid_request', 'Use POST', { allow: 'POST' });
    }
    const limited = await checkRateLimit(request, 'token', 60, 3600);
    if (limited) return limited;

    let params: Record<string, string>;
    try {
      params = await parseFormOrJsonParams(request, maxBody.token);
    } catch (err) {
      if (err instanceof HttpBodyError) {
        return oauthError(request, err.status, 'invalid_request', err.message);
      }
      return oauthError(request, 400, 'invalid_request', 'Malformed token request body');
    }

    const grantType = params.grant_type ?? '';

    if (grantType === 'authorization_code') {
      const code = params.code ?? '';
      const clientId = params.client_id ?? '';
      const redirectUri = params.redirect_uri ?? '';
      const codeVerifier = params.code_verifier ?? '';
      const requestedResource = params.resource;

      if (!code || !clientId || !redirectUri || !codeVerifier) {
        return oauthError(
          request,
          400,
          'invalid_request',
          'code, client_id, redirect_uri, and code_verifier are all required',
        );
      }

      const codeKey = await hashStorageKey('code', code);
      const unused = await config.store.get<AuthCodeRecord>(codeKey);
      const record = unused ?? await config.store.get<AuthCodeRecord>(`code_used:${codeKey}`);
      if (!record) {
        return oauthError(request, 400, 'invalid_grant', 'Authorization code is invalid or expired');
      }

      if (record.clientId !== clientId) {
        return oauthError(request, 400, 'invalid_grant', 'client_id mismatch');
      }
      if (record.redirectUri !== redirectUri) {
        return oauthError(request, 400, 'invalid_grant', 'redirect_uri mismatch');
      }
      if (record.resource !== resourceUrl || (requestedResource && requestedResource !== record.resource)) {
        return oauthError(request, 400, 'invalid_target', 'resource mismatch');
      }

      const pkceValid = await verifyPkceS256(codeVerifier, record.codeChallenge);
      if (!pkceValid) {
        config.logger?.warn('pkce_verification_failed', { clientId });
        return oauthError(request, 400, 'invalid_grant', 'PKCE verification failed');
      }

      // Publish the replay marker before the atomic claim, including for concurrent exchanges.
      if (unused) await config.store.put(`code_used:${codeKey}`, record, ttl.refreshTokenSeconds);
      if (!unused || !(await config.store.consumeOnce(codeKey))) {
        await revokeGrant(record.grantId);
        return oauthError(request, 400, 'invalid_grant', 'Authorization code already used');
      }

      const tokens = await issueTokenPair({
        clientId: record.clientId,
        subject: record.subject,
        label: record.label,
        scopes: record.scopes,
        audience: record.resource,
        grantId: record.grantId,
      });

      config.logger?.info('token_issued', {
        grantType: 'authorization_code',
        clientId: record.clientId,
        subject: record.subject,
      });
      return jsonRes(request, 200, tokens);
    }

    if (grantType === 'refresh_token') {
      const refreshToken = params.refresh_token ?? '';
      const clientId = params.client_id ?? '';
      const requestedResource = params.resource;
      const requestedScopes = parseScopeList(params.scope);

      if (!refreshToken || !clientId) {
        return oauthError(request, 400, 'invalid_request', 'refresh_token and client_id are required');
      }

      const rtKey = await hashStorageKey('rt', refreshToken);
      const record = await config.store.get<RefreshTokenRecord>(rtKey);
      if (!record) {
        const used = await config.store.get<RefreshTokenRecord>(`rt_used:${rtKey}`);
        if (used && used.clientId === clientId && used.issuer === origin && used.audience === resourceUrl) {
          await revokeGrant(used.grantId);
        }
        return oauthError(request, 400, 'invalid_grant', 'Refresh token is invalid or expired');
      }

      if (record.clientId !== clientId || record.issuer !== origin || record.audience !== resourceUrl) {
        return oauthError(request, 400, 'invalid_grant', 'client_id mismatch');
      }
      if (record.exp <= nowSeconds()) {
        return oauthError(request, 400, 'invalid_grant', 'Refresh token expired');
      }

      const grant = await config.store.get<GrantRecord>(`grant:${record.grantId}`);
      if (!grant || grant.revoked) {
        return oauthError(request, 400, 'invalid_grant', 'Grant has been revoked');
      }

      if (requestedResource && requestedResource !== record.audience) {
        return oauthError(request, 400, 'invalid_target', 'Cannot switch resource on refresh');
      }

      // Narrowing scope on refresh is allowed; privilege escalation is forbidden.
      let scopes = record.scopes.filter((s) => allowedScopesList.includes(s));
      if (requestedScopes.length > 0) {
        if (!requestedScopes.every((s) => scopes.includes(s))) {
          return oauthError(request, 400, 'invalid_scope', 'Cannot widen scope during refresh');
        }
        scopes = requestedScopes;
      }

      if (!scopes.length) return oauthError(request, 400, 'invalid_scope', 'No permitted scopes remain');
      await config.store.put(`rt_used:${rtKey}`, record, ttl.refreshTokenSeconds);
      if (!(await config.store.consumeOnce(rtKey))) {
        await revokeGrant(record.grantId);
        return oauthError(request, 400, 'invalid_grant', 'Refresh token already used');
      }

      const tokens = await issueTokenPair({
        clientId: record.clientId,
        subject: record.subject,
        label: record.label,
        scopes,
        audience: record.audience,
        grantId: record.grantId,
      });

      config.logger?.info('token_refreshed', {
        clientId: record.clientId,
        subject: record.subject,
      });
      return jsonRes(request, 200, tokens);
    }

    return oauthError(request, 400, 'unsupported_grant_type', 'Unsupported grant_type');
  }

  async function revokeGrant(grantId: string): Promise<void> {
    const key = `grant:${grantId}`;
    const grant = await config.store.get<GrantRecord>(key);
    if (grant && !grant.revoked) await config.store.put(key, { ...grant, revoked: true }, ttl.refreshTokenSeconds);
  }

  async function handleRevoke(request: Request): Promise<Response> {
    if (request.method !== 'POST') {
      return oauthError(request, 405, 'invalid_request', 'Use POST', { allow: 'POST' });
    }
    const limited = await checkRateLimit(request, 'revoke', 30, 3600);
    if (limited) return limited;

    let params: Record<string, string>;
    try {
      params = await parseFormOrJsonParams(request, maxBody.token);
    } catch (err) {
      if (err instanceof HttpBodyError) {
        return oauthError(request, err.status, 'invalid_request', err.message);
      }
      return oauthError(request, 400, 'invalid_request', 'Malformed revocation request');
    }

    const token = params.token ?? '';
    if (!token) {
      return oauthError(request, 400, 'invalid_request', 'token parameter is required');
    }

    if (token.startsWith('rt_') || token.startsWith('at_')) {
      const key = await hashStorageKey(token.startsWith('rt_') ? 'rt' : 'at', token);
      const record = await config.store.get<RefreshTokenRecord | OpaqueAccessTokenRecord>(key);
      if (record && record.issuer === origin && record.audience === resourceUrl &&
          (!params.client_id || params.client_id === record.clientId)) {
        await revokeGrant(record.grantId);
        await config.store.delete(key);
      }
    } else if (config.tokenSigningSecret) {
      const claims = await verifyHmacToken(token, config.tokenSigningSecret, {
        issuer: origin,
        audience: resourceUrl,
        nowSeconds: nowSeconds(),
      });
      if (claims && (!params.client_id || params.client_id === claims.cid)) {
        if (claims.gid) await revokeGrant(claims.gid);
        const remaining = Math.max(60, claims.exp - nowSeconds());
        await config.store.put(`revoked_jti:${claims.jti}`, true, remaining);
      }
    }

    // RFC 7009 §2.2: always return 200 OK even for unknown tokens
    return jsonRes(request, 200, { revoked: true });
  }

  /* ------------------------------------------------------------------ */
  /* Bearer Verification & WWW-Authenticate                              */
  /* ------------------------------------------------------------------ */

  function buildUnauthorizedHeader(error?: string, description?: string): string {
    const parts = [`Bearer resource_metadata="${prmUrl}"`];
    if (requiredScopesList.length > 0) {
      parts.push(`scope="${requiredScopesList.join(' ')}"`);
    }
    if (error) parts.push(`error="${error}"`);
    if (description) parts.push(`error_description="${description.replace(/"/g, "'")}"`);
    return parts.join(', ');
  }

  function unauthorizedResponse(
    request: Request,
    error = 'invalid_token',
    description?: string,
  ): Response {
    return jsonRes(
      request,
      401,
      {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32001, message: 'Unauthorized' },
      },
      { 'www-authenticate': buildUnauthorizedHeader(error, description) },
    );
  }

  function insufficientScopeResponse(request: Request, scopes: string[]): Response {
    const scopeStr = scopes.join(' ');
    return jsonRes(
      request,
      403,
      {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32003, message: `Required scope missing: ${scopeStr}` },
      },
      {
        'www-authenticate': `Bearer resource_metadata="${prmUrl}", error="insufficient_scope", scope="${scopeStr}"`,
      },
    );
  }

  async function verifyBearer(
    request: Request,
    neededScopes?: string[],
  ): Promise<VerifyBearerResult> {
    const token = extractBearerToken(request);
    if (!token) {
      return {
        ok: false,
        status: 401,
        wwwAuthenticate: buildUnauthorizedHeader(undefined, undefined),
        error: 'missing_token',
      };
    }

    let auth: AuthContext | null = null;

    if (config.tokenSigningSecret) {
      const claims = await verifyHmacToken(token, config.tokenSigningSecret, {
        issuer: origin,
        audience: resourceUrl,
        nowSeconds: nowSeconds(),
      });
      if (claims) {
        const [revokedJti, grant] = await Promise.all([
          config.store.get<boolean>(`revoked_jti:${claims.jti}`),
          claims.gid ? config.store.get<GrantRecord>(`grant:${claims.gid}`) : Promise.resolve(undefined),
        ]);
        if (revokedJti) {
          return {
            ok: false,
            status: 401,
            wwwAuthenticate: buildUnauthorizedHeader('invalid_token', 'Token revoked'),
            error: 'token_revoked',
          };
        }
        if (claims.gid && (!grant || grant.revoked)) {
          return {
            ok: false,
            status: 401,
            wwwAuthenticate: buildUnauthorizedHeader('invalid_token', 'Grant revoked'),
            error: 'grant_revoked',
          };
        }
        auth = {
          subject: claims.sub,
          label: claims.lbl,
          clientId: claims.cid,
          scopes: claims.scp,
          audience: claims.aud,
          issuer: claims.iss,
          tokenId: claims.jti,
          grantId: claims.gid,
        };
      }
    } else {
      const atKey = await hashStorageKey('at', token);
      const record = await config.store.get<OpaqueAccessTokenRecord>(atKey);
      if (
        record &&
        record.exp > nowSeconds() &&
        record.issuer === origin &&
        record.audience === resourceUrl
      ) {
        const grant = await config.store.get<GrantRecord>(`grant:${record.grantId}`);
        if (!grant || grant.revoked) {
          return {
            ok: false,
            status: 401,
            wwwAuthenticate: buildUnauthorizedHeader('invalid_token', 'Grant revoked'),
            error: 'grant_revoked',
          };
        }
        auth = {
          subject: record.subject,
          label: record.label,
          clientId: record.clientId,
          scopes: record.scopes,
          audience: record.audience,
          issuer: record.issuer,
          tokenId: record.tokenId,
          grantId: record.grantId,
        };
      }
    }

    if (!auth) {
      return {
        ok: false,
        status: 401,
        wwwAuthenticate: buildUnauthorizedHeader('invalid_token', 'Invalid or expired access token'),
        error: 'invalid_token',
      };
    }

    const reqScopes = neededScopes ?? requiredScopesList;
    const missing = reqScopes.filter((s) => !auth.scopes.includes(s));
    if (missing.length > 0) {
      return {
        ok: false,
        status: 403,
        wwwAuthenticate: `Bearer resource_metadata="${prmUrl}", error="insufficient_scope", scope="${missing.join(' ')}"`,
        error: 'insufficient_scope',
      };
    }

    return { ok: true, auth };
  }

  async function handleRequest(request: Request): Promise<Response | null> {
    const url = new URL(request.url);
    const path = url.pathname;

    const isOAuthRoute =
      path === '/.well-known/oauth-protected-resource' ||
      path === prmSuffixPath ||
      path === '/.well-known/oauth-authorization-server' ||
      (Boolean(config.enableOidcDiscoveryAlias) && path === '/.well-known/openid-configuration') ||
      path === endpoints.register ||
      path === endpoints.authorize ||
      path === endpoints.token ||
      path === endpoints.revoke;

    if (!isOAuthRoute) return null;

    if (request.method === 'OPTIONS') {
      return handleCorsPreflight(request, config.cors);
    }

    if (path === '/.well-known/oauth-protected-resource' || path === prmSuffixPath) {
      return handleProtectedResourceMetadata(request);
    }
    if (
      path === '/.well-known/oauth-authorization-server' ||
      (Boolean(config.enableOidcDiscoveryAlias) && path === '/.well-known/openid-configuration')
    ) {
      return handleAuthServerMetadata(request);
    }
    if (path === endpoints.register) return handleRegister(request);
    if (path === endpoints.authorize) return handleAuthorize(request);
    if (path === endpoints.token) return handleToken(request);
    if (path === endpoints.revoke) return handleRevoke(request);

    return null;
  }

  return {
    origin,
    resourceUrl,
    prmUrl,
    handleRequest,
    verifyBearer,
    unauthorizedResponse,
    insufficientScopeResponse,
  };
}
