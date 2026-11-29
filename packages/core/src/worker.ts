/**
 * High-level composable Worker factory combining OAuth 2.1 + MCP Streamable HTTP +
 * healthz + landing page + custom routes + scheduled hook.
 */

import { resolveOperatorMode, type OperatorGateConfig } from './identity.js';
import { createMcpHandler, createMcpProxyHandler, type McpProxyConfig, type McpToolRegistry } from './mcp.js';
import { createOAuthServer, type OAuthServer, type OAuthServerConfig } from './oauth.js';
import {
  applyCorsHeaders,
  buildSecurityHeaders,
  clientIpKey,
  escapeHtml,
  handleCorsPreflight,
} from './security.js';
import type {
  AuthContext,
  CorsPolicy,
  OAuthStore,
  RateLimitHook,
  RedirectUriPolicy,
  SafeLogger,
} from './types.js';

export interface McpWorkerDefinition<Env = Record<string, unknown>> {
  serviceName: string;
  version: string;
  description?: string;
  dataDescription?: string;
  instructions?: string;
  /** Canonical MCP resource path (default: '/mcp') */
  resourcePath?: string;
  /** Resolves canonical public origin from env (e.g. env => env.PUBLIC_ORIGIN) */
  resolveOrigin: (env: Env) => string;
  /** Resolves pluggable OAuthStore from env */
  resolveStore: (env: Env) => OAuthStore;
  /** Resolves optional HMAC signing secret for stateless access tokens */
  resolveTokenSigningSecret?: (env: Env) => string | undefined;
  /** Resolves operator identity gate config from env */
  resolveOperatorGate: (env: Env) => OperatorGateConfig;
  /** Resolves strict redirect_uri allowlist policy from env */
  resolveRedirectUriPolicy: (env: Env) => RedirectUriPolicy;
  /** Supported scopes declared in metadata */
  scopesSupported: string[];
  /** Currently grantable scopes (e.g. omit write scope when disabled) */
  resolveAllowedScopes?: (env: Env) => string[];
  /** Required scopes for /mcp access */
  requiredScopes?: string[];
  /** Local MCP tool registry (either registry or proxy must be provided) */
  registry?: McpToolRegistry<Env>;
  /** Upstream streaming MCP proxy config (alternative to local registry) */
  proxy?: McpProxyConfig<Env>;
  /** Evaluates whether write tools are enabled */
  writeEnabled?: (env: Env) => boolean;
  /** Optional custom OAuth endpoint paths */
  endpoints?: OAuthServerConfig['endpoints'];
  /** Optional TTL overrides */
  ttl?: OAuthServerConfig['ttl'];
  /** Optional MCP request body max size (default 32 KiB) */
  maxMcpBodyBytes?: number;
  /** Optional per-subject MCP rate limit (requests per minute) */
  mcpRateLimitPerMinute?: number | ((env: Env) => number);
  /** Optional rate-limit hook */
  resolveRateLimit?: (env: Env) => RateLimitHook | undefined;
  /** Optional CORS policy */
  cors?: CorsPolicy;
  /** Optional safe logger */
  logger?: SafeLogger;
  /** Extra healthz metadata fields (must never include secrets) */
  healthMetadata?: (env: Env) => Record<string, unknown>;
  /** Custom route handler invoked for non-OAuth, non-MCP routes before 404 */
  customRoutes?: (
    request: Request,
    env: Env,
    ctx: ExecutionContext,
    oauth: OAuthServer,
  ) => Promise<Response | null> | Response | null;
  /** Optional scheduled cron handler pass-through */
  scheduled?: (controller: ScheduledController, env: Env, ctx: ExecutionContext) => Promise<void> | void;
  /** Optional consent page copy/template customization */
  consentPage?: OAuthServerConfig['consentPage'];
  /** Enable OIDC discovery alias (/.well-known/openid-configuration) */
  enableOidcDiscoveryAlias?: boolean;
  /** Extra secrets for error redaction */
  extraSecrets?: (env: Env) => readonly string[];
  /** Clock injection (ms) for deterministic testing */
  nowMs?: () => number;
}

export function createMcpWorker<Env = Record<string, unknown>>(
  def: McpWorkerDefinition<Env>,
): ExportedHandler<Env> {
  if (!def.registry && !def.proxy) {
    throw new Error('createMcpWorker requires either `registry` or `proxy`');
  }

  const resourcePath = (def.resourcePath ?? '/mcp').startsWith('/')
    ? (def.resourcePath ?? '/mcp')
    : `/${def.resourcePath}`;

  const mcpLocal = def.registry
    ? createMcpHandler<Env>({
        serverInfo: { name: def.serviceName, version: def.version },
        instructions: def.instructions,
        registry: def.registry,
        writeEnabled: def.writeEnabled,
        maxBodyBytes: def.maxMcpBodyBytes,
        cors: def.cors,
        logger: def.logger,
        extraSecrets: def.extraSecrets,
      })
    : null;

  const mcpProxy = def.proxy ? createMcpProxyHandler<Env>(def.proxy) : null;

  function buildOAuth(env: Env, rateLimit?: RateLimitHook): OAuthServer {
    return createOAuthServer({
      origin: def.resolveOrigin(env),
      resourcePath,
      serviceName: def.serviceName,
      dataDescription: def.dataDescription,
      scopesSupported: def.scopesSupported,
      allowedScopes: def.resolveAllowedScopes ? def.resolveAllowedScopes(env) : undefined,
      requiredScopes: def.requiredScopes,
      store: def.resolveStore(env),
      tokenSigningSecret: def.resolveTokenSigningSecret
        ? def.resolveTokenSigningSecret(env)
        : undefined,
      redirectUriPolicy: def.resolveRedirectUriPolicy(env),
      operatorGate: def.resolveOperatorGate(env),
      endpoints: def.endpoints,
      ttl: def.ttl,
      cors: def.cors,
      rateLimit,
      logger: def.logger,
      consentPage: def.consentPage,
      enableOidcDiscoveryAlias: def.enableOidcDiscoveryAlias,
      nowMs: def.nowMs,
    });
  }

  const landingHtmlCache = new Map<string, string>();
  function getLandingHtml(resourceUrl: string): string {
    let html = landingHtmlCache.get(resourceUrl);
    if (!html) {
      if (landingHtmlCache.size >= 8) landingHtmlCache.clear();
      html = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>${escapeHtml(def.serviceName)}</title>
<style>body{font:15px/1.6 system-ui,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1.2rem}code{background:#8882;padding:.1rem .3rem;border-radius:4px}</style>
</head><body><h1>${escapeHtml(def.serviceName)}</h1>
${def.description ? `<p>${escapeHtml(def.description)}</p>` : ''}
<p>MCP endpoint: <code>${escapeHtml(resourceUrl)}</code></p>
<p><a href="/healthz">healthz</a></p></body></html>`;
      landingHtmlCache.set(resourceUrl, html);
    }
    return html;
  }

  return {
    async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
      const rateLimit = def.resolveRateLimit ? def.resolveRateLimit(env) : undefined;
      let oauth: OAuthServer;
      try {
        oauth = buildOAuth(env, rateLimit);
      } catch (err) {
        def.logger?.error('worker_misconfigured', {
          reason: err instanceof Error ? err.message : 'invalid config',
        });
        return new Response(
          JSON.stringify({ ok: false, error: { code: 'MISCONFIGURED', message: 'Worker origin is not configured.' } }),
          { status: 503, headers: buildSecurityHeaders('json') },
        );
      }

      const url = new URL(request.url);

      // 1. OAuth 2.1 + PRM + AS Metadata + DCR + Authorize + Token + Revoke
      const oauthRes = await oauth.handleRequest(request);
      if (oauthRes) return oauthRes;

      // 2. Protected MCP Endpoint
      if (url.pathname === resourcePath) {
        const browserOrigin = request.headers.get('origin');
        const allowed = def.cors?.allowedOrigins;
        if (browserOrigin !== null && browserOrigin !== oauth.origin && allowed !== '*' && !allowed?.includes(browserOrigin)) {
          return new Response('Origin is not permitted.', { status: 403, headers: { 'cache-control': 'no-store' } });
        }
        if (request.method === 'OPTIONS') {
          return handleCorsPreflight(request, def.cors) ?? new Response(null, { status: 204 });
        }

        const authVerdict = await oauth.verifyBearer(request, def.requiredScopes);
        if (!authVerdict.ok || !authVerdict.auth) {
          const headers = buildSecurityHeaders('mcp', {
            ...(authVerdict.wwwAuthenticate
              ? { 'www-authenticate': authVerdict.wwwAuthenticate }
              : {}),
          });
          applyCorsHeaders(request, headers, def.cors);
          const status = authVerdict.status ?? 401;
          return new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id: null,
              error: {
                code: status === 403 ? -32003 : -32001,
                message: status === 403 ? 'Insufficient scope.' : 'Unauthorized.',
              },
            }),
            { status, headers },
          );
        }

        if (rateLimit && def.mcpRateLimitPerMinute) {
          const limit =
            typeof def.mcpRateLimitPerMinute === 'function'
              ? def.mcpRateLimitPerMinute(env)
              : def.mcpRateLimitPerMinute;
          if (limit > 0) {
            const verdict = await rateLimit({
              request,
              bucket: 'mcp',
              key: authVerdict.auth.subject || (await clientIpKey(request)),
              limit,
              windowSeconds: 60,
            });
            if (!verdict.allowed) {
              const headers = buildSecurityHeaders('mcp', {
                'retry-after': String(Math.max(1, verdict.retryAfterSeconds)),
              });
              applyCorsHeaders(request, headers, def.cors);
              return new Response(
                JSON.stringify({
                  jsonrpc: '2.0',
                  id: null,
                  error: {
                    code: -32005,
                    message: `Rate limit exceeded. Retry in ${verdict.retryAfterSeconds}s.`,
                  },
                }),
                { status: 429, headers },
              );
            }
          }
        }

        const auth: AuthContext = authVerdict.auth;
        if (mcpProxy) return mcpProxy(request, env, auth);
        return mcpLocal!(request, env, auth);
      }

      // 3. Healthz (liveness only — never exposes secrets or user data)
      if (url.pathname === '/healthz') {
        const gate = def.resolveOperatorGate(env);
        const body = {
          status: 'ok',
          service: def.serviceName,
          version: def.version,
          identityMode: resolveOperatorMode(gate),
          writeToolsEnabled: def.writeEnabled ? def.writeEnabled(env) : false,
          ...(def.healthMetadata ? def.healthMetadata(env) : {}),
        };
        return new Response(JSON.stringify(body), {
          status: 200,
          headers: buildSecurityHeaders('json'),
        });
      }

      // 4. Custom routes (e.g. /admin/*, /webhooks/*, /oauth/callback)
      if (def.customRoutes) {
        const custom = await def.customRoutes(request, env, ctx, oauth);
        if (custom) return custom;
      }

      // 5. Minimal hardened landing page
      if (url.pathname === '/' || url.pathname === '') {
        return new Response(getLandingHtml(oauth.resourceUrl), {
          status: 200,
          headers: buildSecurityHeaders('html'),
        });
      }

      return new Response('Not found', {
        status: 404,
        headers: {
          'content-type': 'text/plain; charset=utf-8',
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff',
        },
      });
    },

    ...(def.scheduled
      ? {
          scheduled(controller: ScheduledController, env: Env, ctx: ExecutionContext) {
            return def.scheduled!(controller, env, ctx);
          },
        }
      : {}),
  };
}
