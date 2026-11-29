/**
 * Reference Cloudflare Worker MCP server using Cloudflare D1 for atomic OAuth 2.1 state
 * and atomic rate limiting (zero KV write quota usage), plus daily scheduled pruning.
 */

import {
  createD1RateLimiter,
  createMcpWorker,
  createSafeLogger,
  D1OAuthStore,
  jsonToolResult,
  McpToolRegistry,
  pruneD1Maintenance,
  type D1LikeDatabase,
} from '@cf-mcp-kit/core';

export interface Env {
  DB: D1LikeDatabase;
  PUBLIC_ORIGIN: string;
  MCP_RESOURCE_PATH?: string;
  ALLOWED_REDIRECT_HOSTS?: string;
  ALLOW_LOOPBACK_REDIRECT?: string;
  ACCESS_TEAM_DOMAIN?: string;
  ACCESS_AUD?: string;
  ALLOWED_USER_EMAILS?: string;
  OWNER_PASSPHRASE?: string;
  OWNER_PASSPHRASE_HASH?: string;
  TOKEN_SIGNING_SECRET?: string;
  WRITE_TOOLS_ENABLED?: string;
}

const SCOPES = {
  read: 'demo:read',
  write: 'demo:write',
} as const;

function isTrue(val: string | undefined): boolean {
  return (val ?? '').trim().toLowerCase() === 'true';
}

function parseList(raw: string | undefined, fallback: string[]): string[] {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) return fallback;
  return trimmed
    .split(',')
    .map((v) => v.trim())
    .filter(Boolean);
}

export function createRegistry(): McpToolRegistry<Env> {
  return new McpToolRegistry<Env>().register({
    name: 'server_status',
    title: 'Server status',
    description: 'Return non-sensitive diagnostic status for the authenticated operator.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {},
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    requiredScopes: [SCOPES.read],
    handler: (_args, { auth }) =>
      jsonToolResult({
        ok: true,
        storage: 'd1',
        subject: auth.subject,
        label: auth.label,
        scopes: auth.scopes,
      }),
  });
}

export function buildWorker(options?: { nowMs?: () => number }) {
  const logger = createSafeLogger();
  return createMcpWorker<Env>({
    serviceName: 'd1-mcp-worker',
    version: '0.1.0',
    description: 'D1-backed OAuth 2.1 + MCP Streamable HTTP Worker (zero KV writes).',
    dataDescription: 'Demo status endpoint backed by atomic D1 OAuth storage.',
    instructions: 'Call server_status first to verify connectivity.',
    resourcePath: '/mcp',
    scopesSupported: [SCOPES.read, SCOPES.write, 'offline_access'],
    requiredScopes: [SCOPES.read],
    resolveOrigin: (env) => env.PUBLIC_ORIGIN,
    resolveStore: (env) => new D1OAuthStore(env.DB, { nowMs: options?.nowMs }),
    resolveRateLimit: (env) => createD1RateLimiter(env.DB, { nowFn: options?.nowMs }),
    mcpRateLimitPerMinute: 60,
    resolveTokenSigningSecret: (env) => env.TOKEN_SIGNING_SECRET?.trim() || undefined,
    resolveAllowedScopes: (env) =>
      isTrue(env.WRITE_TOOLS_ENABLED) ? [SCOPES.read, SCOPES.write] : [SCOPES.read],
    writeEnabled: (env) => isTrue(env.WRITE_TOOLS_ENABLED),
    resolveRedirectUriPolicy: (env) => ({
      allowedHosts: parseList(env.ALLOWED_REDIRECT_HOSTS, ['chatgpt.com', 'openai.com', 'claude.ai']),
      allowLoopbackHttp: isTrue(env.ALLOW_LOOPBACK_REDIRECT),
    }),
    resolveOperatorGate: (env) => ({
      subjectPrefix: 'd1-mcp-worker',
      access: {
        teamDomain: env.ACCESS_TEAM_DOMAIN,
        audience: env.ACCESS_AUD,
        allowedEmails: env.ALLOWED_USER_EMAILS ? parseList(env.ALLOWED_USER_EMAILS, []) : undefined,
      },
      passphrase: env.OWNER_PASSPHRASE,
      passphraseHash: env.OWNER_PASSPHRASE_HASH,
      strictAccessMode: true,
    }),
    registry: createRegistry(),
    logger,
    nowMs: options?.nowMs,
    async scheduled(_controller, env, ctx) {
      ctx.waitUntil(
        pruneD1Maintenance(env.DB, { nowMs: options?.nowMs?.() }).then((stats) => {
          logger.info('d1_maintenance_pruned', stats);
        }),
      );
    },
  });
}

export default buildWorker();
