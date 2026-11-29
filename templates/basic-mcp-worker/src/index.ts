/**
 * Minimal reference Cloudflare Worker MCP server built with @cf-mcp-kit/core.
 */

import {
  createMcpWorker,
  createSafeLogger,
  jsonToolResult,
  KvOAuthStore,
  McpToolError,
  McpToolRegistry,
  type KvNamespaceLike,
} from '@cf-mcp-kit/core';

export interface Env {
  OAUTH_KV: KvNamespaceLike;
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
  return new McpToolRegistry<Env>()
    .register({
      name: 'server_status',
      title: 'Server status',
      description: 'Return non-sensitive diagnostic status for the authenticated operator.',
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          includeScopes: {
            type: 'boolean',
            default: true,
            description: 'Include granted scopes in the response.',
          },
        },
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      requiredScopes: [SCOPES.read],
      handler: (args, { auth }) => {
        return jsonToolResult({
          ok: true,
          subject: auth.subject,
          label: auth.label,
          ...(args.includeScopes ? { scopes: auth.scopes } : {}),
        });
      },
    })
    .register({
      name: 'echo_note',
      title: 'Echo note (write-gated demo)',
      description: 'Demonstrates dual-gated write tools (WRITE_TOOLS_ENABLED + demo:write + confirmed=true).',
      isWrite: true,
      requiredScopes: [SCOPES.write],
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['note', 'confirmed'],
        properties: {
          note: {
            type: 'string',
            minLength: 1,
            maxLength: 280,
            description: 'Short note text.',
          },
          confirmed: {
            type: 'boolean',
            const: true,
            description: 'Must be explicitly true to execute a write tool.',
          },
        },
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: false,
      },
      handler: (args) => {
        const note = String(args.note ?? '');
        if (note.toLowerCase().includes('fail')) {
          throw new McpToolError('demo_rejected', 'Rejected by demo validation rule.');
        }
        return jsonToolResult({ accepted: true, length: note.length });
      },
    });
}

export function buildWorker(options?: { nowMs?: () => number }) {
  const logger = createSafeLogger();
  return createMcpWorker<Env>({
    serviceName: 'basic-mcp-worker',
    version: '0.1.0',
    description: 'Reference OAuth 2.1 + MCP Streamable HTTP Worker powered by @cf-mcp-kit/core.',
    dataDescription: 'Demo status and write-gated echo endpoints.',
    instructions: 'Call server_status first to verify connectivity.',
    resourcePath: '/mcp',
    scopesSupported: [SCOPES.read, SCOPES.write, 'offline_access'],
    requiredScopes: [SCOPES.read],
    resolveOrigin: (env) => env.PUBLIC_ORIGIN,
    resolveStore: (env) => new KvOAuthStore(env.OAUTH_KV, { nowMs: options?.nowMs }),
    resolveTokenSigningSecret: (env) => env.TOKEN_SIGNING_SECRET?.trim() || undefined,
    resolveAllowedScopes: (env) =>
      isTrue(env.WRITE_TOOLS_ENABLED) ? [SCOPES.read, SCOPES.write] : [SCOPES.read],
    writeEnabled: (env) => isTrue(env.WRITE_TOOLS_ENABLED),
    resolveRedirectUriPolicy: (env) => ({
      allowedHosts: parseList(env.ALLOWED_REDIRECT_HOSTS, ['chatgpt.com', 'openai.com', 'claude.ai']),
      allowLoopbackHttp: isTrue(env.ALLOW_LOOPBACK_REDIRECT),
    }),
    resolveOperatorGate: (env) => ({
      subjectPrefix: 'basic-mcp-worker',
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
  });
}

export default buildWorker();
