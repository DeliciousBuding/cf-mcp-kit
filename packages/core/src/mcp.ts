/**
 * Native MCP Streamable HTTP (JSON-RPC 2.0) transport, tool registry,
 * lightweight JSON Schema validator, structured results, and upstream streaming proxy.
 */

import {
  applyCorsHeaders,
  buildSecurityHeaders,
  HttpBodyError,
  readBoundedJson,
  redactString,
} from './security.js';
import type {
  AuthContext,
  CorsPolicy,
  JsonSchemaProperty,
  McpResourceContent,
  McpResourceDefinition,
  McpToolDefinition,
  McpToolResult,
  SafeLogger,
} from './types.js';

export const DEFAULT_PROTOCOL_VERSION = '2025-06-18';
export const SUPPORTED_PROTOCOL_VERSIONS = [
  '2026-07-28',
  '2025-11-25',
  '2025-06-18',
  '2025-03-26',
  '2024-11-05',
] as const;

export class McpToolError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly retryAfterSeconds?: number,
  ) {
    super(message);
    this.name = 'McpToolError';
  }
}

export function jsonToolResult(
  payload: Record<string, unknown>,
  options?: { isError?: boolean; includeStructuredContent?: boolean; pretty?: boolean },
): McpToolResult {
  const text = JSON.stringify(payload, null, options?.pretty ? 2 : 0);
  const res: McpToolResult = {
    content: [{ type: 'text', text }],
  };
  if (options?.includeStructuredContent !== false) {
    res.structuredContent = payload;
  }
  if (options?.isError) {
    res.isError = true;
  }
  return res;
}

export function compactToolResult(
  payload: Record<string, unknown>,
  summary: string,
): McpToolResult {
  return {
    content: [{ type: 'text', text: summary }],
    structuredContent: payload,
  };
}

export function errorToolResult(
  error: unknown,
  extraSecrets: readonly string[] = [],
): McpToolResult {
  if (error instanceof McpToolError) {
    const payload: Record<string, unknown> = {
      code: error.code,
      message: redactString(error.message, extraSecrets),
      ...(error.retryAfterSeconds !== undefined
        ? { retryAfterSeconds: error.retryAfterSeconds }
        : {}),
    };
    return jsonToolResult(payload, { isError: true });
  }
  return jsonToolResult(
    {
      code: 'internal_error',
      message: 'The tool could not complete this request.',
    },
    { isError: true },
  );
}

/* ------------------------------------------------------------------ */
/* Zero-dependency JSON Schema Validator (fail-closed)                 */
/* ------------------------------------------------------------------ */

const PATTERN_CACHE_MAX = 128;
const patternCache = new Map<string, RegExp>();

function getCachedRegex(pattern: string): RegExp {
  let re = patternCache.get(pattern);
  if (!re) {
    if (patternCache.size >= PATTERN_CACHE_MAX) {
      const oldest = patternCache.keys().next().value;
      if (oldest !== undefined) patternCache.delete(oldest);
    }
    re = new RegExp(pattern);
    patternCache.set(pattern, re);
  }
  return re;
}

export function validateJsonSchema(
  value: unknown,
  schema: JsonSchemaProperty,
  path = 'arguments',
): string | null {
  if (schema.const !== undefined && value !== schema.const) {
    return `${path} must equal ${JSON.stringify(schema.const)}`;
  }
  if (schema.enum && !schema.enum.includes(value)) {
    return `${path} must be one of: ${schema.enum.map((v) => JSON.stringify(v)).join(', ')}`;
  }

  if (schema.type) {
    switch (schema.type) {
      case 'null':
        if (value !== null) return `${path} must be null`;
        return null;
      case 'boolean':
        if (typeof value !== 'boolean') return `${path} must be a boolean`;
        return null;
      case 'string': {
        if (typeof value !== 'string') return `${path} must be a string`;
        if (schema.minLength !== undefined && value.length < schema.minLength) {
          return `${path} length must be >= ${schema.minLength}`;
        }
        if (schema.maxLength !== undefined && value.length > schema.maxLength) {
          return `${path} length must be <= ${schema.maxLength}`;
        }
        if (schema.pattern !== undefined) {
          if (!getCachedRegex(schema.pattern).test(value)) {
            return `${path} does not match required pattern`;
          }
        }
        return null;
      }
      case 'number':
      case 'integer': {
        if (typeof value !== 'number' || !Number.isFinite(value)) {
          return `${path} must be a finite ${schema.type}`;
        }
        if (schema.type === 'integer' && !Number.isInteger(value)) {
          return `${path} must be an integer`;
        }
        if (schema.minimum !== undefined && value < schema.minimum) {
          return `${path} must be >= ${schema.minimum}`;
        }
        if (schema.maximum !== undefined && value > schema.maximum) {
          return `${path} must be <= ${schema.maximum}`;
        }
        return null;
      }
      case 'array': {
        if (!Array.isArray(value)) return `${path} must be an array`;
        if (schema.minItems !== undefined && value.length < schema.minItems) {
          return `${path} must contain at least ${schema.minItems} item(s)`;
        }
        if (schema.maxItems !== undefined && value.length > schema.maxItems) {
          return `${path} must contain at most ${schema.maxItems} item(s)`;
        }
        if (schema.items) {
          for (let i = 0; i < value.length; i += 1) {
            const err = validateJsonSchema(value[i], schema.items, `${path}[${i}]`);
            if (err) return err;
          }
        }
        return null;
      }
      case 'object': {
        if (value === null || typeof value !== 'object' || Array.isArray(value)) {
          return `${path} must be an object`;
        }
        const obj = value as Record<string, unknown>;
        if (schema.required) {
          for (const key of schema.required) {
            if (!Object.hasOwn(obj, key) || obj[key] === undefined) {
              return `${path}.${key} is required`;
            }
          }
        }
        const props = schema.properties ?? {};
        for (const [k, v] of Object.entries(obj)) {
          if (v === undefined) continue;
          const propSchema = Object.hasOwn(props, k) ? props[k] : undefined;
          if (propSchema) {
            const err = validateJsonSchema(v, propSchema, `${path}.${k}`);
            if (err) return err;
          } else if (schema.additionalProperties === false) {
            return `${path}.${k} is not an allowed property`;
          } else if (typeof schema.additionalProperties === 'object') {
            const err = validateJsonSchema(v, schema.additionalProperties, `${path}.${k}`);
            if (err) return err;
          }
        }
        return null;
      }
    }
  }
  return null;
}

function applySchemaDefaults(
  args: Record<string, unknown>,
  schema: JsonSchemaProperty,
): Record<string, unknown> {
  if (!schema.properties) return args;
  const out: Record<string, unknown> = { ...args };
  for (const [k, prop] of Object.entries(schema.properties)) {
    if (out[k] === undefined && prop.default !== undefined) {
      out[k] = prop.default;
    }
  }
  return out;
}

/* ------------------------------------------------------------------ */
/* Tool Registry                                                       */
/* ------------------------------------------------------------------ */

export class McpToolRegistry<Env = Record<string, unknown>> {
  private readonly tools = new Map<string, McpToolDefinition<Env>>();
  private readonly resources = new Map<string, McpResourceDefinition<Env>>();

  register(tool: McpToolDefinition<Env>): this {
    if (!/^[a-zA-Z0-9._-]{1,64}$/.test(tool.name)) {
      throw new Error(`Invalid MCP tool name: ${tool.name}`);
    }
    if (this.tools.has(tool.name)) {
      throw new Error(`Duplicate MCP tool name: ${tool.name}`);
    }
    if (tool.isWrite && !tool.requiredScopes?.length) {
      throw new Error('Write tools require an explicit scope');
    }
    this.tools.set(tool.name, tool);
    return this;
  }

  registerResource(resource: McpResourceDefinition<Env>): this {
    if (!resource.uri || /\s/.test(resource.uri) || resource.uri.length > 512) {
      throw new Error(`Invalid MCP resource URI: ${resource.uri}`);
    }
    if (this.resources.has(resource.uri)) {
      throw new Error(`Duplicate MCP resource URI: ${resource.uri}`);
    }
    this.resources.set(resource.uri, resource);
    return this;
  }

  hasResources(): boolean {
    return this.resources.size > 0;
  }

  visibleTools(auth: AuthContext, writeEnabled: boolean): McpToolDefinition<Env>[] {
    const out: McpToolDefinition<Env>[] = [];
    for (const tool of this.tools.values()) {
      if (tool.isWrite && !writeEnabled) continue;
      if (tool.requiredScopes?.length) {
        if (!tool.requiredScopes.every((s) => auth.scopes.includes(s))) continue;
      }
      out.push(tool);
    }
    return out;
  }

  findVisible(name: string, auth: AuthContext, writeEnabled: boolean): McpToolDefinition<Env> | null {
    const tool = this.tools.get(name);
    if (!tool) return null;
    if (tool.isWrite && !writeEnabled) return null;
    if (tool.requiredScopes?.length) {
      if (!tool.requiredScopes.every((s) => auth.scopes.includes(s))) return null;
    }
    return tool;
  }

  visibleResources(auth: AuthContext): McpResourceDefinition<Env>[] {
    const out: McpResourceDefinition<Env>[] = [];
    for (const res of this.resources.values()) {
      if (res.requiredScopes?.length) {
        if (!res.requiredScopes.every((s) => auth.scopes.includes(s))) continue;
      }
      out.push(res);
    }
    return out;
  }

  findVisibleResource(uri: string, auth: AuthContext): McpResourceDefinition<Env> | null {
    const res = this.resources.get(uri);
    if (!res) return null;
    if (res.requiredScopes?.length) {
      if (!res.requiredScopes.every((s) => auth.scopes.includes(s))) return null;
    }
    return res;
  }
}

/* ------------------------------------------------------------------ */
/* Streamable HTTP MCP Handler                                         */
/* ------------------------------------------------------------------ */

export interface McpHandlerConfig<Env = Record<string, unknown>> {
  serverInfo: { name: string; version: string };
  instructions?: string;
  registry: McpToolRegistry<Env>;
  /** Evaluates whether write-capable tools are enabled for this deployment. Default: () => false. */
  writeEnabled?: (env: Env) => boolean;
  /** Maximum JSON-RPC request body size in bytes. Default: 32 KiB. */
  maxBodyBytes?: number;
  cors?: CorsPolicy;
  logger?: SafeLogger;
  /** Extra secret strings to scrub from tool error messages. */
  extraSecrets?: (env: Env) => readonly string[];
}

interface JsonRpcRequest {
  jsonrpc?: unknown;
  id?: string | number | null;
  method?: unknown;
  params?: unknown;
}

export function createMcpHandler<Env = Record<string, unknown>>(config: McpHandlerConfig<Env>) {
  const maxBodyBytes = config.maxBodyBytes ?? 32 * 1024;

  function jsonRes(
    request: Request,
    status: number,
    body: unknown,
    extra?: Record<string, string>,
  ): Response {
    const headers = buildSecurityHeaders('mcp', extra);
    applyCorsHeaders(request, headers, config.cors);
    return new Response(JSON.stringify(body), { status, headers });
  }

  function rpcError(
    request: Request,
    id: string | number | null,
    code: number,
    message: string,
    status = 200,
    extra?: Record<string, string>,
  ): Response {
    return jsonRes(request, status, { jsonrpc: '2.0', id, error: { code, message } }, extra);
  }

  function rpcResult(
    request: Request,
    id: string | number | null,
    result: unknown,
    extra?: Record<string, string>,
  ): Response {
    return jsonRes(request, 200, { jsonrpc: '2.0', id, result }, extra);
  }

  return async function handleMcpRequest(
    request: Request,
    env: Env,
    auth: AuthContext,
  ): Promise<Response> {
    if (request.method !== 'POST') {
      return rpcError(request, null, -32000, 'Method not allowed; use POST.', 405, {
        allow: 'POST',
      });
    }

    let payload: JsonRpcRequest;
    try {
      const parsed = await readBoundedJson<unknown>(request, maxBodyBytes);
      if (Array.isArray(parsed.value)) {
        return rpcError(request, null, -32600, 'Batch JSON-RPC requests are not supported.');
      }
      if (!parsed.value || typeof parsed.value !== 'object') {
        return rpcError(request, null, -32600, 'Invalid Request.');
      }
      payload = parsed.value as JsonRpcRequest;
    } catch (err) {
      if (err instanceof HttpBodyError) {
        if (err.code === 'BODY_TOO_LARGE') {
          return rpcError(request, null, -32600, err.message, 413);
        }
        return rpcError(request, null, -32700, 'Parse error.');
      }
      return rpcError(request, null, -32700, 'Parse error.');
    }

    if (payload.jsonrpc !== '2.0' || typeof payload.method !== 'string' ||
        (payload.id != null && typeof payload.id !== 'string' && typeof payload.id !== 'number')) {
      const errId =
        typeof payload.id === 'string' || typeof payload.id === 'number' ? payload.id : null;
      return rpcError(request, errId, -32600, 'Invalid JSON-RPC 2.0 envelope.');
    }

    const id =
      payload.id === undefined
        ? undefined
        : typeof payload.id === 'string' || typeof payload.id === 'number' || payload.id === null
          ? payload.id
          : null;
    const isNotification = id === undefined;
    const method = payload.method;
    const params = payload.params;
    const writeEnabled = config.writeEnabled ? config.writeEnabled(env) : false;

    if (method === 'initialize') {
      if (isNotification) {
        return rpcError(request, null, -32600, 'initialize must include an id.');
      }
      const reqVersion =
        params && typeof params === 'object' && typeof (params as { protocolVersion?: unknown }).protocolVersion === 'string'
          ? (params as { protocolVersion: string }).protocolVersion
          : DEFAULT_PROTOCOL_VERSION;
      const negotiated = (SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).includes(reqVersion)
        ? reqVersion
        : DEFAULT_PROTOCOL_VERSION;

      return rpcResult(
        request,
        id,
        {
          protocolVersion: negotiated,
          capabilities: {
            tools: { listChanged: false },
            ...(config.registry.hasResources() ? { resources: { listChanged: false } } : {}),
          },
          serverInfo: config.serverInfo,
          ...(config.instructions ? { instructions: config.instructions } : {}),
        },
        { 'mcp-session-id': crypto.randomUUID() },
      );
    }

    if (isNotification) {
      const headers = buildSecurityHeaders('mcp');
      applyCorsHeaders(request, headers, config.cors);
      return new Response(null, { status: 202, headers });
    }

    if (method === 'ping') {
      return rpcResult(request, id, {});
    }

    if (method === 'tools/list') {
      const tools = config.registry.visibleTools(auth, writeEnabled).map((t) => ({
        name: t.name,
        ...(t.title ? { title: t.title } : {}),
        description: t.description,
        inputSchema: t.inputSchema,
        ...(t.annotations ? { annotations: t.annotations } : {}),
        ...(t.meta ? { _meta: t.meta } : {}),
      }));
      return rpcResult(request, id, { tools });
    }

    if (method === 'resources/list') {
      const resources = config.registry.visibleResources(auth).map((r) => ({
        uri: r.uri,
        name: r.name,
        ...(r.description ? { description: r.description } : {}),
        ...(r.mimeType ? { mimeType: r.mimeType } : {}),
        ...(r.meta ? { _meta: r.meta } : {}),
      }));
      return rpcResult(request, id, { resources });
    }

    if (method === 'resources/read') {
      if (!params || typeof params !== 'object' || Array.isArray(params)) {
        return rpcError(request, id, -32602, 'Invalid params: object expected.');
      }
      const uri = (params as { uri?: unknown }).uri;
      if (typeof uri !== 'string' || !uri) {
        return rpcError(request, id, -32602, 'params.uri is required.');
      }
      const resource = config.registry.findVisibleResource(uri, auth);
      if (!resource) {
        return rpcError(request, id, -32002, `Resource not found or not permitted: ${uri}`);
      }
      try {
        const result = await resource.handler({ env, auth, request });
        const contents: McpResourceContent[] = Array.isArray(result) ? result : [result];
        return rpcResult(request, id, { contents });
      } catch {
        config.logger?.error('mcp_resource_failed', { uri });
        return rpcError(request, id, -32603, 'Failed to read resource.');
      }
    }

    if (method === 'prompts/list') {
      return rpcResult(request, id, { prompts: [] });
    }

    if (method === 'tools/call') {
      if (!params || typeof params !== 'object' || Array.isArray(params)) {
        return rpcError(request, id, -32602, 'Invalid params: object expected.');
      }
      const callParams = params as { name?: unknown; arguments?: unknown };
      if (typeof callParams.name !== 'string' || !callParams.name) {
        return rpcError(request, id, -32602, 'params.name is required.');
      }

      const tool = config.registry.findVisible(callParams.name, auth, writeEnabled);
      if (!tool) {
        return rpcResult(
          request,
          id,
          jsonToolResult(
            { code: 'unknown_tool', message: `Tool not found or not permitted: ${callParams.name}` },
            { isError: true },
          ),
        );
      }

      const rawArgs = callParams.arguments === undefined ? {} : callParams.arguments;
      if (!rawArgs || typeof rawArgs !== 'object' || Array.isArray(rawArgs)) {
        return rpcResult(
          request,
          id,
          jsonToolResult(
            { code: 'invalid_arguments', message: 'arguments must be a JSON object.' },
            { isError: true },
          ),
        );
      }

      const normalizedArgs = applySchemaDefaults(
        rawArgs as Record<string, unknown>,
        tool.inputSchema,
      );
      const validationError = validateJsonSchema(normalizedArgs, tool.inputSchema);
      if (validationError) {
        return rpcResult(
          request,
          id,
          jsonToolResult(
            { code: 'invalid_arguments', message: validationError },
            { isError: true },
          ),
        );
      }

      const started = Date.now();
      try {
        const result = await tool.handler(normalizedArgs, { env, auth, request });
        config.logger?.info('mcp_tool_call', {
          tool: tool.name,
          isError: Boolean(result.isError),
          durationMs: Date.now() - started,
        });
        return rpcResult(request, id, result);
      } catch (err) {
        const secrets = config.extraSecrets ? config.extraSecrets(env) : [];
        config.logger?.error('mcp_tool_failed', {
          tool: tool.name,
          durationMs: Date.now() - started,
        });
        return rpcResult(request, id, errorToolResult(err, secrets));
      }
    }

    return rpcError(request, id, -32601, `Method not found: ${method}`);
  };
}

/* ------------------------------------------------------------------ */
/* Streaming Upstream MCP Proxy                                        */
/* ------------------------------------------------------------------ */

export interface McpProxyConfig<Env = Record<string, unknown>> {
  upstreamUrl: string | ((env: Env, auth: AuthContext) => string);
  /** Returns upstream auth/custom headers bound to the authenticated subject (never leaked back). */
  upstreamHeaders: (
    env: Env,
    auth: AuthContext,
    request: Request,
  ) => Promise<Record<string, string>> | Record<string, string>;
  maxBodyBytes?: number;
  cors?: CorsPolicy;
  fetchImpl?: typeof fetch;
  logger?: SafeLogger;
}

/**
 * Preserves upstream JSON or SSE streams, HTTP status, and MCP session/protocol headers
 * while enforcing bounded request bodies and subject-bound upstream credential injection.
 */
export function createMcpProxyHandler<Env = Record<string, unknown>>(config: McpProxyConfig<Env>) {
  const maxBodyBytes = config.maxBodyBytes ?? 64 * 1024;
  const fetchImpl = config.fetchImpl ?? fetch;

  return async function handleMcpProxy(
    request: Request,
    env: Env,
    auth: AuthContext,
  ): Promise<Response> {
    if (request.method !== 'POST') {
      const headers = buildSecurityHeaders('mcp', { allow: 'POST' });
      applyCorsHeaders(request, headers, config.cors);
      return new Response(
        JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32000, message: 'Use POST.' } }),
        { status: 405, headers },
      );
    }

    let rawBody: string;
    let parsedId: string | number | null = null;
    try {
      const parsed = await readBoundedJson<{ id?: unknown }>(request, maxBodyBytes);
      rawBody = parsed.text;
      if (typeof parsed.value?.id === 'string' || typeof parsed.value?.id === 'number') {
        parsedId = parsed.value.id;
      }
    } catch (err) {
      const status = err instanceof HttpBodyError && err.code === 'BODY_TOO_LARGE' ? 413 : 200;
      const code = status === 413 ? -32600 : -32700;
      const headers = buildSecurityHeaders('mcp');
      applyCorsHeaders(request, headers, config.cors);
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code, message: err instanceof Error ? err.message : 'Parse error' },
        }),
        { status, headers },
      );
    }

    let extraHeaders: Record<string, string>;
    try {
      extraHeaders = await config.upstreamHeaders(env, auth, request);
    } catch {
      const headers = buildSecurityHeaders('mcp');
      applyCorsHeaders(request, headers, config.cors);
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: parsedId,
          error: { code: -32001, message: 'Upstream authorization unavailable.' },
        }),
        { status: 200, headers },
      );
    }

    const outHeaders = new Headers({
      'content-type': 'application/json; charset=utf-8',
      accept: 'application/json, text/event-stream',
      ...extraHeaders,
    });
    const sessionId = request.headers.get('mcp-session-id');
    if (sessionId) outHeaders.set('mcp-session-id', sessionId);
    const protocolVersion = request.headers.get('mcp-protocol-version');
    if (protocolVersion) outHeaders.set('mcp-protocol-version', protocolVersion);

    const targetUrl =
      typeof config.upstreamUrl === 'function' ? config.upstreamUrl(env, auth) : config.upstreamUrl;

    let upstreamRes: Response;
    try {
      upstreamRes = await fetchImpl(targetUrl, {
        method: 'POST',
        headers: outHeaders,
        body: rawBody,
        redirect: 'manual',
      });
    } catch {
      config.logger?.error('mcp_proxy_upstream_error', { subject: auth.subject });
      const headers = buildSecurityHeaders('mcp');
      applyCorsHeaders(request, headers, config.cors);
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: parsedId,
          error: { code: -32002, message: 'Upstream MCP service unavailable.' },
        }),
        { status: 200, headers },
      );
    }

    const responseHeaders = new Headers();
    const ct = upstreamRes.headers.get('content-type');
    if (ct) responseHeaders.set('content-type', ct);
    const upstreamSession = upstreamRes.headers.get('mcp-session-id');
    if (upstreamSession) responseHeaders.set('mcp-session-id', upstreamSession);
    responseHeaders.set('cache-control', 'no-store');
    responseHeaders.set('x-content-type-options', 'nosniff');
    applyCorsHeaders(request, responseHeaders, config.cors);

    return new Response(upstreamRes.body, {
      status: upstreamRes.status,
      headers: responseHeaders,
    });
  };
}
