/**
 * Shared types for @cf-mcp-kit/core.
 */

export interface AuthContext {
  subject: string;
  label: string;
  clientId: string;
  scopes: string[];
  audience: string;
  issuer: string;
  tokenId?: string;
  grantId?: string;
  extra?: Record<string, unknown>;
}

export interface OperatorIdentity {
  subject: string;
  label: string;
  email?: string;
  method: 'cf-access' | 'passphrase' | 'custom';
}

export interface RedirectUriPolicy {
  /** Allowed exact hostnames or parent domains (e.g. ['chatgpt.com', 'openai.com']). Empty array = fail-closed. */
  allowedHosts?: string[];
  /** Allow http://127.0.0.1, http://localhost, http://[::1] loopback URIs (RFC 8252). Default: false. */
  allowLoopbackHttp?: boolean;
  /** Allow reverse-DNS private-use URI schemes (e.g. com.example.app:/callback). Default: false. */
  allowPrivateUseSchemes?: boolean;
  /** Allow arbitrary HTTPS hosts (only for explicit opt-in open deployments). Default: false. */
  allowAnyHttpsHost?: boolean;
}

export interface CorsPolicy {
  /** Allowed origins. If omitted, no Access-Control-Allow-Origin is emitted unless allowOrigins is configured. */
  allowedOrigins?: string[] | '*';
  allowMethods?: string[];
  allowHeaders?: string[];
  exposeHeaders?: string[];
  maxAgeSeconds?: number;
}

export interface RateLimitContext {
  request: Request;
  bucket: 'register' | 'authorize' | 'token' | 'revoke' | 'mcp' | string;
  key: string;
  limit: number;
  windowSeconds: number;
}

export interface RateLimitVerdict {
  allowed: boolean;
  remaining?: number;
  retryAfterSeconds: number;
}

export type RateLimitHook = (ctx: RateLimitContext) => Promise<RateLimitVerdict> | RateLimitVerdict;

export interface OAuthStore {
  get<T = unknown>(key: string): Promise<T | null>;
  put(key: string, value: unknown, ttlSeconds?: number): Promise<void>;
  delete(key: string): Promise<void>;
  /**
   * Reads and deletes a one-time record. D1 and memory are atomic. KV offers
   * best-effort consumption only and cannot enforce cross-request single use.
   */
  consumeOnce<T = unknown>(key: string): Promise<T | null>;
}

export interface JsonSchemaProperty {
  type?: 'string' | 'number' | 'integer' | 'boolean' | 'object' | 'array' | 'null';
  description?: string;
  enum?: readonly unknown[];
  const?: unknown;
  default?: unknown;
  minLength?: number;
  maxLength?: number;
  pattern?: string;
  minimum?: number;
  maximum?: number;
  minItems?: number;
  maxItems?: number;
  items?: JsonSchemaProperty;
  properties?: Record<string, JsonSchemaProperty>;
  required?: readonly string[];
  additionalProperties?: boolean | JsonSchemaProperty;
}

export interface ToolAnnotations {
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
}

export interface McpToolResult {
  content: Array<{ type: 'text'; text: string }>;
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
}

export interface McpToolContext<Env = Record<string, unknown>> {
  env: Env;
  auth: AuthContext;
  request: Request;
}

export interface McpToolDefinition<Env = Record<string, unknown>> {
  name: string;
  title?: string;
  description: string;
  inputSchema: JsonSchemaProperty & { type: 'object' };
  annotations?: ToolAnnotations;
  /** Scopes required to see and invoke this tool. */
  requiredScopes?: string[];
  /** Mark tool as write-capable; hidden unless writeEnabled is true AND requiredScopes match. */
  isWrite?: boolean;
  meta?: Record<string, unknown>;
  handler: (
    args: Record<string, unknown>,
    ctx: McpToolContext<Env>,
  ) => Promise<McpToolResult> | McpToolResult;
}

export interface McpResourceContent {
  uri: string;
  mimeType?: string;
  text?: string;
  blob?: string;
}

export interface McpResourceDefinition<Env = Record<string, unknown>> {
  uri: string;
  name: string;
  description?: string;
  mimeType?: string;
  requiredScopes?: string[];
  meta?: Record<string, unknown>;
  handler: (
    ctx: McpToolContext<Env>,
  ) => Promise<McpResourceContent | McpResourceContent[]> | McpResourceContent | McpResourceContent[];
}

export interface SafeLogger {
  info(event: string, data?: Record<string, unknown>): void;
  warn(event: string, data?: Record<string, unknown>): void;
  error(event: string, data?: Record<string, unknown>): void;
}
