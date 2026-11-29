# cf-mcp-kit

> **Zero-dependency, D1-first OAuth 2.1 + MCP Streamable HTTP toolkit for self-hosted Cloudflare Workers** — ~17 KiB gzipped, native Cloudflare Access & PBKDF2 gates, SSE upstream proxy, and 900+ property-tested security invariants.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

`cf-mcp-kit` distills battle-tested OAuth 2.1 and MCP Streamable HTTP security primitives for Cloudflare Workers into a **zero-runtime-dependency** TypeScript toolkit. It gives self-hosted and small-team MCP Workers an auditable, lightweight base without repeating 500–800 lines of auth and transport boilerplate per repo.

---

## When to use `cf-mcp-kit` vs Cloudflare's official libraries

Be intentional about trade-offs:

| Need | Recommended choice |
|---|---|
| Multi-tenant SaaS, Client ID Metadata Documents (CIMD), MCP Enterprise-Managed Auth, or split Auth/Resource Workers via Service Bindings | **Cloudflare official `@cloudflare/workers-oauth-provider` + `agents/mcp/server`** (you can still import `@cf-mcp-kit/core/identity` or `/security` standalone as a companion) |
| **Self-hosted / single-operator or small-team MCP Workers**, avoiding Cloudflare's account-wide 1,000/day free KV write cap via **atomic D1 storage**, built-in **Cloudflare Access / PBKDF2 consent gate**, **upstream SSE MCP proxy**, and **17 KiB gzip footprint** | **`cf-mcp-kit`** |

See the full ecosystem comparison & bundle benchmarks in [docs/ecosystem-and-perf.md](docs/ecosystem-and-perf.md).

---

## Key Capabilities

- **Zero runtime dependencies (`@cf-mcp-kit/core`)**: Pure Cloudflare Workers Web API / WebCrypto — `templates/basic-mcp-worker` bundles to **52.8 KiB minified / 17.7 KiB gzipped** and `templates/d1-mcp-worker` to **54.5 KiB minified / 18.1 KiB gzipped** (vs ~240 KiB gzipped for `workers-oauth-provider + @modelcontextprotocol/sdk + zod + jose`).
- **Complete OAuth 2.1 + MCP Discovery**:
  - RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp`), RFC 8414 AS Metadata, RFC 7591 DCR, mandatory S256 PKCE, RFC 8707 Resource Indicators, RFC 7009 Revocation.
  - Auth-code and rotated refresh-token replay automatically revokes the parent grant.
- **D1-First Atomic Storage (Zero KV Writes) + KV + Self-Contained HMAC Access Tokens**:
  - `D1OAuthStore` uses SQLite `DELETE ... RETURNING` for strict atomic single-use consumption + `pruneD1Maintenance()` for scheduled cleanup.
  - `KvOAuthStore` for KV-only deployments (best-effort single-use; see [SECURITY.md](SECURITY.md)).
  - Optional `tokenSigningSecret` avoids AT writes at issuance while concurrently checking `revoked_jti` and `grant.revoked` on verification.
- **Fail-Closed Operator Gates**:
  - Native WebCrypto Cloudflare Access RS256 verification (5-min JWKS cache + imported RSA `CryptoKey` reuse + `strictAccessMode: true` by default).
  - PBKDF2-SHA256 (`100,000` iterations, Workers WebCrypto compliant) and domain-separated SHA-256 constant-time passphrase verification.
  - Zero-JS consent page with `__Host-` browser-bound CSRF cookie, CSP/anti-framing headers, and `consentPage` customization hooks.
- **Dual MCP Modes**:
  - **Local MCP Server (`createMcpHandler`)**: Stateless Streamable HTTP (`2026-07-28`, `2025-06-18`, `2025-03-26`, `2024-11-05`), zero-dep prototype-safe JSON Schema validator, dual-gated write tools (`WRITE_TOOLS_ENABLED` + write scope), and `resources/list` + `resources/read` (MCP Apps compatible).
  - **Streaming Upstream Proxy (`createMcpProxyHandler`)**: Preserves upstream `text/event-stream` SSE streams, HTTP status, and `mcp-session-id` with subject-bound upstream headers and `redirect: 'manual'`.
- **Modular Subpath Exports**: Import everything from `@cf-mcp-kit/core`, or pick individual primitives from `/crypto`, `/security`, `/storage`, `/identity`, `/oauth`, `/mcp`, `/worker`, `/types`.
- **Verified Security Invariants**: 8 documented invariants (`INV-1`–`INV-8`) verified by **900+ `fast-check` property cases** and real `workerd` (Miniflare) E2E tests (KV, D1 concurrency, SSE streaming, RSA-2048 Access JWT).

---

## Quick Start

```bash
npm install
npm run check   # build + typecheck + vitest (fast-check + Miniflare workerd) + secret-scan
```

### Scaffold a new Worker

```bash
# Recommended: atomic D1 storage + atomic D1 rate limits (zero KV writes)
node packages/cli/dist/bin.js init my-notes-mcp --template d1 --dir ./my-notes-mcp --scope notes

# Or KV-backed starter
node packages/cli/dist/bin.js init my-notes-mcp --template basic --dir ./my-notes-mcp --scope notes

# Generate a Workers-compatible PBKDF2-SHA256 passphrase hash for OWNER_PASSPHRASE_HASH
node packages/cli/dist/bin.js hash-password "your-high-entropy-passphrase"
```

### Minimal D1 Worker Example

```ts
import {
  createD1RateLimiter,
  createMcpWorker,
  D1OAuthStore,
  McpToolRegistry,
  jsonToolResult,
  pruneD1Maintenance,
} from '@cf-mcp-kit/core';

const registry = new McpToolRegistry().register({
  name: 'ping_status',
  description: 'Return operator status.',
  inputSchema: { type: 'object', additionalProperties: false, properties: {} },
  annotations: { readOnlyHint: true, openWorldHint: false },
  requiredScopes: ['demo:read'],
  handler: (_args, { auth }) => jsonToolResult({ ok: true, subject: auth.subject }),
});

export default createMcpWorker({
  serviceName: 'my-mcp',
  version: '0.1.0',
  scopesSupported: ['demo:read', 'offline_access'],
  requiredScopes: ['demo:read'],
  resolveOrigin: (env) => env.PUBLIC_ORIGIN,
  resolveStore: (env) => new D1OAuthStore(env.DB),
  resolveRateLimit: (env) => createD1RateLimiter(env.DB),
  mcpRateLimitPerMinute: 60,
  resolveRedirectUriPolicy: () => ({ allowedHosts: ['chatgpt.com', 'openai.com', 'claude.ai'] }),
  resolveOperatorGate: (env) => ({
    subjectPrefix: 'my-mcp',
    access: {
      teamDomain: env.ACCESS_TEAM_DOMAIN,
      audience: env.ACCESS_AUD,
      allowedEmails: env.ALLOWED_USER_EMAILS?.split(','),
    },
    passphraseHash: env.OWNER_PASSPHRASE_HASH,
  }),
  registry,
  scheduled(_controller, env, ctx) {
    ctx.waitUntil(pruneD1Maintenance(env.DB));
  },
});
```

---

## Documentation

- [Unified Standard Specification (`docs/standard.md`)](docs/standard.md)
- [Security Invariants & Threat Model (`docs/security-invariants.md`)](docs/security-invariants.md)
- [Ecosystem Comparison & Performance Benchmarks (`docs/ecosystem-and-perf.md`)](docs/ecosystem-and-perf.md)
- [Security Policy (`SECURITY.md`)](SECURITY.md) · [Changelog (`CHANGELOG.md`)](CHANGELOG.md) · [Contributor Guidelines (`AGENTS.md`)](AGENTS.md)

## License

[MIT](LICENSE)
