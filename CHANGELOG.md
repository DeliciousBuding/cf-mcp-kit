# Changelog

All notable changes to `cf-mcp-kit` will be documented in this file.

## [0.1.1] - 2026-11-29

- Distribute installable core and CLI tarballs on GitHub Releases. The CLI carries both starter templates, the D1 migration and pinned development tools.
- Verify packed installs outside the workspace with TypeScript, Wrangler and local D1 migrations.
- Negotiate MCP `2025-11-25` with the official TypeScript SDK 1.32.2, including discovery, interactive PKCE and tool calls.

## [0.1.0] - 2026-11-29

### Added
- **Zero-dependency `@cf-mcp-kit/core`** (17.7 KiB gzipped KV template / 18.1 KiB gzipped D1 template, subpath exports `./crypto`, `./security`, `./storage`, `./identity`, `./oauth`, `./mcp`, `./worker`, `./types`):
  - Native OAuth 2.1 + mandatory S256 PKCE + RFC 9728 PRM + RFC 8414 AS Metadata + RFC 7591 DCR + RFC 8707 Resource Indicators + RFC 7009 Token Revocation with auth-code & rotated refresh-token replay revocation.
  - Pluggable storage: `D1OAuthStore` (atomic `DELETE ... RETURNING` + `pruneExpired` + `pruneD1Maintenance`), `KvOAuthStore`, `MemoryOAuthStore`, and optional self-contained HMAC-SHA256 access tokens with concurrent revocation checks.
  - Fail-closed operator gates: native WebCrypto Cloudflare Access RS256 verification (cached JWKS + imported RSA `CryptoKey` reuse + refresh cooldown), PBKDF2-SHA256 (100,000 iterations), constant-time domain-separated SHA-256 passphrase comparison, and `__Host-` browser-bound CSRF cookies.
  - Native MCP Streamable HTTP (`createMcpHandler` with protocol negotiation `2026-07-28`/`2025-06-18`/`2025-03-26`/`2024-11-05`, zero-dep JSON Schema validator, dual-gated write tools, and `resources/list` + `resources/read` support) plus streaming SSE upstream proxy (`createMcpProxyHandler`).
  - Consent page copy/renderer customization (`consentPage`), bounded streaming body reads (`readBoundedBytes`), atomic D1 UPSERT rate limiter (`createD1RateLimiter`), bounded in-memory rate limiter, and structured secret-redacting logger (`createSafeLogger`).
- **Templates & CLI (`@cf-mcp-kit/cli`)**:
  - `templates/basic-mcp-worker` (KV) and `templates/d1-mcp-worker` (atomic D1 + scheduled pruning, zero KV writes).
  - `cf-mcp-kit init <name> --template d1|basic` and `cf-mcp-kit hash-password` subcommands.
- **Verification & Governance**:
  - 900+ `fast-check` property test cases proving `INV-1`–`INV-8`, real `workerd` (Miniflare) E2E tests (KV, D1 concurrency, SSE streaming, CLI builds, dynamic RSA-2048 Access JWT), and `scripts/secret-scan.mjs --history` public hygiene gate.
  - Architecture & governance docs: `docs/standard.md`, `docs/security-invariants.md`, `docs/ecosystem-and-perf.md`.
