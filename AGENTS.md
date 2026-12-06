# AGENTS.md — cf-mcp-kit

This repository provides a zero-runtime-dependency OAuth 2.1 + MCP Streamable HTTP toolkit (`@cf-mcp-kit/core`), reference templates (`templates/basic-mcp-worker`, `templates/d1-mcp-worker`), and CLI scaffolder (`@cf-mcp-kit/cli`) for Cloudflare Workers.

## Boundaries

- **Zero runtime dependencies in `@cf-mcp-kit/core`**: Do not add runtime packages under `packages/core/package.json` `dependencies`. All crypto, JWT verification, schema validation, and HTTP/SSE handling must rely solely on Cloudflare Workers native Web APIs (`crypto.subtle`, `Request`, `Response`, `URL`).
- **Fail-closed defaults**: Never add bypass flags for `redirect_uri` allowlists, mandatory S256 PKCE, operator authentication gates, dual-gated write tools, request body byte limits, or token `aud`/`iss`/`exp`/revocation checks.
- **Public repository hygiene**: Never commit real deployment domains, personal emails, real Cloudflare KV/D1 IDs, secrets, or local absolute paths. Examples must use `example.com` and `REPLACE_WITH_*` placeholders.

## Security Invariants

All 8 invariants (`INV-1`–`INV-8`) are documented in [docs/security-invariants.md](docs/security-invariants.md). Any change under `packages/core/src/` must keep all `fast-check` property tests and real `workerd` (Miniflare) E2E tests green.

## Verification Gate

Run before every commit or PR:

```bash
pnpm run check
```

(`pnpm run build && pnpm run typecheck && pnpm test && pnpm run secret-scan && pnpm run test:packed`)

## Directory Map

- [docs/standard.md](docs/standard.md) — OAuth 2.1 + MCP Streamable HTTP specification
- [docs/security-invariants.md](docs/security-invariants.md) — 8 security invariants & threat model
- [docs/ecosystem-and-perf.md](docs/ecosystem-and-perf.md) — Official/community ecosystem comparison & bundle benchmarks
- [packages/core/src/](packages/core/src/) — Zero-dependency core runtime library
- [packages/cli/src/](packages/cli/src/) — Scaffolder & PBKDF2 password hash CLI
- [templates/basic-mcp-worker/](templates/basic-mcp-worker/) — KV-backed reference Worker template
- [templates/d1-mcp-worker/](templates/d1-mcp-worker/) — D1 atomic storage + scheduled pruning template (zero KV writes)
- [scripts/secret-scan.mjs](scripts/secret-scan.mjs) — Working-tree and git-history secret/hygiene scanner
