# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `cf-mcp-kit` (OAuth 2.1 validation, PKCE, redirect URI enforcement, token signing/revocation, Cloudflare Access JWT verification, MCP transport, or log redaction):

- **Do not** open a public GitHub issue with exploit details.
- Use GitHub **Private Vulnerability Reporting** (Security Advisories) on this repository.
- Include a minimal reproduction or failing property test case if possible.

## Security Guarantees & Explicit Boundaries

Our enforced invariants (`INV-1` through `INV-8`) are documented in [docs/security-invariants.md](docs/security-invariants.md) and continuously verified by 900+ `fast-check` property cases and real `workerd` (Miniflare) end-to-end tests.

Please note two platform-level deployment boundaries:
1. **Cloudflare KV vs D1**: `KvOAuthStore` uses eventually consistent KV (`get` + `delete`) and cannot guarantee atomic single-use under concurrent cross-PoP races or instant global revocation propagation. Production deployments requiring strict single-use replay prevention should use `D1OAuthStore`.
2. **Cloudflare Access**: When gating `/authorize` behind Cloudflare Access, always set `"workers_dev": false` in `wrangler.jsonc` and keep `strictAccessMode: true` (default) so attackers cannot bypass Access via `*.workers.dev` or a leftover passphrase.
