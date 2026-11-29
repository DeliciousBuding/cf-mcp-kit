# 生态对比与性能/占用基准报告

## 1. Cloudflare 官方与开源社区现状调研（截至 2026-11）

在设计零依赖底座前，我们对 Cloudflare 官方生态与开源社区同类项目做了横向核查：官方与社区均已推出 OAuth 2.1 + Stateless MCP 方案，但在**“个人/小团队自托管、零第三方运行时依赖、D1 原子存储避开 KV 免费配额、开箱即用的 Cloudflare Access + PBKDF2 门禁、SSE 上游代理”**这组交集上，目前不存在直接契合的现成方案。

| 方案 | 来源 | 定位与特点 | 优势 | 局限 / 适用边界 |
|---|---|---|---|---|
| **`@cloudflare/workers-oauth-provider` + `agents/mcp/server` (`createMcpHandler`) + `@modelcontextprotocol/server@2`** | Cloudflare 官方 | 官方推荐主线（`McpAgent`/DO 已标记弃用，转向无状态 `createMcpHandler` + `OAuthAuthorizationServer` / `OAuthResourceServer` 双 Worker 拆分或单 Worker `OAuthProvider`） | 完整支持 MCP Auth 2026-07-28、RFC 9728/8414/7591/8707/7009、CIMD、Service Binding 拆分 | 1. **强绑定 `OAUTH_KV`**（全账户共享 1,000 次/天免费写入配额，无法换 D1 原子消费）；<br>2. **不提供 `/authorize` 登录/同意页、Cloudflare Access JWT 验签、PBKDF2 口令、双点 `redirect_uri` 白名单、日志脱敏、D1 限流**；<br>3. 引入 `agents` + `@modelcontextprotocol/server` + `zod` + `jose` 后包体积与传递依赖显著偏大。 |
| **`cloudflare/ai/demos/remote-mcp-github-oauth`** | Cloudflare 官方示例 | Demo 模板（GitHub OAuth + `workers-oauth-provider` + Stateless MCP） | 快速上手示例 | 官方明确标注 *demo template*，缺生产安全门禁与完整安全测试套件。 |
| **`novice1248/workers-mcp-starter`** | 开源社区 | 零 SDK / 零 Agents 的轻量 Cloudflare Worker MCP + 手写 KV OAuth 2.1 Starter | 思路高度同频（无 SDK、原生 fetch JSON-RPC、SHA-256 哈希键） | 1. 单协议版本 `2025-06-18`（无协商）；<br>2. 仅支持 KV（无并发原子单用）；<br>3. 无 Cloudflare Access 验签、无流式 SSE 代理、无属性测试套件。 |
| **`wemwi/mcp-foundation`** | 开源社区 | 面向多 `*-mcp` 仓库共享的 CF Workers 底座（通过 Git Tag 依赖分发） | 验证了多 MCP 仓抽离统一 Auth/Transport/Redaction 底座的工程方向 | 仍绑定 `@modelcontextprotocol/sdk` 与消费方 `overrides` 维护成本；无 D1 原子 OAuth 存储。 |
| **`bm1549/remote-mcp-cloudflare`** | 开源社区 | 封装 Google OAuth + `workers-oauth-provider` + `McpAgent` (DO) | 开箱即用 Google 邮箱白名单 | 仍依赖已弃用的 `McpAgent` Durable Object，强制 Google OAuth，不适配 CF Access / Passphrase / 上游代理。 |
| **`iceener/streamable-mcp-server-template`** | 开源社区 | Bun + CF Workers 双运行时模板（基于官方 MCP SDK + Hono） | 功能全、支持多租户会话 | 重量级模板而非零依赖可复用库，依赖 Hono + 官方 SDK。 |
| **`@cf-mcp-kit/core`（本仓）** | 本项目 | **零第三方运行时依赖**、WebCrypto/Web 标准原生、支持 **D1 原子消费 + KV + HMAC 签名 AT**、内置 **CF Access + PBKDF2 + 三点 `redirect_uri` + D1 原子限流 + 日志脱敏 + 本地 MCP (`tools/*` + `resources/*`) / 上游 SSE 代理双模式**、支持子路径按需导入 | 极致轻量化（见下节体积对比），8 条安全不变量经 900+ 组 `fast-check` + `workerd` E2E 证明 | 暂不内置 CIMD 动态拉取外部 client metadata document（如需 CIMD 可沿用 `workers-oauth-provider` 并单独复用 `@cf-mcp-kit/core/identity`、`security`、`mcp` 子模块）。 |

> **选型建议**：对于希望完全零依赖、极致冷启动、需要用 D1 避开 KV 写入配额、或需要 SSE 流式上游代理的自托管 Worker，直接使用 `@cf-mcp-kit/core`；对于多租户 SaaS 或强依赖 CIMD / Service Binding 拆分的场景，推荐使用 Cloudflare 官方 `workers-oauth-provider`，并可按需单独引入 `@cf-mcp-kit/core/identity`、`/security`、`/mcp` 作为零依赖伴侣模块。

---

## 2. 体积占用与运行时性能优化

### 2.1 Bundle 体积实测对比（`esbuild --bundle --minify --format=esm`）

Cloudflare Workers 免费版脚本上限为 1 MiB（gzip 后），且冷启动时间与模块解析体积直接正相关。以下为同环境实测结果：

| 目标架构 | Minified 体积 | Gzipped 体积 | 运行时依赖数量 |
|---|---:|---:|---:|
| **`templates/basic-mcp-worker`（KV 版，完整 OAuth 2.1 + MCP + Resources + Access + 脱敏）** | **52.8 KiB** | **17.7 KiB** | **0** |
| **`templates/d1-mcp-worker`（D1 原子存储 + 原子限流 + 定时清理，零 KV 写）** | **54.5 KiB** | **18.1 KiB** | **0** |
| 典型参考栈 A：`@cloudflare/workers-oauth-provider` + `graphql`（手写 MCP） | ~318 KiB | ~85 KiB | 2 |
| 典型参考栈 B：`@cloudflare/workers-oauth-provider` + `@modelcontextprotocol/sdk` + `zod` + `jose` | ~968 KiB | ~240 KiB | 4 |

**结论**：`@cf-mcp-kit/core` 完整 OAuth 2.1 + MCP + 安全门禁底座（含 D1 原子存储与 `resources/read`）gzip 后仅 **17.7–18.1 KiB**，相比传统 `workers-oauth-provider + MCP SDK + zod + jose` 组合（~240 KiB gzip）小约 **13 倍**，为业务代码与冷启动留出极大余量，远低于 Cloudflare Workers 免费版 1 MiB gzip 上限。

### 2.2 关键热路径与内存占用优化清单（已落地至 `packages/core/src/`）

1. **HMAC `CryptoKey` 有界缓存**（`crypto.ts`）：缓存派生的 `HMAC-SHA256` `CryptoKey`（上限 16 项），避免每次签发/验签 Token 重复执行 `SHA-256 + crypto.subtle.importKey`。
2. **Cloudflare Access RSA `CryptoKey` 随 JWKS 缓存**（`identity.ts`）：在 JWKS 5 分钟缓存桶内按 `kid` 复用已导入的 `RSASSA-PKCS1-v1_5` `CryptoKey`，避免每次 `/authorize` 重复解析 JWK 与导入 RSA 公钥。
3. **验证阶段并发存储查询**（`oauth.ts`）：自包含 HMAC Access Token 验签通过后，用 `Promise.all` 并行查询 `revoked_jti` 与 `grant` 状态，将串行两次存储 RTT 合并为一次。
4. **静态响应预序列化与模板缓存**（`oauth.ts`、`worker.ts`）：PRM（RFC 9728）与 AS Metadata（RFC 8414）在初始化期预序列化为常量 JSON 字符串；落地页 HTML 按 `resourceUrl` 缓存（上限 8 项），热路径零模板拼接与重复 `JSON.stringify`。
5. **零拷贝单块流式读取 & 单例编解码器**（`security.ts`、`crypto.ts`）：
   - `readBoundedBytes` 在单 chunk 场景下直接返回原 `Uint8Array`，免除额外 `new Uint8Array(total)` 与 `.set()` 拷贝；
   - 复用模块级 `TextEncoder`/`TextDecoder` 单例；
   - `base64UrlEncode` / `bytesToBase64` 改用 32 KiB 分块 `String.fromCharCode(...subarray)`，`sha256Hex` 使用预生成 256 项 `HEX_LUT` 查表，消除逐字节字符串拼接 GC 压力。
6. **有界正则与限流桶防内存泄漏**（`mcp.ts`、`security.ts`）：
   - JSON Schema `pattern` 正则采用上限 128 项的 `Map` 缓存，避免高频 `tools/call` 反复 `new RegExp`；
   - `createMemoryRateLimiter` 内置 `maxEntries`（默认 4096）过期淘汰与最旧项驱逐，防止长驻 Isolate / DO 内存无限增长；
   - `worker.ts` 单请求复用一次 `resolveRateLimit(env)` 结果。

### 2.3 参考资料

- [cloudflare/workers-oauth-provider](https://github.com/cloudflare/workers-oauth-provider/)
- [Cloudflare Agents Docs — Build a Remote MCP server](https://developers.cloudflare.com/agents/model-context-protocol/guides/remote-mcp-server/)
- [Cloudflare Agents Docs — Authorization](https://developers.cloudflare.com/agents/model-context-protocol/protocol/authorization/)
- [cloudflare/agents — Creating MCP Servers (`agents/mcp/server`)](https://github.com/cloudflare/agents/blob/main/docs/agents/mcp-servers.md)
- [cloudflare/ai — remote-mcp-github-oauth demo](https://github.com/cloudflare/ai/blob/main/demos/remote-mcp-github-oauth/README.md)
- [novice1248/workers-mcp-starter](https://github.com/novice1248/workers-mcp-starter)
- [wemwi/mcp-foundation](https://github.com/wemwi/mcp-foundation)
- [bm1549/remote-mcp-cloudflare](https://github.com/bm1549/remote-mcp-cloudflare)
- [iceener/streamable-mcp-server-template](https://github.com/iceener/streamable-mcp-server-template)
