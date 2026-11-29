# CF MCP Kit — 安全不变量与形式化检验清单

本文档定义 `@cf-mcp-kit/core` 必须始终成立的 **8 条核心安全不变量（Security Invariants）**。每条不变量均绑定到具体代码护栏，并由 `tests/security/invariants.property.test.ts`（900+ 组 `fast-check` 属性测试）与 `tests/workers/miniflare-e2e.test.ts`（真实 `workerd` 运行时端到端测试）持续证明。

---

## 不变量总览

| 编号 | 不变量陈述 | 代码强制点 | 自动化证明 |
|---|---|---|---|
| **INV-1** | **非法 `redirect_uri` 永不注册、永不签发授权码、永不产生跳转** | `validateRedirectUri` + `handleRegister` + `handleAuthorize` (GET & POST 三点校验) | `fast-check` 恶意 URL/scheme/userinfo/后缀欺骗生成测试 |
| **INV-2** | **缺失或非 `S256` 的 PKCE 永不进入授权；`code_verifier` 不匹配永不换取 token** | `isValidPkceChallenge` + `verifyPkceS256`（常量时间比较） | `fast-check` 随机 `(verifier, wrongVerifier)` 属性测试 |
| **INV-3** | **授权码严格单次消费；授权码或已轮换 Refresh Token 重放自动吊销所属 Grant** | `store.consumeOnce` + `code_used`/`rt_used` 标记 + `grant.revoked = true` | 单元测试 + 属性测试 + Miniflare D1 并发测试 |
| **INV-4** | **过期、字节篡改、跨 `aud`、跨 `iss` 或已吊销的 Token 永不放行** | `verifyHmacToken` + `verifyBearer` + 并发 `revoked_jti` / `grant.revoked` 检查 | `fast-check` 随机篡改/时钟推进/跨资源属性测试 |
| **INV-5** | **未授权请求永远返 `401` + 合规 `WWW-Authenticate`；权限不足返 `403` + `insufficient_scope`；绝不执行工具** | `worker.ts` MCP 守卫 + `oauth.verifyBearer` | `fast-check` 随机伪造 Header 测试 + spy 零调用断言 |
| **INV-6** | **Consent POST 缺失/不匹配的浏览器绑定 Cookie 或重放 Handle 永不签发授权码，且在昂贵口令哈希前阻断** | `handleAuthorize` POST 先 `consumeOnce(consent)` + `timingSafeEqual(cookie)` 后再调用 `authenticateOperator` | 属性测试 + 耗时口令调用次数断言 |
| **INV-7** | **脱敏日志与错误封装永不泄露原始密钥、Bearer、JWT、Verifier 或敏感字段** | `redactString` + `redactValue` + `createSafeLogger` + `errorToolResult` | `fast-check` 随机高熵密钥/敏感键注入属性测试 |
| **INV-8** | **写工具强制双门控（`WRITE_TOOLS_ENABLED` + 写 scope）；超限请求体流式熔断返 `413`** | `McpToolRegistry.visibleTools/findVisible` + `readBoundedBytes` | 属性测试 + Miniflare 端到端测试 |

---

## 威胁模型与关键边界说明

### 1. 为什么核心库不内置静态万能 `MCP_API_KEY`？
静态 API Key 缺乏 scope、audience、过期时间与用户主体绑定，在上游代理型 MCP Worker 中一旦与共享上游凭据混用会导致越权放大。核心库 `/mcp` 默认仅接受 OAuth 2.1 Bearer Token；若特定服务需要独立运维或数据摄取端点（如 `/admin/*` 或 `/v1/ingest/*`），应通过 `customRoutes` 显式挂载并使用 `timingSafeEqual` 独立隔离鉴权，不与 `/mcp` 混用。

### 2. 存储层原子性与 KV 配额边界
- **D1 (`D1OAuthStore`)**：利用 SQLite `DELETE ... RETURNING` 实现原子单次消费，配合 `createD1RateLimiter` 的单语句 `INSERT ... ON CONFLICT DO UPDATE ... RETURNING` 消除 `SELECT`-then-`UPDATE` 竞态，且**不消耗**全账户 1,000 次/天的免费 KV 写入配额；需要生产级严格单次消费与跨边缘即时吊销时应优先使用 D1。
- **KV (`KvOAuthStore`)**：Cloudflare KV 属于最终一致性存储，仅提供 best-effort 单次消费（`get` + `delete`），无法承诺跨边缘/并发请求下的严格原子单用或跨 PoP 即时吊销传播；配合 `tokenSigningSecret`（自包含 HMAC Access Token）可省去签发期的 AT 写入，但验签仍需读存储核对 `revoked_jti` 与 `grant.revoked`。
- **键名脱敏**：所有敏感随机凭据（`access_token`、`refresh_token`、`code`、`consent handle`）均通过 `hashStorageKey` 做 `SHA-256` 后再作为 KV/D1 主键，即使拥有存储列举权也无法直接读取明文 Bearer。

### 3. 浏览器侧与响应头防御
- 所有 HTML 响应（落地页、同意页、错误页）统一附加：
  - `Cache-Control: no-store`
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
  - `Referrer-Policy: no-referrer`
  - `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'`（同意页额外允许 `form-action 'self' https:`）
  - `<meta name="robots" content="noindex, nofollow">`
- 所有 JSON / MCP / Token 响应统一附加 `Cache-Control: no-store` 与 `X-Content-Type-Options: nosniff`。
- CORS 默认关闭（不输出 `Access-Control-Allow-Origin: *`），并在 `/mcp` 入口拦截未经允许的跨域 `Origin`（返回 `403`）；仅当调用方显式提供 `cors.allowedOrigins` 时输出精确匹配 Origin 并附带 `Vary: Origin`。

### 4. 运行时与密码学限制
- Cloudflare Workers WebCrypto 运行时对 PBKDF2 强制上限 `100,000` 次迭代；`crypto.ts` 显式锁定 `100,000` 次并验证盐长度 ≥ 16 字节、派生长度 = 32 字节。
- `verifyCloudflareAccessJwt` 仅允许 `alg: "RS256"`，严格校验 `iss === "https://" + teamHost`、`aud` 包含 `ACCESS_AUD`、`exp`/`nbf`（含 60s 时钟偏移容忍），并在模块级缓存 JWKS（5 分钟 TTL + 导入 RSA `CryptoKey` 复用 + 30 秒强制刷新冷却）。
