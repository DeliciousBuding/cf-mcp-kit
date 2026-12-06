# CF MCP Kit — Cloudflare Workers OAuth 2.1 + MCP 统一标准规范

> 本规范沉淀自多类自托管 Cloudflare Workers MCP 生产实践，定义 OAuth 2.1 + MCP Streamable HTTP 的统一端点契约、安全默认项与公开仓工程纪律。

---

## 1. 设计原则（第一性原理）

1. **零框架绑架、Web 标准原生**：全部核心原语仅依赖 Cloudflare Workers 原生 Web API（`Request`/`Response`/`URL`/`crypto.subtle`），核心包 `@cf-mcp-kit/core` 零第三方运行时依赖。
2. **Fail-Closed 默认安全**：未配置操作者身份门禁 → `/authorize` 返 `503`；未配置 `redirect_uri` 白名单 → 拒绝所有非显式允许的回调；未授权 `/mcp` → 必返 `401` + 合规 `WWW-Authenticate`；写工具默认不注册、需环境开关与 token scope 双门控。
3. **单一规范源（Canonical Origin）**：每个部署必须显式配置 `PUBLIC_ORIGIN`（生产必须 `https://`，本地开发允许 `http://127.0.0.1` / `http://localhost`），统一作为 OAuth `issuer` 与 RFC 8707 `resource` 前缀，**禁止**仅凭入站 `Host` 头动态拼出生产 `issuer`。
4. **上游凭据永不出 Worker**：任何上游 API Key、邮箱授权码或第三方 UAT 只存 Worker Secret 或服务端隔离存储，**严禁**写入 OAuth token、props、日志、缓存键或客户端可见响应。
5. **保护 Cloudflare 免费账户配额**：KV 免费写入配额（1,000 次/天）是全账户跨 Worker 共享的。支持自包含 HMAC Access Token（签发时省去 AT 写入；验签后仍查存储核对 `revoked_jti` 与 `grant.revoked`）以及 D1 存储/限流适配器，防止未认证泛洪打爆账户配额。注意 KV 仅提供最终一致性的 best-effort 单次消费与吊销传播，生产环境如需严格原子单用与跨边缘即时吊销，应选用 `D1OAuthStore`。

---

## 2. 统一端点矩阵

| 路径 | 方法 | 认证要求 | 职责与规范依据 |
|---|---|---|---|
| `/.well-known/oauth-protected-resource` | `GET` | 公开 | RFC 9728 Protected Resource Metadata（根路径兼容） |
| `/.well-known/oauth-protected-resource<resourcePath>` | `GET` | 公开 | RFC 9728 Protected Resource Metadata（规范资源子路径，如 `/mcp`） |
| `/.well-known/oauth-authorization-server` | `GET` | 公开 | RFC 8414 Authorization Server Metadata |
| `/.well-known/openid-configuration` | `GET` | 公开（可选） | 仅当 `enableOidcDiscoveryAlias: true` 时返回 AS metadata 别名 |
| `/oauth/register` | `POST` | 公开 + 限流 | RFC 7591 Dynamic Client Registration（强制 `redirect_uri` 策略校验 + 仅 public client） |
| `/authorize` | `GET`, `POST` | 操作者身份门禁 | OAuth 2.1 授权与零 JS 同意页（`GET` 签发浏览器绑定 cookie + handle，`POST` 验证后发 code） |
| `/oauth/token` | `POST` | 客户端参数 + PKCE | 授权码换 Token（强制 S256 PKCE）与 `refresh_token` 轮换 |
| `/oauth/revoke` | `POST` | 公开 + 限流 | RFC 7009 Token & Grant 吊销（无论 token 是否存在均返 `200`） |
| `/mcp` | `POST` | Bearer OAuth Token | MCP Streamable HTTP（JSON-RPC 2.0 本地工具或流式上游代理） |
| `/healthz` | `GET` | 公开 | 存活探针：仅返回布尔/计数/模式元数据，严禁泄露数据、邮箱或密钥 |
| `/` | `GET` | 公开 | 极简静态落地页（带 `noindex, nofollow` + CSP + `X-Frame-Options: DENY`） |
| 未知路径 | 任意 | — | **必须返回 `404 Not found`**（禁止对未知路径返回 `200` 纯文本，避免干扰客户端元数据探测） |

> 迁移兼容提示：存量项目若已对外暴露非默认 OAuth 路径（如 `/register`、`/token`），可通过 `endpoints` 配置覆写，避免强迫客户端重新配置。

---

## 3. OAuth 2.1 / PKCE / PRM / Scope / Redirect URI 契约

### 3.1 Protected Resource Metadata (RFC 9728)
- `resource`：固定为 `${PUBLIC_ORIGIN}${MCP_RESOURCE_PATH}`（如 `https://mcp.example.com/mcp`）。
- `authorization_servers`：`[PUBLIC_ORIGIN]`。
- `bearer_methods_supported`：`["header"]`（禁止 query string 传 token）。
- 未授权访问 `/mcp` 必须返回：
  - HTTP `401`
  - `WWW-Authenticate: Bearer resource_metadata="${PUBLIC_ORIGIN}/.well-known/oauth-protected-resource/mcp", scope="<requiredScopes>", error="invalid_token"`
- 权限不足（有效 token 但缺少必要 scope）必须返回：
  - HTTP `403`
  - `WWW-Authenticate: Bearer resource_metadata="...", error="insufficient_scope", scope="<missingScopes>"`

### 3.2 PKCE 与授权码
- 对公开客户端（`token_endpoint_auth_method: "none"`），**强制** `code_challenge_method=S256` 且 `code_challenge` 为合法 43 字符 base64url；不接受 `plain`，不接受省略 PKCE。
- `POST /oauth/token`（`grant_type=authorization_code`）**强制校验**：
  1. `code` 存在且未过期（默认 300s），通过 `consumeOnce` 逻辑单次消费；
  2. `client_id` 与授权时完全一致；
  3. `redirect_uri` 与授权时完全一致；
  4. `code_verifier` 符合 RFC 7636 语法（43–128 字符 `[A-Za-z0-9._~-]`）且 `BASE64URL(SHA256(verifier)) === code_challenge`（常量时间比较）；
  5. 若传 `resource`，必须与授权时绑定的规范资源一致。
- **授权码重放吊销（RFC 6749 §10.5）**：已消费过的 `code` 再次提交时，立刻将对应 `grantId` 标记为 `revoked`，作废已签发会话。

### 3.3 Refresh Token 轮换与 Scope 收缩
- 每次 `refresh_token` 刷新消费旧 token 并签发新 token 对（Rotation），重放旧 refresh token 自动吊销 grant。
- 刷新时**严禁切换 `resource`（audience）**，**严禁扩大 `scope`**（仅允许保持或收缩子集）。
- TTL 建议：
  - `accessTokenSeconds`: `3600`（1 小时）
  - `refreshTokenSeconds`: `30 * 24 * 3600`（默认 30 天）或 `365 * 24 * 3600`（长连接桌面/远程连接器场景）
  - `clientRegistrationSeconds`: `90 * 24 * 3600`（90 天，防止 DCR 僵尸记录永久占满存储）

### 3.4 Strict `redirect_uri` 策略（三点强校验）
必须在 **DCR (`POST /oauth/register`)**、**授权 (`GET /authorize`)** 与 **提交重定向前 (`POST /authorize`)** 均执行校验：
- 拒绝危险 scheme：`javascript:`, `data:`, `vbscript:`, `file:`, `blob:`, `about:`, `mailto:`。
- 拒绝含 `userinfo`（如 `https://trusted.example@example.com`）、含 fragment（`#`）、含反斜杠（`\`）、含控制字符或空白字符的 URI。
- 生产环境仅允许 `https:` 且 hostname 精确匹配或严格子域匹配 `allowedHosts`（如 `chatgpt.com` 匹配 `chatgpt.com` 和 `a.chatgpt.com`，绝不匹配 `notchatgpt.com`）。
- 本地开发/桌面 CLI 客户端需显式开启 `allowLoopbackHttp: true` 才放行 `http://127.0.0.1` / `http://localhost` / `http://[::1]`（遵循 RFC 8252 端口可变匹配）。

### 3.5 操作者身份门禁（Fail-Closed）
- **生产首选：Cloudflare Access (`cf-access`)**
  - 在自定义域名上仅为 `/authorize` 挂 Cloudflare Access 策略，同时 **`wrangler.jsonc` 必须设置 `"workers_dev": false`** 防止从 `*.workers.dev` 绕过 Access。
  - Worker 内通过原生 WebCrypto 校验 `Cf-Access-Jwt-Assertion`（或 `CF_Authorization` cookie）的 `RS256` 签名、`iss`、`aud`、`exp`/`nbf`，并用缓存的 JWKS（TTL 5 分钟 + 导入 `CryptoKey` 复用）及 `ALLOWED_USER_EMAILS` 白名单校验。
  - 默认 `strictAccessMode: true`：一旦配置了 Access（或仅配了一半导致配置不完整），即禁止回退到口令登录。
- **本地/无 Access 场景：部署口令 (`passphrase`)**
  - 支持 PBKDF2-SHA256 哈希（`pbkdf2_sha256$100000$<b64salt>$<b64hash>`，兼容 Workers WebCrypto 100,000 次迭代上限）或高熵密钥的域隔离 SHA-256 常量时间比较。
  - **CSRF 优先阻断**：`POST /authorize` 先消费一次性 `handle` 并常量时间校验 `__Host-cfmcp_consent` 浏览器绑定 cookie，通过后才执行昂贵的 PBKDF2/JWT 校验。

---

## 4. MCP Streamable HTTP 响应与错误码规范

1. **传输契约**：
   - `/mcp` 仅接受 `POST`；非 `POST` 返回 HTTP `405` + `Allow: POST` + JSON-RPC `-32000`。
   - 拒绝批量 JSON-RPC 数组请求（返回 `-32600`），强制校验 `jsonrpc: "2.0"`、合法 `id` 类型与字符串 `method`。
   - 强制流式字节上限（默认 32 KiB，代理模式 64 KiB），超限在读取阶段立即 `reader.cancel()` 并返 HTTP `413`。
   - 支持标准方法：`initialize`（版本协商 `2026-07-28` / `2025-11-25` / `2025-06-18` / `2025-03-26` / `2024-11-05`，返 `mcp-session-id`）、notification（无 `id` 返 HTTP `202`）、`ping`、`tools/list`、`tools/call`、`resources/list`、`resources/read`（按 scope 隔离，支持 MCP Apps HTML 资源）、`prompts/list`。
2. **工具返回与错误封装**：
   - 成功结果使用 `jsonToolResult(payload)` 或大结果 `compactToolResult(payload, summary)`（避免 `text` 与 `structuredContent` 重复翻倍 token）。
   - **空业务结果 ≠ 错误**（如搜索 0 条记录返回正常结果，`isError` 为 `false`/省略）。
   - 工具输入校验失败或受控业务异常（`McpToolError`）返回 JSON-RPC 成功帧 + `{ content, structuredContent: { code, message, retryAfterSeconds? }, isError: true }`；未捕获异常统一返回脱敏后的 `{ code: "internal_error" }`，绝不暴露堆栈、SQL、协议原文或上游秘钥。
3. **写工具双保险**：
   - `isWrite: true` 的工具必须显式声明 `requiredScopes`，且同时满足 `writeEnabled(env) === true` 与 `auth.scopes` 包含其 `requiredScopes`，否则在 `tools/list` 隐藏并在 `tools/call` 拒绝。
   - 建议所有写工具 Schema 强制要求 `{ confirmed: { type: "boolean", const: true } }`。
4. **流式代理模式**：
   - 使用 `createMcpProxyHandler` 时，保留上游 `Content-Type`（支持 `text/event-stream` SSE 与 `application/json`）、HTTP 状态码与 `mcp-session-id`，直接流式透传 `upstream.body` 并强制 `redirect: "manual"`；上游凭据必须按 `auth.subject` 绑定解析，严禁多个授权主体共享无隔离的全局凭据。

---

## 5. Secrets、`.dev.vars` 与公开仓 Hygiene 门禁

### 5.1 配置与凭据分层

| 类别 | 存放位置 | 是否进 Git | 示例 |
|---|---|---|---|
| 模板配置 | `wrangler.example.jsonc` | 是（仅占位符） | `PUBLIC_ORIGIN: "https://mcp.example.com"`, `id: "REPLACE_WITH_KV_NAMESPACE_ID"` |
| 生产部署配置 | `wrangler.jsonc` | **否**（`.gitignore`） | 真实域名、真实 KV/D1 Namespace ID |
| 生产敏感凭据 | `wrangler secret put` | **否** | `OWNER_PASSPHRASE` / `OWNER_PASSPHRASE_HASH` / `TOKEN_SIGNING_SECRET` / 上游 API Key |
| 本地调试凭据 | `.dev.vars`（参照 `.dev.vars.example`） | **否**（`.gitignore`） | 本地开发临时变量，调试完毕即清理 |

### 5.2 强制安全配置项
- `wrangler.jsonc` 必须配置：
  - `"workers_dev": false`（防止绕过绑定在自定义域名的 Cloudflare Access）
  - `"compatibility_flags": ["global_fetch_strictly_public"]`（防止上游请求或客户端元数据拉取时的内网 SSRF）

### 5.3 公开仓提交前门禁
每次提交与 CI 必须执行：
```bash
pnpm run check
```
（依次执行 `pnpm run build`、`pnpm run typecheck`、`pnpm test`、`node scripts/secret-scan.mjs --history` 与 `pnpm run test:packed`。）

`secret-scan.mjs` 同时扫描工作树与分支/标签/远程/HEAD 历史 `blob`（排除 tag/tree 元数据防误报），拦截：
- 各类云/平台 API Token（Cloudflare、GitHub、OpenAI、AWS、Slack、私钥块、长 Bearer 字面量）；
- 非 `example.{com,org,net}` 的个人邮箱；
- 本机绝对路径（Windows 用户/工作区目录或 macOS 用户目录路径）；
- `wrangler.example.jsonc` 中意外写入的真实 32 位十六进制 KV/D1 ID；
- 可选通过 `PRIVATE_DOMAIN=<domain>` 与 `EXTRA_SECRET_PREFIXES=prefix1,prefix2` 注入项目专属检测规则。

---

## 6. 快速新建与存量迁移

- **新建项目**：
  ```bash
  pnpm run build
  node packages/cli/dist/bin.js init my-mcp-worker --template d1 --scope app
  ```
- **存量 Worker 迁移通用要点**：
  1. 保留原有 `subjectPrefix` 以避免既有缓存键/DO 实例 ID 错位；
  2. 既有自定义端点（如 `/admin/*`、`/webhooks/*`、`/oauth/callback`）通过 `customRoutes` 挂接，保留独立鉴权边界；
  3. 从其他 OAuth Provider 切换存储格式时，既有远程连接器需重新授权一次；
  4. 若需保留既有 Durable Object 类名，务必在入口保持相同 `export { ClassName }` 避免触发 Wrangler 破坏性迁移。
