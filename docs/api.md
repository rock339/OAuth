# authsvc API 与接入文档（P1）

- 基础地址：`AUTHSVC_ISSUER`（如 `https://id.example.com`）
- 传输：生产必须 HTTPS；开发可用 HTTP
- 认证：浏览器用 `HttpOnly` 会话 Cookie；应用用 OAuth2/OIDC 令牌；管理后台用会话 + `role=admin`

## 1. 错误格式

### 1.1 本站 JSON API（`/api/*`、WebAuthn JSON 接口）

统一信封：

```json
{"error":{"code":"unauthenticated","message":"尚未登录"}}
```

| code | HTTP | 含义 |
| --- | --- | --- |
| `unauthenticated` | 401 | 未登录或会话失效 |
| `invalid_credentials` | 401 | 凭据错误 |
| `forbidden` | 403 | 权限不足（如非管理员） |
| `csrf_failed` | 403 | CSRF 令牌缺失/不匹配/跨源 |
| `not_found` | 404 | 资源不存在 |
| `invalid_request` | 400 | 参数或状态无效 |
| `conflict` | 409 | 唯一性冲突（如重复邮箱、重复凭据） |
| `rate_limited` | 429 | 触发限流，带 `Retry-After` |
| `invalid_token` | 401 | Bearer 令牌无效（`/userinfo`） |
| `internal_error` | 500 | 服务端错误 |

### 1.2 OAuth2/OIDC 端点（`/token`、`/userinfo`）

为保证标准客户端兼容，这两个端点使用 RFC 6749 / RFC 6750 的扁平格式：

```json
{"error":"invalid_grant","error_description":"code_verifier 校验失败"}
```

| error | HTTP | 触发场景 |
| --- | --- | --- |
| `invalid_request` | 400 | 缺少参数 |
| `invalid_client` | 401 | 客户端未知、已停用或密钥错误 |
| `invalid_grant` | 400 | 授权码/刷新令牌无效、过期、已用、PKCE 失败 |
| `unsupported_grant_type` | 400 | 非 `authorization_code` / `refresh_token` |
| `invalid_token` | 401 | `/userinfo` 的 Bearer 无效 |
| `server_error` | 500 | 内部错误 |

`/authorize` 的参数错误按 RFC 6749 §4.1.2.1 重定向回 `redirect_uri`（带 `error`、`error_description`、`state`）；`redirect_uri` 或 `client_id` 本身非法时不重定向，直接返回 400 页面。

## 2. 端点总览

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/healthz` | 健康检查（DB 可用性） |
| GET | `/.well-known/openid-configuration` | OIDC 发现文档 |
| GET | `/jwks.json` | 签名公钥（RS256） |
| GET | `/authorize` | 授权码 + PKCE 起点，含 consent |
| POST | `/authorize/consent` | 同意/拒绝授权 |
| POST | `/token` | 授权码换令牌、刷新轮换 |
| GET/POST | `/userinfo` | Bearer 令牌换用户信息 |
| GET | `/logout` | RP-Initiated Logout（`id_token_hint`） |
| POST | `/logout` | 浏览器自助登出（CSRF） |
| GET/POST | `/login`、`/register` | 登录/注册 |
| GET/POST | `/forgot-password`、`/reset-password` | 找回密码 |
| GET | `/verify-email` | 邮箱验证 |
| GET | `/account` | 账号首页 |
| GET/POST | `/account/password` | 修改密码 |
| GET | `/account/sessions` | 会话列表 |
| POST | `/account/sessions/revoke`、`/account/sessions/revoke-others` | 吊销会话 |
| POST | `/account/deactivate` | 自助停用 |
| GET | `/account/passkeys` | 通行密钥管理页 |
| POST | `/account/passkeys/begin`、`/finish` | 注册通行密钥（JSON） |
| POST | `/account/passkeys/delete`、`/rename` | 删除/重命名 |
| POST | `/passkey/begin`、`/passkey/finish` | 通行密钥登录（JSON） |
| GET | `/admin`、`/admin/users`、`/admin/clients`、`/admin/audit` | 管理后台 |
| GET | `/api/me`、`/api/session` | 当前用户 JSON |

## 3. OIDC 接入

### 3.1 注册客户端（管理员）

1. 管理员登录后进入 `/admin/clients/new`。
2. `confidential`（Web BFF）生成客户端密钥，**只显示一次**；`public`（移动端/SPA）无密钥，强制 PKCE。
3. 回调地址必须精确匹配（协议、主机、端口、路径），不支持通配符。

### 3.2 授权请求

```
GET /authorize
  ?client_id=rp_xxx
  &redirect_uri=https://app.example.com/auth/callback
  &response_type=code
  &scope=openid profile email offline_access
  &state=<随机值，必填>
  &nonce=<随机值，必填>
  &code_challenge=<BASE64URL(SHA256(verifier))>
  &code_challenge_method=S256
```

- `state`、`nonce`、PKCE 均为必需；`plain` 被拒绝。
- 未登录会跳转 `/login?return_to=...`，登录后回到授权流程。
- 首次授权展示 consent 页；同一用户+客户端+scope 会记住，`prompt=consent` 可强制再次确认，`prompt=none` 在未登录/未授权时返回 `login_required` / `consent_required`。
- 授权码一次性、60 秒有效，与 `client_id`、`redirect_uri`、PKCE challenge 绑定。

### 3.3 换取令牌

```bash
curl -u "rp_xxx:$CLIENT_SECRET" -X POST "$ISSUER/token" \
  -d grant_type=authorization_code \
  -d code="$CODE" \
  -d redirect_uri="https://app.example.com/auth/callback" \
  -d code_verifier="$VERIFIER"
```

响应：

```json
{
  "access_token": "opaque-token",
  "token_type": "Bearer",
  "expires_in": 3600,
  "id_token": "eyJ...",
  "refresh_token": "opaque-refresh",
  "scope": "openid profile email offline_access"
}
```

- `refresh_token` 仅在 scope 含 `offline_access` 时签发。
- **access token 是不透明串**，每次请求校验数据库状态，可即时吊销；ID Token 为 RS256 JWT。
- ID Token 声明：`iss`、`sub`、`aud`、`exp`、`iat`、`auth_time`、`nonce`、`jti`、`at_hash`，以及按 scope 的 `email`/`email_verified`/`name`。

### 3.4 刷新与重放检测

```bash
curl -u "rp_xxx:$CLIENT_SECRET" -X POST "$ISSUER/token" \
  -d grant_type=refresh_token -d refresh_token="$RT"
```

每次刷新都会轮换 refresh token。已轮换的令牌再次出现视为泄露：**整个 family 立即吊销**，审计写入 `oidc.token.reuse_detected`。

### 3.5 UserInfo

```bash
curl -H "Authorization: Bearer $ACCESS_TOKEN" "$ISSUER/userinfo"
```

### 3.6 登出

```
GET /logout?id_token_hint=<ID Token>&post_logout_redirect_uri=https://app.example.com/&state=xyz
```

`post_logout_redirect_uri` 必须在该客户端注册；`id_token_hint` 会校验签名与 `iss`（允许已过期，符合 RP-Initiated Logout 实践）。无 `id_token_hint` 的 GET 只显示确认页，避免链接式登出 CSRF。

## 4. WebAuthn（通行密钥）

- 页面：`/account/passkeys`，登录页的“使用通行密钥登录”。
- 注册需要已登录会话 + CSRF（`X-CSRF-Token` 头）；挑战保存在服务端（5 分钟、一次性），浏览器只带一个 `HttpOnly` 的挑战 Cookie。
- 登录支持两种模式：带 `email` 的已知用户，和空 `email` 的可发现凭据（passkey）。
- 只接受 `attestation=none` 语义（不收集硬件身份）；`sign_count` 不递增只告警。
- 前端仅一个 `auth.js`，登录/通行密钥页面 CSP 为 `script-src 'self'`，其余页面 `default-src 'none'`。

请求/响应即浏览器 `navigator.credentials` 的标准 JSON（base64url 编码二进制字段）。

## 5. 账户自助

| 功能 | 说明 |
| --- | --- |
| 修改密码 | 校验当前密码；成功后吊销其他会话、全部刷新/访问令牌，并为当前浏览器新建会话 |
| 找回密码 | 邮件发送一次性链接（30 分钟）；无论邮箱是否存在都返回同一提示 |
| 邮箱验证 | 注册后自动发送（24 小时有效）；也可在账号页重发 |
| 会话管理 | 列出会话（IP/UA/最近活动），可单条或批量吊销 |
| 停用账号 | 需密码确认；停用后全部凭据失效，仅管理员可恢复 |

邮件发送通过 `mail.Sender` 接口注入，默认 `LogSender` 把邮件写入服务日志（开发用）。生产接入 SMTP/API 时实现该接口并通过 `WithEmailSender` 或后续配置项注入。

## 6. 管理后台

- 入口 `/admin`，要求 `role=admin`。
- 首个管理员：先注册账号，再设置 `AUTHSVC_ADMIN_EMAILS=you@example.com` 并重启（启动时提升为 admin）。
- 用户：检索、查看会话/通行密钥、停用/启用、删除、生成一次性重置链接（同时踢出全部会话）。
- 应用：注册、查看/轮换密钥（仅显示一次）、停用/启用。
- 审计：按事件与邮箱筛选，分页查看。
- 约束：不能停用或删除自己。

## 7. 最小 RP 示例

见 `examples/rp-minimal/`（纯标准库）：

```bash
export OIDC_ISSUER=http://127.0.0.1:8080
export OIDC_CLIENT_ID=rp_demo
export OIDC_CLIENT_SECRET=...        # public 客户端留空
export OIDC_REDIRECT_URI=http://127.0.0.1:9099/callback
go run ./examples/rp-minimal
```

流程：`/` 发起授权（PKCE + state + nonce）→ `/callback` 用 code 换令牌 → 校验 ID Token 的 RS256 签名（从 JWKS 取公钥）与 `iss/aud/nonce/exp` → 调 `/userinfo` 展示 → 提供登出链接。

## 8. 明确不支持

SAML、LDAP/AD、SCIM、OIDC implicit/hybrid、password grant、动态客户端注册、设备授权（RFC 8628，P2）、令牌内省端点、SCIM/角色管理。业务授权仍由各项目自行判断。
