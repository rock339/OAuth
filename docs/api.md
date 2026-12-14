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
| GET | `/readyz` | 就绪检查（DB + 签名密钥） |
| GET | `/metrics` | Prometheus 文本指标（可用 `AUTHSVC_METRICS=false` 关闭） |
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
| GET | `/account/mfa` | 两步验证设置 |
| POST | `/account/mfa/begin`、`/confirm`、`/disable` | 开始绑定/确认/关闭 TOTP |
| GET/POST | `/login/mfa` | 登录第二步验证 |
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
| 邮箱验证 | 注册后自动发送（30 分钟有效，与 P2 验收一致）；也可在账号页重发 |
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

SAML、LDAP/AD、SCIM、OIDC implicit/hybrid、password grant、动态客户端注册、令牌撤销端点（RFC 7009）。设备授权与内省已在 P2 提供，见下。业务授权仍由各项目自行判断。


## 9. 设备授权（RFC 8628，P2）

适用于 CLI、机顶盒、无法运行浏览器的设备。

```bash
# 1. 设备端申请授权（客户端认证同 /token）
curl -u "$CLIENT_ID:$CLIENT_SECRET" -X POST "$ISSUER/device_authorization" \
  -d "scope=openid profile email offline_access"

# 返回 device_code、user_code（形如 ABCD-EFGH）、verification_uri、interval、expires_in

# 2. 用户在任意浏览器打开 $ISSUER/device，登录并输入 user_code 确认

# 3. 设备端按 interval 轮询
curl -u "$CLIENT_ID:$CLIENT_SECRET" -X POST "$ISSUER/token" \
  -d "grant_type=urn:ietf:params:oauth:grant-type:device_code" \
  -d "device_code=$DEVICE_CODE"
```

轮询错误（均为 400，扁平错误格式）：

| error | 含义 | 客户端动作 |
| --- | --- | --- |
| `authorization_pending` | 用户尚未确认 | 按 interval 继续 |
| `slow_down` | 轮询过快，服务端已把间隔 +5s | 增大间隔后继续 |
| `access_denied` | 用户拒绝 | 停止并提示 |
| `expired_token` | 设备码过期（默认 10 分钟） | 重新发起 |

- `user_code` 不区分大小写，可省略连字符；错误的用户码不会泄露设备信息。
- 授权后 `device_code` 一次性消费；scope 含 `offline_access` 时同时签发刷新令牌。

## 10. API 令牌与令牌内省

### 10.1 API 令牌（面向脚本/CLI）

- 账号页 `/account/api-tokens` 创建：名称、有效期（1–365 天）、权限（`profile`/`email`）。
- 令牌形如 `asv_...`，**只在创建时显示一次**；数据库只存 SHA-256 与展示前缀。
- 可作为 Bearer 令牌调用 `/userinfo`；按 scope 返回 `sub`、`email`、`name`。
- 可随时吊销；吊销/过期/账号停用后立即失效（每次请求查库）。

### 10.2 内省（RFC 7662）

资源服务器以**机密客户端**身份认证后校验任意令牌：

```bash
curl -u "$SERVICE_CLIENT_ID:$SERVICE_CLIENT_SECRET" -X POST "$ISSUER/introspect" \
  -d "token=$TOKEN"
```

```json
{"active":true,"token_type":"Bearer","client_id":"rp_service","sub":"u_...","scope":"openid email","exp":1797893121,"iat":1797288321}
```

- 未知/过期/吊销令牌返回 `{"active":false}`（HTTP 200）。
- API 令牌的内省结果额外包含 `username`，不返回 `client_id`。
- 公共客户端与匿名调用一律 401 `invalid_client`。

## 11. 管理与运维 CLI

```bash
authsvcd -config /etc/authsvc.json user disable  alice@example.com
authsvcd -config /etc/authsvc.json user enable   alice@example.com
authsvcd -config /etc/authsvc.json user revoke-sessions alice@example.com
authsvcd -config /etc/authsvc.json user promote  alice@example.com
authsvcd -config /etc/authsvc.json key list
authsvcd -config /etc/authsvc.json key rotate
authsvcd -config /etc/authsvc.json key retire <kid>
```

- 命令直接操作 SQLite，审计事件带 `request_id=cli`、`user_agent=authsvcd-cli`。
- 结构化日志写 stderr，stdout 只保留命令结果，便于管道处理。
- `user disable` 会同时吊销会话、刷新令牌与访问令牌；`promote` 授予管理员角色。
- `key retire` 拒绝退役最后一个未退役密钥。

## 12. 签名密钥轮换 runbook

1. `authsvcd key rotate`：生成新密钥并立即成为活跃密钥。
2. 运行中的服务在下次签发令牌或拉取 `/jwks.json` 时自动重新加载密钥（无需重启）；新 JWKS 同时包含新旧两把公钥。
3. 等待至少「access token 最长寿命 + 时钟偏移」（默认 1 小时）后，旧令牌自然过期。
4. `authsvcd key retire <old_kid>`：从 JWKS 移除旧公钥。此后再用旧密钥签发的 token 将无法验签。
5. 密钥材料加密依赖 `AUTHSVC_KEY_KEK`；轮换 KEK 前需先解密重包（P2 未提供自动命令，见设计文档风险 R6）。


## 13. 两步验证（TOTP，P3）

- 账号页 `/account/mfa`：开始绑定 → 显示 base32 密钥与 `otpauth://` URI → 输入 6 位验证码确认 → 一次性显示 10 枚恢复码。
- 启用后，密码登录会跳转 `/login/mfa`；输入 TOTP 或一枚恢复码完成登录。挑战 5 分钟有效，失败受 IP/账号限流。
- 同一时间步的验证码不能重放（服务端严格递增计数器）。
- 关闭需要当前密码；管理员/CLI 可用 `user reset-mfa <email>` 强制清除。
- Passkey 登录视为已具备双因子，不再要求 TOTP。

## 14. 可观测性与运维

- `/readyz`：DB 可用且存在签名密钥时返回 200，否则 503。
- `/metrics`：`auth_login_total{result}`、`auth_mfa_total{result}`、`auth_passkey_total{result}`、`rate_limit_total{scope}`、`oidc_token_total{grant,result}`、`http_5xx_total{path}`。
- 单实例 SLA、告警阈值、备份/恢复演练、密钥轮换与隐私说明见 `docs/operations.md`。
- 客户端接入（BFF/移动端/设备流/资源服务器校验）见 `docs/integration.md`。
