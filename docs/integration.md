# 客户端接入指南（P3）

本文只描述 authsvc **已经提供**的服务端能力与接入步骤。五个业务仓库由各自负责人并行修改，本仓库不包含它们的代码变更。

## 1. 服务端能力一览

| 能力 | 端点 | 适用 |
| --- | --- | --- |
| OIDC 发现 | `GET /.well-known/openid-configuration` | 所有客户端启动时读取 |
| 授权码 + PKCE | `GET /authorize`、`POST /token` | Web（BFF）、Android、iOS |
| UserInfo | `GET /userinfo`（Bearer） | 所有客户端 |
| 刷新轮换 | `POST /token`（`refresh_token`） | 需要长期会话的客户端 |
| RP 登出 | `GET /logout?id_token_hint=...` | 所有客户端 |
| 设备授权 | `POST /device_authorization`、`GET /device`、`POST /token` | CLI、无浏览器设备 |
| 内省 | `POST /introspect` | 资源服务器校验令牌 |
| API 令牌 | 账号页 `/account/api-tokens` | 脚本、CI、CLI 长期凭据 |

### 1.1 Scope 与 Claims

| scope | 返回声明 |
| --- | --- |
| `openid` | `sub`（必需） |
| `profile` | `name`、`updated_at` |
| `email` | `email`、`email_verified` |
| `offline_access` | 额外签发 refresh token |

ID Token 固定包含：`iss`、`sub`、`aud`、`exp`、`iat`、`auth_time`、`jti`、`at_hash`，以及授权时的 `nonce`。

## 2. 注册客户端

### 2.1 CLI（推荐，便于脚本化）

```bash
authsvcd -config /etc/authsvc.json client create \
  -name duebook-web -type confidential \
  -redirect https://duebook.example.com/auth/callback \
  -logout https://duebook.example.com/ \
  -scopes openid,profile,email,offline_access
# 输出 client_id 与 client_secret，密钥只显示一次
```

移动端/SPA 使用 `-type public`，不需要密钥，但必须使用 PKCE。

### 2.2 管理后台

`/admin/clients/new`，回调地址必须**逐字精确匹配**，不支持通配符或子路径前缀。

## 3. Web 接入（BFF 模式，推荐）

浏览器不接触任何令牌，全部由业务后端持有：

1. 未登录时，后端生成 `state`、`nonce`、`code_verifier`，把 `state/verifier/nonce` 写入**服务端会话**（或加密 Cookie）。
2. 302 到 `/authorize?response_type=code&client_id=...&redirect_uri=...&scope=openid profile email&state=...&nonce=...&code_challenge=...&code_challenge_method=S256`。
3. 回调校验 `state` 后，后端用 `code + code_verifier`（Basic 客户端认证）调用 `/token`。
4. 校验 ID Token：签名（JWKS，按 `kid` 缓存）、`iss`、`aud`、`exp`、`nonce`（`at_hash` 可选）。
5. 业务后端建立自己的会话 Cookie（`HttpOnly`、`Secure`、`SameSite=Lax`），页面通过后端接口获取用户信息。
6. 登出：清除本地会话后 302 到 `/logout?id_token_hint=...&post_logout_redirect_uri=...&state=...`。

参考实现：`examples/rp-minimal/`（纯标准库，含 JWKS 验签）。

## 4. Android / iOS 接入

- 使用**系统浏览器**（Custom Tabs / ASWebAuthenticationSession），不要内嵌 WebView 收集密码。
- `client_id` 用 public 类型，强制 PKCE S256，`response_type=code`。
- 回调优先使用 HTTPS App Link / Universal Link，回退自定义 scheme；回调地址需在 authsvc 注册。
- 令牌存储：Android Keystore / iOS Keychain；禁止明文写入 SharedPreferences/UserDefaults。
- 刷新令牌每次使用都会轮换；收到 `invalid_grant` 时清空本地凭据并要求重新登录。
- 应用切后台不吊销会话；主动“退出登录”时调用 `/logout` 并清空本地令牌。

## 5. 设备/CLI 接入

```text
POST /device_authorization  → device_code, user_code, verification_uri
用户打开 verification_uri（或 verification_uri_complete）并确认
按 interval 轮询 POST /token（grant_type=urn:ietf:params:oauth:grant-type:device_code）
authorization_pending → 继续；slow_down → 增大间隔；access_denied/expired_token → 终止
```

令牌写入 `~/.config/<app>/`（0600）或系统密钥环；长期无人值守场景改用账号页签发的 API 令牌，并设置有效期与 scope。

## 6. 资源服务器校验

- 首选：内省 `POST /introspect`（以机密客户端身份 Basic 认证）。
- 或：校验 ID Token 的 RS256 签名与 `iss/aud/exp`；JWKS 缓存并支持 `kid` 轮换。
- 不要信任未经校验的 `email` 声明；`sub` 才是稳定用户标识，业务库保存 `sub` 而非邮箱。

## 7. 五个项目的接入顺序与要点（不改动各自仓库）

| 顺序 | 项目 | 客户端类型 | 建议 |
| --- | --- | --- | --- |
| 1 | todo | confidential（BFF） | 试点，验证登录/登出/刷新全链路 |
| 2 | duebook Web | confidential（BFF） | 需要 `offline_access` |
| 3 | duebook Android/iOS | public + PKCE | 三端同批切换，令牌入 Keychain/Keystore |
| 4 | rss-reader | confidential（BFF） | 分享链接保持“公开只读”，不接入 OIDC |
| 5 | sdwan 控制台 | confidential（BFF） | 设备令牌迁移另行排期（用 API 令牌/设备流） |
| 6 | autopeer | public | CLI 用设备流或 API 令牌 |

迁移检查表（每个项目）：

- [ ] authsvc 中已注册 client，回调地址精确匹配
- [ ] 使用 `state` + `nonce` + PKCE；校验 ID Token 的 iss/aud/exp/nonce
- [ ] 业务库保存 `sub`，并以邮箱做一次性映射
- [ ] 旧会话/旧 token 设定强制失效时间点
- [ ] 登出同时清理本地会话与 authsvc 会话
- [ ] 回滚开关：保留旧认证路径至观察期结束
- [ ] 观察 2 周：登录失败率、5xx、限流、锁定告警无异常

## 8. 常见错误

| 现象 | 原因 | 处理 |
| --- | --- | --- |
| `redirect_uri 未在客户端注册` | 回调与注册值不一致（含末尾斜杠） | 精确对齐，不支持通配 |
| `invalid_grant`（换码） | code 过期/已用、verifier 不匹配、redirect_uri 不一致 | 重新发起授权；检查 PKCE |
| `invalid_grant`（刷新） | 令牌被轮换/吊销、family 被重用检测吊销 | 清空本地凭据重新登录 |
| `invalid_scope` | 请求了客户端未注册的 scope | 在管理后台补充 scope |
| 验签失败 | JWKS 缓存过期或 `kid` 不匹配 | 按 `kid` 缓存，未知 kid 强制刷新 |
| 设备流 `slow_down` | 轮询快于 interval | 按返回的间隔退避 |
