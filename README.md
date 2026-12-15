# authsvc

> 自托管的单二进制统一登录服务（OIDC IdP），版本 **0.1.1**

authsvc 是一个用 Go 编写的轻量级身份提供者：单进程 + SQLite，无外部依赖（纯 Go SQLite 驱动，可 `CGO_ENABLED=0` 静态构建），提供 OIDC 授权、WebAuthn 通行密钥、TOTP 两步验证、设备授权、API 令牌、管理后台与运维 CLI。

## 特性

- **OIDC / OAuth 2.0**：授权码 + PKCE（S256）、RS256 ID Token、refresh token 轮换与重用检测、RP 发起登出、令牌内省（RFC 7662）。
- **WebAuthn 通行密钥**：注册、登录、重命名、删除；可作为无密码登录方式。
- **两步验证（TOTP）**：密钥绑定、一次性恢复码、验证码防重放；支持登录第二步验证。
- **账号生命周期**：注册、邮箱验证、找回/修改密码、自助停用、会话管理、API 令牌（`asv_` 前缀，仅存哈希）。
- **设备授权（RFC 8628）**：面向 CLI 与无浏览器设备。
- **管理后台**：用户/客户端/审计日志管理、管理员角色；配套 CLI 支持用户处置与签名密钥轮换。
- **安全基线**：Argon2id 密码哈希、CSRF 校验、按 IP/账号限流、账号锁定、安全响应头与严格 CSP、审计日志、登录态会话轮换、私钥 KEK 加密。
- **可观测性**：`/healthz`、`/readyz`、Prometheus `/metrics`（可选 Bearer 令牌保护）、JSON 结构化日志与定期过期数据清理。

## 快速开始

要求 Go **1.25+**。

```bash
# 构建
make build

# 开发模式启动（默认 127.0.0.1:8080，数据库 ./data/authsvc.db）
AUTHSVC_ENV=development ./bin/authsvcd

# 查看版本
./bin/authsvcd -version
# authsvcd 0.1.1

# 运行测试与静态检查
make test
make vet
```

启动后访问 <http://127.0.0.1:8080>：

- `/login`、`/register`：登录与注册
- `/account`：账号设置（密码、两步验证、通行密钥、会话、API 令牌）
- `/admin`：管理后台（需管理员角色）
- `/.well-known/openid-configuration`、`/jwks.json`：OIDC 发现与公钥

首次注册账号后，可将该账号提升为管理员：

```bash
AUTHSVC_DB=./data/authsvc.db ./bin/authsvcd user promote you@example.com
```

## 配置文件与环境变量

支持 JSON 配置文件（`-config` 或 `AUTHSVC_CONFIG_FILE`）与环境变量覆盖，完整示例见 [config.example.json](config.example.json)。

常用环境变量：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `AUTHSVC_ENV` | `development` | `production` 时强制严格安全校验 |
| `AUTHSVC_LISTEN` | `127.0.0.1:8080` | 监听地址 |
| `AUTHSVC_ISSUER` | `http://127.0.0.1:8080` | OIDC issuer，须与外部访问地址完全一致 |
| `AUTHSVC_DB` | `./data/authsvc.db` | SQLite 数据库路径 |
| `AUTHSVC_SESSION_SECRET` | 空 | CSRF/HMAC 密钥，≥32 字节（生产必填） |
| `AUTHSVC_KEY_KEK` | 空 | 签名私钥加密密钥，32 字节（生产必填） |
| `AUTHSVC_COOKIE_SECURE` | `false` | 生产必须为 `true` |
| `AUTHSVC_TRUST_PROXY` | `false` | 仅在被可信反向代理覆盖时启用 |
| `AUTHSVC_TOKEN_IP_LIMIT` | `60` | `/token`、`/introspect`、设备授权每窗口每 IP 配额 |
| `AUTHSVC_METRICS_TOKEN` | 空 | 设置后访问 `/metrics` 需 Bearer 令牌 |

> **生产部署**：必须设置 `AUTHSVC_ENV=production`、HTTPS issuer、`AUTHSVC_COOKIE_SECURE=true`、`AUTHSVC_SESSION_SECRET` 与 `AUTHSVC_KEY_KEK`，并在反向代理后仅由代理写入 `X-Forwarded-For`。

## 客户端接入

```bash
# 注册一个机密客户端（BFF / 服务端应用）
authsvcd -config /etc/authsvc.json client create \
  -name duebook-web -type confidential \
  -redirect https://duebook.example.com/auth/callback \
  -logout https://duebook.example.com/ \
  -scopes openid,profile,email,offline_access
```

- Web 推荐 **BFF 模式**：浏览器不接触令牌，由后端完成授权码 + PKCE 换码。
- 移动端 / SPA 使用 `public` 客户端，强制 PKCE S256。
- 资源服务器可调用 `/introspect` 校验令牌，或按 `kid` 缓存 JWKS 本地验签。
- 最小可运行示例见 [examples/rp-minimal](examples/rp-minimal/main.go)。

## 管理与运维 CLI

```bash
authsvcd -config /etc/authsvc.json user disable <email>
authsvcd -config /etc/authsvc.json user enable <email>
authsvcd -config /etc/authsvc.json user revoke-sessions <email>
authsvcd -config /etc/authsvc.json user reset-mfa <email>
authsvcd -config /etc/authsvc.json user promote <email>
authsvcd -config /etc/authsvc.json client create -name app -type confidential -redirect <url> -scopes openid
authsvcd -config /etc/authsvc.json key rotate
authsvcd -config /etc/authsvc.json key retire <kid>
authsvcd -config /etc/authsvc.json backup /backup/authsvc-$(date +%F).db
authsvcd -config /etc/authsvc.json verify
```

## 项目结构

```text
cmd/authsvcd/        服务入口、后台清理与版本信息
internal/auth/       密码哈希、令牌与通用认证工具
internal/cli/        管理 CLI
internal/config/     配置加载与校验
internal/mail/       邮件发送（开发模式写入结构化日志）
internal/oidc/       JWT 签发、JWKS 与密钥集
internal/ratelimit/  令牌桶限流
internal/server/     HTTP 路由、处理器、模板与静态资源
internal/store/      SQLite 数据访问与迁移
docs/                设计、API、接入、运维与验证文档
examples/rp-minimal/ 最小 RP 示例
```

## 文档

- [设计文档](docs/design.md)
- [API 与接入文档](docs/api.md)
- [客户端接入指南](docs/integration.md)
- [运维手册](docs/operations.md)
- [验证记录](docs/verification.md)

## 截图

![登录页](docs/screenshots/login-light.png)

## 许可

[GPL-3.0](LICENSE)
