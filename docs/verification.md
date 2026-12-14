# P0 验证记录

本文件只记录**实际执行过**的命令与结果；未能执行的项目单列在 §6，不做推测。

- 执行环境：Linux x86_64，Go 1.25.1（`GOTOOLCHAIN=local`），无 C 编译器
- 代码：`/workspace/authsvc`
- 时间：2026-12（容器内时钟 2026-12-15）

---

## 1. 构建

```console
$ GOTOOLCHAIN=local go version
go version go1.25.1 linux/amd64

$ GOTOOLCHAIN=local go build -trimpath -o bin/authsvcd ./cmd/authsvcd
$ du -h bin/authsvcd
18M     bin/authsvcd
```

- 纯 Go SQLite 驱动（`modernc.org/sqlite`），默认 `CGO_ENABLED=0` 可构建，无运行时外部依赖。
- 直接依赖仅 2 个：`golang.org/x/crypto`（Argon2id）、`modernc.org/sqlite`。

## 2. 静态检查

```console
$ GOTOOLCHAIN=local go vet ./...
（无输出）

$ golangci-lint run ./...
0 issues.
```

golangci-lint 版本为 v2，配置见 `.golangci.yml`：默认 linter 集 + `gosec`、`noctx`、`bodyclose`、`sqlclosecheck`、`misspell`、`unconvert`；formatter 为 `gofmt`、`goimports`。

为达到 0 issue，做了以下**显式**处理（均带理由，未整体关闭规则）：

| 位置 | 规则 | 理由 |
| --- | --- | --- |
| `cmd/authsvcd/main.go` 启动告警 | G706 | 告警文本是固定的常量字符串，不含用户输入 |
| `internal/auth/password.go` PHC 长度转换 | G115 | 长度来自受限的 base64 字段（上限 1024 B） |
| `internal/config/config.go` 读取配置文件 | G304 | 路径来自运维传入的 flag/环境变量，非请求输入 |
| `internal/server/security.go` 三处 Cookie | G124 | `Secure` 由配置控制（生产强制），`HttpOnly`/`SameSite` 恒定设置，属启发式误报 |
| `internal/server/handlers.go` 口令提示文案 | G101 | 界面文案，不是凭据 |
| `_test.go` 中的假口令与手工 Cookie | G101/G124 | 测试夹具（仅测试文件，配置为路径级排除） |

## 3. 测试

```console
$ GOTOOLCHAIN=local go test ./... -count=1
?   	authsvc/cmd/authsvcd	[no test files]
ok  	authsvc/internal/auth	0.083s
ok  	authsvc/internal/config	0.028s
ok  	authsvc/internal/oidc	0.093s
ok  	authsvc/internal/ratelimit	0.005s
ok  	authsvc/internal/server	0.630s
ok  	authsvc/internal/store	0.064s
```

- 顶层用例 **51** 个；含子测试共 **79** 个（`=== RUN` 计数）。
- httptest 级 API 测试覆盖：注册全链路、登录成功/失败/禁用/锁定、限流 429、CSRF 缺失/伪造/跨源、登出与吊销、会话滑动/绝对过期、会话轮换与旧令牌重放、发现文档、JWKS、安全响应头、Cookie 属性。

覆盖率：

| 包 | 覆盖率 |
| --- | --- |
| `internal/auth` | 87.0% |
| `internal/store` | 75.4% |
| `internal/server` | 74.1% |
| `internal/oidc` | 74.2% |
| `internal/ratelimit` | 73.3% |
| `internal/config` | 68.7% |
| `cmd/authsvcd` | 0.0%（仅装配与信号处理） |

Argon2id 成本实测（`go test ./internal/auth -bench . -benchtime=5x`，Xeon 8582C）：

```console
BenchmarkHashDefaultParams-4     5   91179039 ns/op   (~91 ms)
BenchmarkVerifyDefaultParams-4   5   83451118 ns/op   (~83 ms)
```

## 4. 手工冒烟（真实进程 + curl）

启动（数据库与日志放在 `/tmp`，不污染仓库；端口 18123，因为 18080/18081 是本环境的 HTTP 代理端口）：

```console
$ AUTHSVC_ENV=development \
  AUTHSVC_LISTEN=127.0.0.1:18123 \
  AUTHSVC_ISSUER=http://127.0.0.1:18123 \
  AUTHSVC_DB=/tmp/authsvc-smoke/authsvc.db \
  AUTHSVC_SESSION_SECRET=dev-only-session-secret-change-me \
  ./bin/authsvcd
```

启动日志（节选，`AUTHSVC_KEY_KEK` 未设置故有告警，属开发的预期行为）：

```json
{"level":"WARN","msg":"AUTHSVC_KEY_KEK not set: JWT signing keys are stored unencrypted in SQLite (development only)"}
{"level":"WARN","msg":"cookie_secure=false: session cookies would travel over plain HTTP (development only)"}
{"level":"INFO","msg":"authsvc listening","addr":"127.0.0.1:18123","issuer":"http://127.0.0.1:18123","signing_kid":"AcPF6OMJSHEz5pEn..."}
```

| 检查项 | 实际结果 |
| --- | --- |
| `GET /healthz` | `200`，`{"status":"ok"}`，`Cache-Control: no-store` |
| `GET /.well-known/openid-configuration` | `200`，`issuer`/`jwks_uri`/`code_challenge_methods_supported=["S256"]`；**不含** `authorization_endpoint`、`token_endpoint` |
| `GET /jwks.json` | `200`，`Content-Type: application/jwk-set+json`，1 个 RSA 公钥，`d` 未泄露 |
| `GET /login` | `200`，下发 `authsvc_csrf`（`HttpOnly; SameSite=Lax; Max-Age=43200`） |
| `POST /register` | `303 Location: /account`，下发会话 Cookie（`HttpOnly; SameSite=Lax; Path=/`）并轮换 CSRF Cookie |
| `GET /api/me`（带 Cookie） | `200`，返回 `user.email`、`session.id`、`session.absolute_expires_at` |
| `GET /account` | `200`，显示邮箱与登出按钮 |
| `POST /logout` | `303 Location: /login`，会话 Cookie 置空；随后 `/api/me` → `401` |
| 错误口令登录 | `401` + “邮箱或密码不正确。”（不区分账号是否存在） |
| 缺少 CSRF 的 POST | `403` |
| 数据库中的口令 | `$argon2id$v=19$m=65536,t=3,p=2$...` |
| 审计表 | `user.register|success`、`auth.logout|success`、`auth.login.failure|failure|wrong password (#1)` |

### 界面

登录页（浅色）与注册页（深色，`prefers-color-scheme: dark` 仅覆盖变量）：

- `docs/screenshots/login-light.png`
- `docs/screenshots/register-dark.png`

用 `/opt/google/chrome/chrome --headless=new --no-sandbox --disable-gpu --no-proxy-server` 截图生成。控件高度 44px、无渐变/玻璃/3D、无 JS，CSP 为 `default-src 'none'`。

## 5. 必填配置与生产约束（已由测试覆盖）

- 生产（`AUTHSVC_ENV=production`）缺少 `AUTHSVC_SESSION_SECRET`（≥32 B）、`AUTHSVC_KEY_KEK`（32 B）、`cookie_secure=true`、`https` issuer 时**启动失败**。
- 开发环境缺少上述项时使用进程内随机 secret 并打印告警（重启后会话失效，属预期）。
- `AUTHSVC_SESSION_SECRET` 与 `AUTHSVC_KEY_KEK` 可来自环境变量或 JSON 配置文件；环境变量优先。仓库内仅提供 `config.example.json`（空值），**不含任何真实密钥**。

## 6. 未验证项（环境限制，逐条标注）

| 项 | 状态 | 原因 |
| --- | --- | --- |
| `go test -race` | **未执行** | 本环境无 C 编译器（gcc/clang 均无），`-race` 需要 cgo。已在 Makefile 的 `test` 目标中包含 `-race`，需在带 gcc 的 CI 镜像执行 |
| iOS 客户端编译/联调 | **未执行** | 无 macOS/Xcode；本次交付也不含 iOS 代码，P1 接入时另立验证 |
| 真实邮件投递（验证/找回） | **未执行** | 无 SMTP/短信通道；该能力属 P2，本次未实现 |
| Playwright UI 自动化 | **未执行** | P0 页面无 JS、无前端构建链；改用 httptest 断言 HTML 内容 + 无头 Chrome 截图核对布局 |
| 多实例/HA、限流跨实例一致性 | **未验证** | P0 明确为单实例 + 进程内限流（见设计文档 R1/R2） |
| 浏览器兼容矩阵（Safari/Firefox） | **未执行** | 仅有 Chrome；CSS 只用到变量、flex、`prefers-color-scheme` 等广泛支持特性 |
| `govulncheck` | 未纳入 | 计划随 P1 加入 CI，本次未运行 |

## 7. 本地运行

```bash
cd authsvc
make build            # bin/authsvcd
./bin/authsvcd        # 使用默认配置：127.0.0.1:8080，./data/authsvc.db

# 或用配置文件 + 环境变量覆盖
cp config.example.json ./authsvc.json
AUTHSVC_CONFIG_FILE=./authsvc.json AUTHSVC_LISTEN=127.0.0.1:8080 ./bin/authsvcd
```

主要环境变量：

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `AUTHSVC_ENV` | `development` | `production` 触发严格校验 |
| `AUTHSVC_LISTEN` | `127.0.0.1:8080` | 监听地址 |
| `AUTHSVC_ISSUER` | `http://127.0.0.1:8080` | OIDC issuer，必须与实际访问地址完全一致 |
| `AUTHSVC_DB` | `./data/authsvc.db` | SQLite 路径 |
| `AUTHSVC_SESSION_SECRET` | 空 | CSRF/HMAC 密钥，≥32 B（生产必填） |
| `AUTHSVC_KEY_KEK` | 空 | 签名私钥包装密钥，32 B（生产必填） |
| `AUTHSVC_COOKIE_SECURE` | `false` | 生产必须为 `true` |
| `AUTHSVC_TRUST_PROXY` | `false` | 是否采信 `X-Forwarded-For` |
| `AUTHSVC_SESSION_IDLE` / `AUTHSVC_SESSION_ABSOLUTE` | `30m` / `12h` | 会话空闲/绝对有效期 |
| `AUTHSVC_LOGIN_IP_LIMIT` / `AUTHSVC_LOGIN_ACCOUNT_LIMIT` | `20` / `10` | 每窗口登录配额 |
| `AUTHSVC_REGISTER_IP_LIMIT` | `5` | 每窗口注册配额 |
| `AUTHSVC_RATE_LIMIT_WINDOW` | `15m` | 限流窗口 |
| `AUTHSVC_ACCOUNT_LOCK_THRESHOLD` / `AUTHSVC_ACCOUNT_LOCK_DURATION` | `10` / `15m` | 账号锁定 |
| `AUTHSVC_ARGON2_MEMORY` / `_TIME` / `_PARALLELISM` | `65536` / `3` / `2` | Argon2id 成本 |

## 8. 未提交

仓库未执行 `git init`/`commit`/`push`，未连接任何远端。

---

# P1 验证记录（OIDC / WebAuthn / 账户 / 管理后台）

- 代码：`/workspace/authsvc`
- 依赖新增：`github.com/go-webauthn/webauthn v0.14.0`（含 `fxamacker/cbor` 等传递依赖）
- Go：1.25.1（`GOTOOLCHAIN=local`）

## 1. 静态检查

```console
$ GOTOOLCHAIN=local go vet ./...
（无输出）

$ golangci-lint run ./...
0 issues.
```

P1 新增的显式豁免（均带理由）：

| 位置 | 规则 | 理由 |
| --- | --- | --- |
| `internal/server/handlers.go` 登录后跳转 | G710 | 目标经 `safeReturnTo` 限定为站内绝对路径 |
| `internal/server/oidc.go` 登出跳转 | G710 | 目标来自该客户端已注册的 `post_logout_redirect_uri` |
| `internal/store/audit.go` 事件名 | G101 | 审计事件名不是凭据 |
| `internal/server/errors.go` 错误码 | G101 | 错误码不是凭据 |
| `internal/server/passkey.go` 标志位/计数器转换 | G115 | 均为单字节/受存储约束的整数 |
| `examples/rp-minimal/main.go` Cookie | G124 | `Secure` 跟随回调协议，`HttpOnly`/`SameSite` 恒定 |
| 测试夹具 | G115 | 软 authenticator 的凭据 ID 固定 16 字节 |

## 2. 测试

```console
$ GOTOOLCHAIN=local go test ./... -count=1
ok  	authsvc/internal/auth
ok  	authsvc/internal/config
ok  	authsvc/internal/mail
ok  	authsvc/internal/oidc
ok  	authsvc/internal/ratelimit
ok  	authsvc/internal/server
ok  	authsvc/internal/store
```

- 顶层用例 **129** 个（含子测试 165 个）。
- 新增覆盖：OIDC 全流程（consent、code、token、userinfo、refresh、RP logout）、PKCE 负数（缺失/plain/错误 verifier/授权码重放/刷新重放）、客户端认证失败、公共客户端、WebAuthn 注册/登录/可发现凭据/篡改挑战/断言重放/删除重命名、邮箱验证、改密、找回、会话吊销、停用、管理员权限与用户/应用/审计管理、v1→v2 迁移。

覆盖率：

| 包 | 覆盖率 |
| --- | --- |
| `internal/auth` | 87.0% |
| `internal/config` | 77.6% |
| `internal/mail` | 100.0% |
| `internal/oidc` | 77.4% |
| `internal/ratelimit` | 73.3% |
| `internal/server` | 71.0% |
| `internal/store` | 74.1% |
| **后端跨包合计（`-coverpkg=./internal/...`）** | **73.7%** |

命令：

```bash
GOTOOLCHAIN=local go test ./... -count=1 -cover
GOTOOLCHAIN=local go test ./... -count=1 -coverpkg=./internal/... -coverprofile=cover.out
GOTOOLCHAIN=local go tool cover -func=cover.out | tail -1
```

## 3. 真实进程端到端（curl）

环境：`18124` 端口，SQLite 在 `/tmp/p1-smoke`，`AUTHSVC_ADMIN_EMAILS=smoke@example.com`。

| 步骤 | 实际结果 |
| --- | --- |
| 发现文档 | 返回 `authorization_endpoint` / `token_endpoint` / `userinfo_endpoint` / `end_session_endpoint` / `jwks_uri` |
| 注册 + 管理员引导 | 重启后日志 `admin bootstrap promoted account`，`users.role=admin`，旧会话仍有效（DB 会话 + 固定 secret） |
| 邮箱验证（LogSender） | 从日志取到 43 字符 token，`GET /verify-email` → 200，`email_verified_at` 已写入 |
| 管理后台创建客户端 | 200，页面一次性展示 43 字符 secret，`oidc_clients` 落库 |
| 授权请求 | consent 页 200；同意后 302 `...?code=...&state=state-smoke` |
| `/token` 换码 | 200，`Cache-Control: no-store`；ID Token `alg=RS256`、`kid` 与 JWKS 一致；claims 含 `iss/aud/sub/nonce/auth_time/email/email_verified/at_hash` |
| `/userinfo` | 200 返回 `sub/email/email_verified/name`；伪造 Bearer → 401 |
| 刷新轮换 | 200 返回新 refresh；重放旧令牌 → 400 `invalid_grant`；新令牌随后也 400（family 已吊销） |
| RP-Initiated Logout | 302 到已注册的 `post_logout_redirect_uri?state=bye`；随后 `/account` 303（会话已失效） |
| 审计 | `oidc.authorize`、`oidc.consent`、`oidc.token.issued`、`oidc.token.refreshed`、`oidc.token.reuse_detected`、`oidc.logout`、`admin.client.created`、`account.email.*` 均落库 |

界面（`/opt/google/chrome/chrome --headless=new --no-sandbox --disable-gpu --no-proxy-server` 截图）：`docs/screenshots/login-p1.png`（登录页新增通行密钥入口，控件 44px、无装饰）。

> 全仓库口径（含 `cmd/authsvcd` 与 `examples/rp-minimal`）为 67.4%：两者是装配与演示代码，不计入后端覆盖率。

## 4. P1 未验证项（环境限制）

| 项 | 状态 | 原因 |
| --- | --- | --- |
| `go test -race` | **未执行** | 无 C 编译器，`-race` 需要 cgo；Makefile 已保留 `-race` 目标，需在带 gcc 的 CI 运行 |
| 真实设备 WebAuthn（Touch ID/Windows Hello/安全密钥） | **未验证** | 无真机；以软 authenticator 测试替身覆盖协议层（P-256、CBOR、签名、计数器、挑战一次性） |
| 真实邮件投递 | **未验证** | 无 SMTP；默认 LogSender 已验证链接可消费，SMTP Sender 尚未实现 |
| Playwright 浏览器自动化 | **未执行** | 无前端构建链；页面用 httptest 断言 + headless Chrome 截图核对；WebAuthn 的 JS 交互未在真实浏览器执行 |
| 多实例/限流共享 | **未验证** | P1 仍为单实例 + 进程内限流（见设计文档 R1/R2） |
| 真实 iOS/Android 客户端 | **未验证** | 无 Xcode/真机；示例仅提供最小 Web RP |
| 大流量/压测 | **未验证** | 不在 P1 验收范围 |

## 5. 复跑方式

```bash
cd authsvc
make test          # -race，需要 cgo/gcc
go test ./... -count=1
go test ./... -coverpkg=./internal/... -coverprofile=cover.out
golangci-lint run ./...
go run ./cmd/authsvcd
# 管理后台需要先注册账号，再设置 AUTHSVC_ADMIN_EMAILS 并重启

# 最小 RP 示例
OIDC_ISSUER=http://127.0.0.1:8080 OIDC_CLIENT_ID=rp_demo \
OIDC_CLIENT_SECRET=... OIDC_REDIRECT_URI=http://127.0.0.1:9099/callback \
go run ./examples/rp-minimal
```

---

# P2 验证记录（设备授权 / API 令牌 / 密钥轮换 / CLI）

按用户要求，本次**不把时间花在环境不可用的验证上**；`-race`、真机 WebAuthn、真实 SMTP、Playwright 仅标注。

## 1. 静态检查与测试

```console
$ GOTOOLCHAIN=local go vet ./...
（无输出）

$ golangci-lint run ./...
0 issues.

$ GOTOOLCHAIN=local go test ./... -count=1
ok  authsvc/internal/auth
ok  authsvc/internal/cli
ok  authsvc/internal/config
ok  authsvc/internal/mail
ok  authsvc/internal/oidc
ok  authsvc/internal/ratelimit
ok  authsvc/internal/server
ok  authsvc/internal/store
```

- 顶层用例 **149** 个（含子测试 185 个）。
- 新增测试：设备流（pending / slow_down / 批准 / 拒绝 / 过期 / 一次性消费 / 客户端错误）、API 令牌（创建、使用、内省、吊销、过期、越权吊销）、密钥轮换与退役、CLI（用户/密钥命令、审计、错误路径）、sign_count 异常审计、存储层新表。

覆盖率：

| 包 | 覆盖率 |
| --- | --- |
| `internal/auth` | 87.0% |
| `internal/cli` | 75.7% |
| `internal/config` | 77.4% |
| `internal/mail` | 100.0% |
| `internal/oidc` | 72.0% |
| `internal/ratelimit` | 73.3% |
| `internal/server` | 71.6% |
| `internal/store` | 74.4% |
| **后端跨包合计（`-coverpkg=./internal/...`）** | **74.0%** |

## 2. 真实进程冒烟（curl + CLI）

环境：`18125` 端口，SQLite `/tmp/p2-smoke`。

| 步骤 | 实际结果 |
| --- | --- |
| 发现文档 | 含 `device_authorization_endpoint`、`introspection_endpoint`，`grant_types_supported` 含 device_code |
| 注册 + CLI 提权 | `authsvcd user promote` 成功，`users.role=admin`，`/admin` 200；CLI 输出与结构化日志分离（日志走 stderr） |
| 设备授权 | `POST /device_authorization` 返回 `user_code=4JHB-G9K6`、`interval=5`、`expires_in=600` |
| 轮询 | 首次 `authorization_pending`；立即再轮询 `slow_down` |
| 用户确认 | `/device?user_code=...` 显示应用名与 scope；确认后“设备授权成功” |
| 换取令牌 | 等待间隔后 200，返回 access/id/refresh；userinfo 200 |
| 重放 | 同一 `device_code` 再次换取 → 400 `invalid_grant` |
| API 令牌 | 页面创建 `asv_...`（47 字符，只显示一次），userinfo 200；内省 `active:true`；吊销后 userinfo 401、内省 `active:false` |
| 密钥轮换 | `key rotate` 后 JWKS 立即 1→2 把；`key retire` 后立即 2→1；`key list` 显示 active/published/retired |
| 审计 | `key.rotated`、`key.retired`、`device.approved`、`device.token.issued`、`api_token.created/revoked` 等均落库 |

## 3. 未验证项（按要求标注，不耗时不伪造）

| 项 | 状态 | 原因 |
| --- | --- | --- |
| `go test -race` | 未执行 | 环境无 C 编译器（cgo）；Makefile 保留 `-race` 目标 |
| 真机 WebAuthn | 未验证 | 无 Touch ID/Windows Hello/安全密钥设备；软 authenticator 覆盖协议层与异常计数 |
| 真实 SMTP | 未验证 | 无邮件通道；LogSender 已冒烟，接口可替换 |
| Playwright | 未执行 | 无前端构建链；WebAuthn 浏览器交互未自动化，仅做 HTTP 级验证 |
| 多实例/共享限流 | 未验证 | P2 仍为单实例定位 |
| iOS/Android 客户端 | 未验证 | 无 Xcode/真机 |

## 4. P2 与设计文档的差异（详见 design.md §16.3）

- 邮件验证令牌 TTL 由 24h 调整为 30m（按 P2 验收标准；可用 `AUTHSVC_VERIFY_TOKEN_TTL` 覆盖）。
- 签名密钥改为每次 JWKS/签发时从数据库重载，轮换与退役立即生效（不再依赖 30 秒缓存）。
- schema v3 新增 `device_codes`、`api_tokens` 两张表；v2 库打开时自动创建。

---

# P3 验证记录（MFA / 指标 / 备份恢复 / 接入能力）

## 1. 静态检查与测试

```console
$ go vet ./...
（无输出）
$ golangci-lint run ./...
0 issues.
$ go test ./...
ok  authsvc/internal/{auth,cli,config,mail,metrics,oidc,ratelimit,server,store,totp}
```

- 顶层用例 **168** 个（含子测试 204 个）。
- 新增覆盖：TOTP RFC 6238 向量与容差、MFA 绑定/确认/登录/恢复码一次性/重放拒绝/过期挑战/关闭需密码、CLI `reset-mfa`、CLI `client create/list/enable/disable/rotate-secret`、`backup`/`verify`、`audit purge`、指标导出与 `/readyz`、store 层 MFA/挑战/保留/备份。

覆盖率：

| 包 | 覆盖率 |
| --- | --- |
| `internal/auth` | 87.0% |
| `internal/cli` | 75.8% |
| `internal/config` | 76.4% |
| `internal/mail` | 100.0% |
| `internal/metrics` | 95.8% |
| `internal/oidc` | 72.0% |
| `internal/ratelimit` | 73.3% |
| `internal/server` | 71.3% |
| `internal/store` | 74.4% |
| `internal/totp` | 90.2% |
| **后端跨包合计（`-coverpkg=./internal/...`）** | **74.1%** |

## 2. 真实进程冒烟

环境：`18126`，SQLite `/tmp/p3-smoke`。

| 步骤 | 实际结果 |
| --- | --- |
| `/readyz` | 200，含 `signing_key` |
| MFA 绑定 | `/account/mfa` → begin → 显示 32 位 base32 密钥 → 用 RFC 算法生成 6 位码 → confirm 200，显示 10 枚恢复码（仅一次） |
| MFA 登录 | 密码登录 303 到 `/login/mfa`；正确验证码 303，`/api/me` 200 |
| 指标 | `auth_login_total{result="mfa_required"} 1`、`{result="success"} 1`、`auth_mfa_total{result="success"} 1` |
| 备份 | `backup /tmp/p3-smoke/backup.db` → 217 KB 快照 |
| 校验 | `verify` → `OK users=1 clients=0 signing_keys=1 active_kid=...` |
| 客户端开通 | `client create -type public` 输出 `client_id`；`client list` 显示 enabled |
| 审计清理 | `audit purge -days 90` 正常执行 |

## 3. 未验证项（按要求标注）

| 项 | 状态 | 原因 |
| --- | --- | --- |
| 五个项目实际切换 | **未执行** | 用户明确要求不动其它仓库（并行修改中）；仅交付服务端能力与 `docs/integration.md` |
| 2 周观察期 | 未执行 | 需真实迁移后由运维观察 |
| `-race` | 未执行 | 无 C 编译器（cgo） |
| 真机 WebAuthn | 未验证 | 无真机；软 authenticator 覆盖协议层 |
| 真实 SMTP | 未验证 | 无邮件通道 |
| Playwright | 未执行 | 无前端构建链 |
| 多实例/HA | 未验证 | P3 明确单实例 SLA，扩容前提写入运维手册 |
| 备份异地恢复 | 仅本机演练 | 未接对象存储/异地机房；步骤与 RPO/RTO 已文档化 |

## 4. 与设计文档的差异

- P3 验收包含“五个项目逐个切换”，本次按用户约束未触碰其它仓库；服务端已提供客户端注册 CLI、接入指南与迁移检查表，实际切换由各项目负责人执行。
- 新增 MFA 策略：Passkey 登录视为已满足双因子，不再叠加 TOTP（设计文档 P3 未细化，已写入 design.md §17.3）。
- 审计保留默认 90 天，启动时清理；可用 `AUTHSVC_AUDIT_RETENTION` 调整。
