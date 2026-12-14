# 统一登录服务 authsvc：方案与 P0 骨架

- 版本：P0（骨架）
- 适用：sdwan、autopeer、rss-reader、duebook、todo
- 技术基线：Go 1.25 + SQLite（纯 Go 驱动，无 CGO）+ 单二进制
- 配套：`docs/verification.md`（本次实测结果与限制说明）

---

## 0. 勘察结论与文档诚实性说明

本次任务的沙箱内**没有** sdwan、autopeer、rss-reader、duebook、todo 五个仓库的代码（`/workspace` 初始为空，团队仓库列表可见但环境内不可读）。因此：

- 本文第 12 节"五个项目的接入路径与迁移建议"给出的是**基于已知技术栈（Go + SQLite、Vue3 手写 CSS + `--ds-*`、原生 Android/iOS）的迁移方法论与逐项目假设**，每条假设都标注"待勘察"；
- 未对任何项目现有认证代码做结论性描述，也没有引用不存在的文件路径或行号；
- 第 7 节之前的设计（数据模型、协议、密码、令牌、审计、限流）不依赖对五仓库代码的读取，可直接评审。

需要补充仓库后才能定稿的内容，集中列在第 11.2 节"待勘察清单"。

---

## 1. 目标与边界

### 1.1 目标

1. **一套账号**：五个产品共用一套本地账号（邮箱 + 密码），并可逐步加入通行密钥（WebAuthn）。
2. **一套会话/令牌语义**：浏览器用服务端会话 Cookie，移动端与第三方用 OAuth2/OIDC 令牌；二者共用同一份账号与吊销状态。
3. **标准协议优先**：对 Web、Android、iOS 提供 OIDC 授权码 + PKCE；不自造"认证协议"。
4. **可自托管、零 SaaS**：单二进制 + SQLite，可离线部署在团队内网；不引入外部身份服务。
5. **安全默认**：Argon2id、令牌哈希存储、会话固定防护、CSRF、限流、审计、密钥不落明文（生产）。
6. **可接入**：Web 端提供可直接嵌入的登录页（遵循 `--ds-*` 规范），API 端提供稳定的会话校验接口。

### 1.2 非目标（P0 明确不做，且写清边界）

| 不做的事 | 原因 / 边界 |
| --- | --- |
| SAML 2.0 IdP/SP | 团队无企业 IdP 需求；如未来对接客户 IdP，另立项目，不在本服务内混合 |
| LDAP / Active Directory 同步 | 自托管小团队，本地账号足够；接入需单独设计连接器与密码回退策略 |
| SCIM 用户/组供给 | 无 HR 系统；用户生命周期由自助注册 + 管理 CLI（P2）覆盖 |
| OIDC implicit / hybrid 流 | 令牌暴露在 URL，OAuth 2.1 已移除；不实现 |
| OAuth2 password grant | 同上，且与"不要在自家前端收集密码"的方向冲突 |
| 动态客户端注册（RFC 7591） | 客户端由配置文件/管理 CLI 静态注册，避免开放注册带来的钓鱼客户端风险 |
| 多租户强隔离 | P0–P2 为"单租户 + 多客户端"；多租户见 §8.3 的演进方案，不承诺已实现 |
| 短信、邮件真实投递 | 环境无 SMTP/短信网关；P2 只实现接口层与开发用日志 transport，真实投递需运维提供通道后再验收 |
| 授权/角色模型（RBAC） | 认证与授权分离：本服务只证明"你是谁"，业务权限留在各项目 |
| 计费、用户资料编辑、头像 | 与登录无关 |

---

## 2. 方案总览

```
                     ┌──────────────────────────────┐
  Web (Vue3)  ──────▶│  authsvc                     │
  Android/iOS ──────▶│  ├─ /login /register (HTML)  │
  Go API ───────────▶│  ├─ /api/me (Cookie 会话)     │
                     │  ├─ /.well-known/openid-...  │──▶ SQLite (WAL)
                     │  ├─ /jwks.json               │
                     │  └─ (P1) /authorize /token   │
                     └──────────────────────────────┘
```

- **P0 已落地**：浏览器会话（注册/登录/登出/账号页）、`/healthz`、OIDC 发现文档、JWKS（真实 RSA 公钥，非假数据）、IP/账号双维度限流、审计。
- **P1**：授权码 + PKCE、ID Token、UserInfo、RP-Initiated Logout、刷新令牌轮换。发现文档届时才补 `authorization_endpoint` / `token_endpoint`，避免客户端拿到 404 端点（当前实现刻意不发布这两个字段）。
- **P2**：通行密钥、邮箱验证、找回/改密、设备授权（RFC 8628）、API 令牌、签名密钥轮换。
- **P3**：五个项目全量迁移、MFA、多实例、可观测性与备份演练。

### 2.1 为什么自研 OP，而不是 Keycloak / Ory Hydra / Zitadel

| 方案 | 优点 | 不选的理由 |
| --- | --- | --- |
| Keycloak | 功能全、生态成熟 | JVM + 外部 DB，运维面大；主题体系与团队 `--ds-*` 规范不契合；小团队维护成本高 |
| Ory Hydra | 协议实现严谨、可拆分 | 仅"协议层"，登录/注册/账号管理仍需自研；多组件部署，SQLite 不是一等公民 |
| Zitadel | 多租户完善 | 体量与部署复杂度超出五个内部工具的需求 |
| **自研（本方案）** | 单二进制、SQLite、页面可完全控、依赖少 | 协议正确性责任在己方：因此**只实现必要子集**，并用端到端测试逐条覆盖（P1 验收） |

自研的代价必须用测试偿还：P1 的验收标准里每条协议约束都有对应测试（§10）。

---

## 3. 威胁模型

### 3.1 资产

| 资产 | 位置 | 泄露/篡改后果 |
| --- | --- | --- |
| 用户口令 | 内存（请求期）、`users.password_hash`（Argon2id） | 撞库、账号接管 |
| 会话令牌 | 浏览器 Cookie；DB 仅存 SHA-256 | 会话劫持 |
| 刷新令牌（P1） | 移动端 Keychain/Keystore；DB 存哈希 | 长期接管 |
| 签名私钥 | `signing_keys.private_pem`（生产用 KEK 包装） | 伪造 ID Token，影响全部下游 |
| 审计日志 | `audit_log` | 追溯失效、隐私泄露 |
| 邮箱、IP、UA | `users` / `audit_log` | 个人数据泄露 |

### 3.2 攻击者能力假设

- 网络攻击者：可嗅探/篡改明文 HTTP（内网假设），可做中间人（P1 强制 HTTPS 时排除）。
- 恶意站点：可诱导已登录用户发起跨站请求（CSRF）、可尝试点击劫持。
- 持有泄露数据库副本：离线爆破口令/令牌。
- 内部越权：拿到只读 DB、拿到应用日志。
- 有限算力的在线爆破者：受 IP/账号限流约束。
- **不假设**：攻击者能读取进程内存、能改二进制、能拿到 KEK 与 DB 双份（此时视为完全失陷，见 §11 风险 R6）。

### 3.3 威胁与缓解（STRIDE 视角）

| # | 威胁 | 场景 | 缓解（P0 依据） | 残余风险 |
| --- | --- | --- | --- | --- |
| T1 | 口令离线爆破 | 拖库 | Argon2id m=64 MiB, t=3, p=2，16B 随机盐，32B 输出；本机实测 ~91 ms/次（`BenchmarkHashDefaultParams`），按 RFC 9106 §4 推荐档位 | 弱口令仍可被字典命中 → 口令策略 + 黑名单（有限） |
| T2 | 会话劫持 | XSS/嗅探/子域写 Cookie | Cookie `HttpOnly` + `SameSite=Lax`；生产 `Secure` + `__Host-` 前缀（禁止 Domain 覆盖）；CSP `default-src 'none'`（页面无 JS）；DB 只存令牌哈希 | 终端被控时无法防御 |
| T3 | CSRF | 跨站自动提交表单 | HMAC 签名的双提交令牌 + `Origin`/`Sec-Fetch-Site` 校验；`SameSite=Lax` 兜底 | 同站 XSS 可读表单令牌（但无 JS 注入点） |
| T4 | 会话固定 | 攻击者预置会话 ID | 登录时**新建**会话记录并吊销旧记录；令牌 256 bit 随机 | 无（有测试覆盖） |
| T5 | 用户枚举 | 登录错误差异/时序差异 | 统一错误文案；未知账号也执行一次 dummy Argon2id 校验；锁定/禁用账号返回同一文案 | 注册接口必然暴露邮箱占用（可用性权衡，见 R5） |
| T6 | 在线爆破 / 撞库 | 撞库字典 | 每 IP 20 次/15 min、每账号 10 次/15 min；累计 10 次失败后锁定 15 min（成功登录清零计数）；`Retry-After` | 分布式 IP 池可绕过 → P2 引入全局失败率告警 |
| T7 | 会话重放 | 窃取旧 Cookie | 服务端会话 + 即时吊销；登出吊销；登录轮换 | 吊销前的时间窗 |
| T8 | 开放重定向 / 授权码注入（P1） | 篡改 `redirect_uri` | 客户端白名单 + **精确字符串匹配**，不支持通配；`state` + `nonce` 必填；PKCE S256 | 客户端自身实现错误 |
| T9 | 点击劫持 | iframe 嵌套登录页 | `frame-ancestors 'none'` + `X-Frame-Options: DENY` | 无 |
| T10 | 密钥泄露 | DB 备份泄露 | 生产强制 `AUTHSVC_KEY_KEK`，私钥 AES-256-GCM 包装（AAD=kid）；KEK 与 DB 分离保管 | KEK 与 DB 同时泄露 |
| T11 | 日志注入 / 隐私 | 伪造 UA 写日志 | 结构化日志（JSON 转义）、字段截断、不记录令牌/口令/查询串 | IP/UA 仍属个人数据 → 保留期 90 天 |
| T12 | 资源耗尽 | 超长口令触发 Argon2 内存放大；表单轰炸 | 口令上限 128 字节；请求体上限 64 KiB；读写超时；单连接串行写 | 多实例下需网关限流 |
| T13 | 依赖供应链 | 恶意/漏洞依赖 | 仅 2 个直接依赖（`x/crypto`、`modernc.org/sqlite`），`go.sum` 锁定 | 需定期 `govulncheck`（P2 纳入 CI） |

### 3.4 信任边界

1. 浏览器 ↔ authsvc：Cookie 域、CSP、CSRF 边界。
2. authsvc ↔ 业务服务：P1 起为 OIDC 令牌；P0 阶段业务服务若直连 `/api/me`，必须服务端调用（不得由浏览器代传）。
3. authsvc ↔ SQLite 文件：文件系统权限 0750/0600，视为同机信任域。
4. 运维 ↔ 进程：环境变量/配置文件属密钥材料，不写入镜像层。

---

## 4. 账号与会话数据模型

### 4.1 实体关系

```
users 1 ─── n sessions
users 1 ─── n webauthn_credentials (P2)
signing_keys (全局)
audit_log (追加写，含 user_id 弱引用)
oidc_clients 1 ─── n auth_codes / refresh_tokens (P1)
```

### 4.2 P0 表结构（与 `internal/store/store.go` 中 schema 一致）

```sql
CREATE TABLE users (
    id                  TEXT PRIMARY KEY,           -- u_<22 chars base64url>
    email               TEXT NOT NULL,              -- 原始输入（展示用）
    email_normalized    TEXT NOT NULL UNIQUE,       -- 小写 + trim，登录唯一键
    display_name        TEXT NOT NULL DEFAULT '',
    password_hash       TEXT NOT NULL,              -- PHC: $argon2id$v=19$m=65536,t=3,p=2$salt$key
    status              TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
    email_verified_at   INTEGER,                    -- NULL = 未验证
    failed_login_count  INTEGER NOT NULL DEFAULT 0,
    locked_until        INTEGER NOT NULL DEFAULT 0, -- unix 秒，0 = 未锁
    password_changed_at INTEGER NOT NULL,
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL
);

CREATE TABLE sessions (
    id                  TEXT PRIMARY KEY,           -- s_...
    user_id             TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash          BLOB NOT NULL UNIQUE,       -- SHA-256(令牌)，不存明文
    created_at          INTEGER NOT NULL,
    last_seen_at        INTEGER NOT NULL,
    idle_expires_at     INTEGER NOT NULL,           -- 滑动窗口
    absolute_expires_at INTEGER NOT NULL,           -- 硬上限
    revoked_at          INTEGER NOT NULL DEFAULT 0,
    ip                  TEXT NOT NULL DEFAULT '',
    user_agent          TEXT NOT NULL DEFAULT ''
);

CREATE TABLE signing_keys (
    kid         TEXT PRIMARY KEY,                   -- RFC 7638 指纹
    alg         TEXT NOT NULL,                      -- RS256
    public_jwk  TEXT NOT NULL,
    private_pem TEXT NOT NULL,                      -- 生产为 v1:<AES-GCM>
    created_at  INTEGER NOT NULL,
    retired_at  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    at         INTEGER NOT NULL,
    event      TEXT NOT NULL,     -- user.register / auth.login.success / ...
    outcome    TEXT NOT NULL,     -- success / failure / denied
    user_id    TEXT NOT NULL DEFAULT '',
    email      TEXT NOT NULL DEFAULT '',
    ip         TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    request_id TEXT NOT NULL DEFAULT '',
    detail     TEXT NOT NULL DEFAULT ''
);
```

设计要点：

- **时间统一用 unix 秒整数**：比较、索引、跨语言都简单，避免字符串时区问题。
- **邮箱归一化只做小写 + trim**：不做 Gmail 去点、不折叠 `+tag`，因为那是特定服务商规则，会造成"用户以为能登录却登录不了"。
- **唯一约束在 `email_normalized`**：同时承担"注册防重"和"登录查找"。
- **会话只存哈希**：DB 泄露不能直接换成 Cookie。
- **审计表不设外键**：删用户不应删审计；`user_id` 作为弱引用保留追溯能力。

### 4.3 P1/P2 计划新增表（不在本次实现范围）

| 表 | 关键字段 | 说明 |
| --- | --- | --- |
| `oidc_clients` | `client_id`, `client_secret_hash`, `type(public/confidential)`, `redirect_uris`(JSON 数组), `post_logout_redirect_uris`, `allowed_scopes`, `tenant_id` | 静态注册；精确匹配 |
| `auth_codes` | `code_hash`, `client_id`, `user_id`, `redirect_uri`, `code_challenge`, `scope`, `nonce`, `expires_at`, `used_at` | 一次性，60 s，绑定 PKCE/challenge 与 redirect_uri |
| `refresh_tokens` | `token_hash`, `family_id`, `user_id`, `client_id`, `expires_at`, `rotated_at`, `revoked_at` | 轮换 + 重用检测（吊销整个 family） |
| `webauthn_credentials` | `credential_id`, `user_id`, `public_key`, `sign_count`, `aaguid`, `transports`, `backup_eligible`, `created_at`, `last_used_at` | 一个用户多枚通行密钥 |
| `email_tokens` | `token_hash`, `user_id`, `purpose(verify/reset)`, `expires_at`, `used_at` | 一次性，30 min |
| `device_codes` | `device_code_hash`, `user_code`, `client_id`, `status`, `expires_at` | RFC 8628，P2 |
| `api_tokens` | `token_hash`, `user_id`, `name`, `scopes`, `expires_at`, `last_used_at` | CLI/设备（autopeer 场景） |

### 4.4 会话状态机

```
      register/login
            │
            ▼
        ┌────────┐  每次请求(>=60s)刷新 idle_expires_at
        │ active │──────────────┐
        └────┬───┘              │
             │ idle 超时 / absolute 超时 / logout / 改密 / 管理员吊销
             ▼
        ┌─────────┐   定时清理（启动时）
        │ invalid │──────────────▶ 物理删除
        └─────────┘
```

P0 参数：idle 30 min（滑动）、absolute 12 h、Cookie `Max-Age` 与 absolute 对齐。浏览器端与服务端双重过期，服务端为准。

---

## 5. 协议选型

### 5.1 结论

| 场景 | 选定方案 |
| --- | --- |
| Web（Vue3） | OIDC 授权码 + PKCE，**BFF 模式**：Go 后端持有 code 交换与令牌，浏览器只拿 `HttpOnly` 会话 Cookie |
| Android / iOS | OIDC 授权码 + PKCE，系统浏览器（Custom Tabs / ASWebAuthenticationSession），回调走 loopback/自定义 scheme，刷新令牌轮换 |
| 服务间 / CLI / 设备 | P2：RFC 8628 设备授权，或 API 令牌（前缀标识 + 哈希存储 + scope） |
| P0 过渡 | 服务端 Cookie 会话 + `/api/me`，供已有 Web 快速接入 |

### 5.2 与"自研 token"的取舍

| 维度 | OIDC/OAuth2（授权码+PKCE） | 自研 JWT | 自研不透明 token |
| --- | --- | --- | --- |
| 三端一致性 | 三端都有成熟客户端库与系统浏览器支持 | 每端自己封装，行为易漂移 | 移动端需自建存储/刷新逻辑 |
| 令牌撤销 | 短期 access token + 可撤销 refresh token | 难即时撤销，需黑名单，等于又造一套状态 | 容易撤销（查库） |
| 移动端安全 | RFC 8252 明确"系统浏览器 + PKCE"，无需内嵌 WebView | 常见误用：WebView 内登录、密钥写死在 App | 同左 |
| 未来对接第三方/开源工具 | 直接可用 | 需要为每个消费方写适配 | 同左 |
| 实现成本 | 高（但要写一次性，测试可覆盖） | 低起步、高维护 | 中 |
| 攻击面 | redirect_uri、mix-up、code 注入 → 需严格校验 | 签名算法混淆、`alg=none`、受众校验遗漏 | 无解析类漏洞，但需自造轮换/scope |
| 结论 | **采用** | 不做长期方案 | 仅用于内部 API 令牌（P2） |

补充说明：

- **ID Token 只用于"登录事件"证明**，业务授权仍由各项目本地 ACL 决定；不把角色塞进 ID Token（避免陈旧权限）。
- **不引入 access token 的 JWT 自包含设计**：P1 的 access token 采用不透明串 + 服务端校验（`/userinfo` 或内省），换取即时吊销；如后续有性能诉求，再评估"短 TTL JWT + 内省兜底"。
- **明确不支持**：implicit、hybrid、password grant、动态注册、SAML、前端直连 token 端点（SPA 一律 BFF）。

### 5.3 发现文档策略（P0 已实现）

P0 的 `/.well-known/openid-configuration` 只发布**已实现**的元数据：

- `issuer`、`jwks_uri`
- `response_types_supported=["code"]`、`grant_types_supported=["authorization_code","refresh_token"]`
- `code_challenge_methods_supported=["S256"]`
- `id_token_signing_alg_values_supported=["RS256"]`
- `scopes_supported=["openid","profile","email"]`
- `token_endpoint_auth_methods_supported=["none","client_secret_basic","client_secret_post"]`

**刻意不发布** `authorization_endpoint` / `token_endpoint` / `userinfo_endpoint`：它们尚不存在，发布即等于给客户端一个 404。P1 补齐端点后一并加入（有测试断言 P0 不包含这些字段）。

JWKS 不是占位假数据：首次启动生成 RSA-2048，`kid` 取 RFC 7638 JWK 指纹，私钥按配置用 AES-256-GCM 包装。P0 尚无 ID Token 签发，因此该密钥"已发布未使用"，P1 直接复用，`kid` 不会变化。

---

## 6. 密码与通行密钥

### 6.1 口令存储

| 项 | 取值 | 依据 |
| --- | --- | --- |
| 算法 | Argon2id | RFC 9106；OWASP Password Storage Cheat Sheet 首选 |
| 内存 | 64 MiB (`m=65536`) | RFC 9106 §4 第二推荐档位（64 MiB / t=3） |
| 迭代 | 3 (`t=3`) | 同上 |
| 并行 | 2 (`p=2`) | 团队机器多为 2–4 vCPU；p 过大在低核机器上只增延迟 |
| 盐 | 16 B，每次随机 | 防彩虹表/同口令同哈希 |
| 输出 | 32 B | 与后续 HMAC/AES 复用无关，仅作校验 |
| 编码 | PHC 字符串 | 自带参数，支持平滑升级 |
| 实测 | ~91 ms/hash、~83 ms/verify（本机 Xeon 8582C） | `go test -bench` 输出见 verification.md |

- **校验用常量时间比较**（`crypto/subtle`）。
- **参数升级**：`Verify` 同时返回 `needsRehash`，登录成功后按当前配置重算哈希并写回。
- **未知账号**：执行一次 dummy 哈希校验，抹平时序差异。
- **口令策略**：≥10 字符（NIST SP 800-63B 记忆型秘密下限）、≤128 字节（限制 Argon2 单次成本）、拒绝团队自建的小型弱口令表、拒绝与邮箱/邮箱本地部分相同；**不做**大小写/数字/符号组合要求（降低熵、增加用户负担）。
- **传输**：口令只在 POST body，页面无 JS，`Cache-Control: no-store`；生产必须 HTTPS。

### 6.2 通行密钥（WebAuthn，P2 设计）

- 角色：作为**主认证因子**（passkey，可发现凭据）或**第二因子**，每个账号可注册多枚。
- 参数：`attestation=none`（不收集硬件指纹）、`residentKey=preferred`、`userVerification=preferred`、`challenge` 32 B 服务端存储 5 min 一次性。
- RP ID：authsvc 的注册域（如 `id.example.com`），**不设**为可注册公共后缀；`origin` 严格校验。
- 存储：`credential_id`、`public_key`(COSE)、`sign_count`、`aaguid`、`backup_eligible`；认证时 `sign_count` 非递增仅告警（现代多设备 passkey 会为 0）。
- 恢复：邮箱验证 + 已有会话/第二枚 passkey；**不提供**仅凭邮箱重置 passkey 的路径，避免邮箱被接管即账号被接管。
- 与口令并存：允许"仅 passkey"账号，但至少保留一种可恢复路径。

---

## 7. 令牌轮换与吊销

### 7.1 会话（P0，已实现）

| 机制 | 实现 |
| --- | --- |
| 令牌 | 32 B CSPRNG，base64url；Cookie 携带 |
| 存储 | `SHA-256(token)` 入 `sessions.token_hash` |
| 登录轮换 | 登录成功**新建**会话并吊销请求携带的旧会话（防固定） |
| 滑动续期 | `last_seen` 距今 ≥60 s 才写库，避免每请求写放大 |
| 吊销 | logout 即时置 `revoked_at`；改密（P2）吊销该用户全部会话 |
| 清理 | 启动时删除 `absolute_expires_at <= now` 的行 |
| Cookie | `HttpOnly`、`SameSite=Lax`、`Path=/`；生产 `Secure` + `__Host-` 前缀；无 `Domain` |

### 7.2 刷新令牌（P1 设计）

- 每个 refresh token 属于一个 `family_id`；每次使用即轮换，旧 token 立即失效。
- **重用检测**：已轮换的 token 再次出现 → 判定为泄露，吊销整个 family 并写审计 `auth.token.reuse_detected`。
- 绝对有效期 30 天，空闲 7 天；绑定 `client_id`，公共客户端必须 PKCE。
- 设备侧存储：Android Keystore / iOS Keychain；禁止明文 SharedPreferences/UserDefaults。

### 7.3 签名密钥（P1 轮换，P0 已具备结构）

- 新增密钥 → JWKS 同时发布新旧两把（重叠期 = access token 最大寿命 + 时钟偏移余量）→ 新签发用新 `kid` → 旧密钥 `retired_at` 置位并下线。
- KEK 轮换：解密旧私钥 → 用新 KEK 重包 → 写回；DB 中保留 `v1:` 前缀以便识别包装格式。
- 私钥丢失/KEK 丢失：只能生成新密钥，全部未过期 ID Token 作废（下游需容忍 `kid` 变更并重新拉 JWKS）。

---

## 8. 审计与限流

### 8.1 审计

已实现事件：

| 事件 | outcome | 触发点 |
| --- | --- | --- |
| `user.register` | success / denied | 注册成功；邮箱重复被拒 |
| `auth.login.success` | success | 登录成功 |
| `auth.login.failure` | failure | 未知账号、口令错误（`detail` 记第几次，不记口令） |
| `auth.login.blocked` | denied | 账号锁定、账号禁用 |
| `auth.login.throttled` | denied | 触发 IP/账号限流（`detail` 区分维度） |
| `auth.logout` | success | 登出 |

规则：

- **绝不写入**口令、Cookie、令牌、完整 User-Agent 之外的敏感头；`detail` 截断 512 B。
- 追加写，不提供修改/删除 API；P2 增加导出与哈希链以保证可验证的完整性。
- 建议保留 90 天（个人数据最小化），后续用定时任务归档。
- `request_id` 与访问日志、响应头 `X-Request-Id` 对齐，便于串联排障。

### 8.2 限流

| 维度 | 默认值 | 键 | 目的 |
| --- | --- | --- | --- |
| 登录 IP | 20 次 / 15 min | `ip:<addr>` | 抑制单点爆破 |
| 登录账号 | 10 次 / 15 min | `acct:<normalized email>` | 抑制分布式撞库单账号 |
| 注册 IP | 5 次 / 15 min | `ip:<addr>` | 抑制批量注册 |
| 账号锁定 | 累计 10 次失败（成功登录清零）→ 锁 15 min | DB 计数 | 与限流互补（跨实例也生效） |

- 算法：令牌桶，容量 = 配额，整窗匀速回填；被拒返回 `429` + `Retry-After`。
- 触发限流即写审计；成功登录后重置该账号的限流桶。
- 账号锁定的计数只在成功登录时清零：锁定到期后若继续输错会立即再次锁定（`failed_login_count` 不回退）。这是有意的保守策略，缺点是长期不打理的账号更容易被锁，见 R3。
- **代理场景**：仅当 `AUTHSVC_TRUST_PROXY=true` 时采信 `X-Forwarded-For` 最左值；否则用 `RemoteAddr`。生产环境启用时要求前置代理覆盖该头（配置已做告警）。
- **已知限制**：计数器在进程内存中（重启清零、多实例不共享），与 SQLite 单实例定位一致；多实例部署前必须外置（Redis 或网关限流），见 R2。

### 8.3 多租户

P0–P2 为"**单租户 + 多客户端**"：一套用户目录，多个 `client_id`，各自白名单与 scope。

若未来需要按团队隔离：

1. `users` 增加 `tenant_id`，唯一键改为 `(tenant_id, email_normalized)`；
2. `oidc_clients` 绑定 `tenant_id`，授权时强制 `client.tenant_id == user.tenant_id`；
3. 登录页按 client 显示租户名/品牌；
4. 迁移脚本为存量用户写入默认租户。

这是结构性变更，必须在 P1 数据模型冻结前决策；P0 的 schema 已用 `schema_meta.version` 预留升级位。

---

## 9. 多应用接入模型

### 9.1 客户端注册（P1）

```json
{
  "client_id": "duebook-web",
  "type": "confidential",
  "redirect_uris": ["https://duebook.example.com/auth/callback"],
  "post_logout_redirect_uris": ["https://duebook.example.com/"],
  "allowed_scopes": ["openid", "profile", "email"],
  "tenant_id": "default"
}
```

- `redirect_uri` **精确匹配**（协议 + 主机 + 端口 + 路径），不支持通配、不支持子路径前缀匹配。
- 公共客户端（移动端）不设 secret，强制 PKCE S256；机密客户端（BFF）用 `client_secret_basic`，secret 只存哈希。
- Web 端一律 BFF：浏览器 ↔ 业务后端用自身会话 Cookie，业务后端 ↔ authsvc 用授权码流程。**禁止**把 access/refresh token 放进 `localStorage`。
- 移动端：系统浏览器 + PKCE；回调使用 `https://` App Link / Universal Link 优先，回退自定义 scheme；不使用内嵌 WebView 收集口令。
- 服务端校验：`iss` 精确等于 issuer、`aud` 含自身 client_id、`exp/iat` 允许 ±60 s 偏移、`nonce` 与 `state` 一次性校验、JWKS 按 `kid` 缓存并支持轮换。

### 9.2 各项目需要的接入物

| 项目 | 接入方式 | 需要的改动 |
| --- | --- | --- |
| sdwan（Web 控制台） | BFF + OIDC | Go 后端增加 OIDC 客户端；前端改为"未登录跳转 authsvc" |
| sdwan（节点/设备） | API 令牌（P2） | 设备侧存储令牌；控制台可吊销 |
| autopeer（CLI 为主） | 设备授权（P2）或 API 令牌 | CLI 增加 `login` 子命令，令牌存 `~/.config`，0600 |
| rss-reader（Web） | BFF + OIDC | 同 sdwan 控制台 |
| duebook（Web + Android + iOS） | BFF + OIDC；移动端 PKCE | 三端各接一次，令牌存 Keystore/Keychain |
| todo（Web） | BFF + OIDC | 最简，可作为首个试点 |

> 表中"当前实现"一列故意留空：仓库不可读，任何描述都会是臆测。逐项目的现状勘察项见 §12.2。

---

## 10. 分阶段计划与验收标准

### P0（本次交付）—— 可运行骨架

交付：设计文档；Go + SQLite 单二进制；注册/登录（Argon2id）/登出/账号页；会话 Cookie；`/healthz`；`/.well-known/openid-configuration`；`/jwks.json`；基础限流；审计；最小登录页（`--ds-*`）；单元 + httptest 测试；`go vet` 与 `golangci-lint` 零 issue。

验收标准（全部可复核）：

1. `make build` 产出单二进制，运行不依赖任何外部服务；`CGO_ENABLED=0` 可构建。
2. `GET /healthz` → 200 且 `status=ok`；DB 不可用时 503。
3. `GET /.well-known/openid-configuration` → `issuer` 与配置完全一致，含 `jwks_uri`，且**不含**未实现的端点字段。
4. `GET /jwks.json` → `Content-Type: application/jwk-set+json`，1 个 RSA 公钥，含 `kid`，**不含** `d`。
5. 注册 → 303 到 `/account`，会话 Cookie 具备 `HttpOnly`/`SameSite=Lax`/`Path=/`；生产为 `__Host-` + `Secure`。
6. 登录成功 → 会话令牌与登录前不同，旧令牌重放返回 401（会话固定防护）。
7. 登出 → Cookie 清除、`/api/me` 401，审计写入 `auth.logout`。
8. 缺少/伪造 CSRF 令牌、跨源 POST → 403。
9. 超过限额 → 429 + `Retry-After`，并写 `auth.login.throttled`。
10. 口令库中为 `$argon2id$v=19$m=65536,t=3,p=2$...`，无明文。
11. `go test ./...` 全绿（51 个用例，含子测试 79 个）；`go vet ./...` 无输出；`golangci-lint run` 报 `0 issues`。
12. 无硬编码密钥；生产缺少 `AUTHSVC_SESSION_SECRET`/`AUTHSVC_KEY_KEK` 时启动失败。

### P1 —— OIDC 核心

交付：`/authorize`、`/token`、`/userinfo`、`/end_session`（RP-Initiated Logout）；客户端注册与白名单；授权码一次性 + PKCE S256 强制；ID Token（RS256）与刷新轮换 + 重用检测；同意页（最小化 scope）。

验收：

1. 授权码流程端到端测试通过：授权 → 换取 token → userinfo → 刷新（旧 refresh 失效）。
2. 篡改 `code_verifier`、重放 code、错误 `redirect_uri`、缺失 `state`/`nonce` 均被拒并审计。
3. code 未使用时 60 s 过期；使用后立即失效（并发两次仅一次成功）。
4. refresh 重用 → 整个 family 吊销，后续刷新 401。
5. `end_session` 后，浏览器会话与刷新令牌同时失效。
6. 发现文档与实现一致（有测试对比字段集）。

### P2 —— 通行密钥与账号生命周期

交付：WebAuthn 注册/认证、邮箱验证、找回/改密、设备授权（RFC 8628）、API 令牌、签名密钥轮换命令、管理 CLI（禁用账号、吊销会话）。

验收：

1. passkey 注册/认证在 Chrome + Android 真机/模拟器通过；sign_count 异常有审计。
2. 改密后该用户全部会话与刷新令牌失效。
3. 邮件令牌一次性、30 min 过期；**真实投递需运维提供 SMTP，验收时单独标注**。
4. 密钥轮换后旧 `kid` 仍在 JWKS 中，重叠期后可下线；用旧密钥签发的 token 在重叠期内仍可验签。
5. 设备授权流程完成一次 CLI 登录。

### P3 —— 迁移与生产化

交付：五个项目逐个切换；MFA（TOTP）；多实例或明确单实例 SLA；指标与告警（登录失败率、限流、锁定、5xx）；备份/恢复演练；合规与隐私评审。

验收：

1. 每个项目切换后 2 周无认证相关 P1 故障；旧认证路径下线且 token 全部失效。
2. 恢复演练：从备份恢复 DB + KEK 后，签发与验签正常。
3. 单实例故障时业务表现符合既定 SLA（明示降级行为）。

---

## 11. 主要风险

### 11.1 风险表

| # | 风险 | 影响 | 当前缓解 | 后续动作 |
| --- | --- | --- | --- | --- |
| R1 | SQLite 单写者 + 单实例 | 写入串行、无法横向扩展；故障即全站无法登录 | 单连接（`MaxOpenConns=1`）+ WAL + `busy_timeout`；登录路径写入很少 | P3 评估 PostgreSQL；或前置网关做可用性兜底 |
| R2 | 限流为进程内状态 | 重启清零、多实例失效 | 与账号级 DB 锁定互补 | 多实例前外置限流 |
| R3 | 账号锁定可被用于 DoS | 攻击者用受害者邮箱触发锁定 | 仅计口令失败、15 min 自动解锁、审计可告警 | 改为"IP 优先 + 指数退避"或增加通知 |
| R4 | 注册接口暴露邮箱占用 | 邮箱枚举 | 登录不暴露；注册限流 5/IP/15 min | 如不可接受，改"邮件确认后才提示"（需 SMTP） |
| R5 | 邮件/短信通道不可用 | 验证、找回无法真实验收 | P0 不实现；P2 接口层 + 日志 transport | 运维提供 SMTP 后再验收 |
| R6 | KEK 与 DB 同机备份 | 双泄露即私钥泄露 | 生产强制 KEK 包装；建议分离保管 | 密钥托管方案（离线/HSM）评审 |
| R7 | 未开 race 检测 | 并发缺陷可能漏检 | 本环境无 C 编译器（`-race` 需 cgo） | CI 使用带 gcc 的镜像跑 `-race` |
| R8 | 迁移期新旧认证并存 | 旧 token 未吊销 → 绕过新策略 | 迁移方案要求明确下线时间点 | 每项目迁移清单中列为必检项 |
| R9 | 时钟偏移 | 会话过期、Token `exp` 判断异常 | 依赖 NTP；P1 校验允许 ±60 s | 部署检查表加入 NTP |
| R10 | 自研 OP 的协议正确性 | 安全漏洞由己方承担 | 只做必要子集；P1 用端到端测试覆盖协议约束 | 引入第三方安全评审 |
| R11 | 登录页后续引入 JS | CSP 需放宽，XSS 面上升 | P0 零 JS，CSP `default-src 'none'` | 若引入 JS，重新评审 CSP 与依赖 |
| R12 | 依赖体积/供应链 | 二进制 18 MB，SQLite 驱动更新频繁 | 直接依赖仅 2 个，`go.sum` 锁定 | CI 加 `govulncheck` 与依赖升级节奏 |

### 11.2 待勘察清单（拿到五仓库后必须逐项确认）

对每个项目记录：

1. 当前认证方式：Cookie 会话 / 自签 JWT / 设备令牌 / 无认证；令牌签发与校验代码位置。
2. 用户表结构与主键（是否用自增 ID、是否与业务数据外键绑定）。
3. 口令哈希算法与参数（bcrypt/argon2/scrypt/明文），是否可直接迁移或需"登录时重算"。
4. 会话有效期、是否滑动、登出是否真正吊销。
5. 移动端令牌存储位置（Keystore/Keychain/SharedPreferences/UserDefaults）。
6. 回调地址与深链配置（Android Manifest / iOS URL Types）。
7. 现有用户量、活跃会话数、是否允许强制重新登录。
8. 前端是否有依赖 `--ds-*` 之外的样式变量。
9. 部署拓扑（反代、单机/多机、是否有内网域名与证书）。
10. 迁移窗口与回滚预案负责人。

建议勘察命令（在各仓库执行）：

```bash
rg -n "jwt|JWT|bcrypt|argon2|session|cookie|token" --glob '!vendor' --glob '!node_modules' | head -100
rg -n "CREATE TABLE|AutoMigrate|migrate" --glob '*.go' --glob '*.sql' | head -50
rg -n "SharedPreferences|Keychain|EncryptedSharedPreferences" -g '*.kt' -g '*.swift'
```

---

## 12. 五个项目的接入路径与迁移建议

> 前提：仓库暂不可读，以下为**迁移方法论 + 假设**。假设已标注，落地前按 §11.2 校正。

### 12.1 通用迁移六步（对每个项目相同）

1. **建客户端**：在 authsvc 注册 `client_id`（Web 用 confidential + BFF，移动端用 public + PKCE），配置精确回调。
2. **加旁路**：业务后端新增 OIDC 登录入口，旧登录入口保留，用配置开关控制；此时两套账号并存（**只读旧库，不双写**）。
3. **用户映射**：以邮箱为键关联旧用户；旧库新增 `auth_sub` 列保存 `sub`，避免每次按邮箱查（邮箱可变）。
4. **首次登录迁移**：用户首次通过 authsvc 登录后，把旧记录绑定到 `sub`；业务数据仍按旧主键引用，避免大规模改写外键。
5. **切流**：按项目灰度（内部账号 → 全量），旧会话到期后自然失效；为旧 token 设定**强制失效时间点**。
6. **下线旧逻辑**：删除旧登录路由与令牌校验代码，保留 DB 快照与回滚文档 2 周。

回滚：开关切回旧入口；authsvc 侧不受影响（客户注册可保留）；旧库 `auth_sub` 列可空，不阻塞回滚。

### 12.2 逐项目建议（含假设）

| 项目 | 假设的现状（待勘察） | 目标接入 | 迁移要点 | 主要风险 |
| --- | --- | --- | --- | --- |
| **sdwan** | Web 控制台有登录；节点/设备可能用设备令牌或预共享密钥（待确认） | 控制台：OIDC + BFF；设备：P2 API 令牌或设备授权 | 设备侧令牌与用户登录解耦，先迁控制台；设备令牌迁移单独排期，避免同批变更 | 设备令牌若与用户绑定，需设计"账号→设备"授权关系；误迁会导致节点失联 |
| **autopeer** | 可能以 CLI 为主 + 轻量 Web；当前或用静态 token/GitHub 账号（待确认） | CLI：设备授权（RFC 8628）或 API 令牌；Web：OIDC | CLI 增加 `login`/`logout`，令牌写 `~/.config/autopeer/`（0600）；Web 面板复用 OIDC | 自动化脚本使用长期 token → 需要可命名的 API 令牌与吊销 |
| **rss-reader** | Web 阅读器，可能有移动端（待确认） | Web：OIDC + BFF；移动端：PKCE | 订阅数据按 `sub` 归属；若存在分享链接，需区分"公开只读"与"登录态" | 阅读进度/收藏与旧 user_id 的映射 |
| **duebook** | Web + Android + iOS 三端（待确认） | 三端均 OIDC；Web BFF，移动 PKCE | 三端同批切换，避免同一用户在不同端看到不同账本归属；离线数据需在登录后重建归属 | 移动端令牌存储若为明文需同时修复；离线记账的账号切换冲突 |
| **todo** | 最简单的 Web 应用（待确认） | OIDC + BFF | 作为**首个试点**：验证登录页、会话、登出、审计全链路 | 用户量小，风险最低，适合先跑通 |

### 12.3 用户与口令迁移策略

| 旧口令存储 | 策略 |
| --- | --- |
| 已用 Argon2id/bcrypt/scrypt（可识别） | authsvc 内加"遗留校验器"：首次登录用旧哈希验证 → 立即用 Argon2id 重算并标记迁移完成；旧哈希列在迁移完成后清空 |
| 明文或不可逆错误实现 | 不支持自动迁移：管理员批量导入账号（`status=active`，`password_hash` 置随机不可用值），走"找回密码"设置新口令 |
| 第三方登录（若有） | 不接受"仅凭第三方邮箱相同"自动合并，需用户先登录一次完成绑定，防止账号接管 |

会话不可迁移：迁移必然导致一次重新登录，需在通知中说明。

---

## 13. P0 实现映射

| 能力 | 位置 |
| --- | --- |
| 入口、启动、优雅退出 | `cmd/authsvcd/main.go` |
| 配置（默认值 / JSON 文件 / 环境变量 / 生产校验） | `internal/config/config.go` |
| Argon2id、PHC 解析、参数升级、口令策略 | `internal/auth/password.go`、`internal/auth/policy.go` |
| 令牌生成与哈希 | `internal/auth/token.go` |
| SQLite schema / 用户 / 会话 / 审计 / 签名密钥 | `internal/store/*.go` |
| 发现文档、JWKS、健康检查、`/api/me` | `internal/server/handlers_meta.go` |
| 登录/注册/登出/账号页 | `internal/server/handlers.go` |
| CSRF、Cookie、会话装载、审计写入 | `internal/server/security.go` |
| 安全响应头、访问日志、请求体限制、IP 解析 | `internal/server/middleware.go` |
| 登录页/注册页/账号页/错误页 + `--ds-*` 样式 | `internal/server/templates/*.html`、`internal/server/static/app.css` |
| 限流 | `internal/ratelimit/limiter.go` |
| 测试 | 各包 `*_test.go`（51 个用例） |

运行与配置示例见 `docs/verification.md`，配置模板见 `config.example.json`。

---

## 14. 未决问题（需产品/运维确认）

1. 是否允许自助注册，还是仅管理员开号？（影响注册限流与邮箱验证优先级）
2. 是否强制 MFA？哪些项目需要？
3. 邮箱验证是否阻塞登录（未验证只能登录不能使用业务）？
4. 审计保留期与访问权限（谁能查、是否需要导出给合规）。
5. 生产域名、证书、反代拓扑；是否需要 `AUTHSVC_TRUST_PROXY`。
6. 是否现在就规划多租户（决定 P1 是否冻结 `tenant_id`）。
7. 用户量级与峰值登录 QPS（决定 SQLite 是否够用、是否需要提前上 PostgreSQL）。

---

## 15. P1 实现补充（本次交付）

### 15.1 状态

P1 范围（OIDC 核心、通行密钥、账户自助、管理后台、API 文档与示例）已实现，验收项见 `docs/verification.md`。

| 能力 | 实现位置 |
| --- | --- |
| 授权码 + PKCE + consent | `internal/server/oidc.go`、`templates/consent.html` |
| `/token`（code/refresh、客户端认证） | `internal/server/oidc.go` |
| ID Token 签名与校验 | `internal/oidc/jwt.go`、`internal/oidc/keys.go` |
| `/userinfo`、RP-Initiated Logout | `internal/server/oidc.go` |
| 客户端注册表 | `internal/store/clients.go`、`internal/server/admin.go` |
| 授权码/访问令牌/刷新令牌/consent | `internal/store/tokens.go` |
| 通行密钥（WebAuthn） | `internal/server/passkey.go`、`internal/server/static/auth.js` |
| 改密/找回/邮箱验证/会话/停用 | `internal/server/account.go` |
| 管理后台（用户/应用/审计） | `internal/server/admin.go`、`templates/admin_*.html` |
| 邮件 Sender 接口 | `internal/mail/mail.go` |
| 统一错误码 | `internal/server/errors.go`、`docs/api.md` |
| 最小 RP 示例 | `examples/rp-minimal/main.go` |

### 15.2 P1 关键技术决策

| 决策 | 取舍 |
| --- | --- |
| access token 用**不透明串**而非 JWT | 换取即时吊销；每次 `/userinfo` 查库，代价可接受。JWT 自包含方案需黑名单，等于反向引入状态 |
| refresh token 轮换 + family 重用检测 | 旧令牌重现即吊销整个 family（含最新后代）。测试覆盖“重放旧令牌后新令牌也失效” |
| 授权码**先焚烧再校验** | 攻击者无法用错误 verifier 反复试码；代价是用户重试需重新授权（已在文档与测试中说明） |
| 授权码 60 s、非对称签名 RS256 | 短生命周期降低重放窗口；RS256 兼容各端 OIDC 库 |
| consent 持久化到 `consents` | 同一用户+客户端+scope 不重复打扰；`prompt=consent` 可强制确认 |
| 公共客户端无 secret、强制 PKCE | 移动端/SPA 无法安全保存 secret；S256 必须显式声明 |
| `redirect_uri` 精确匹配 | 不支持通配/前缀，避免开放重定向与授权码窃取 |
| WebAuthn 使用 go-webauthn + attestation none | 不自研 CBOR/COSE 解析；不收集硬件指纹；挑战服务端存储、一次性 |
| 登录页/通行密钥页局部放开 `script-src 'self'` | WebAuthn 必须有 JS；其余页面维持 `default-src 'none'`，脚本为单一静态文件、无内联 |
| 邮箱默认 LogSender | 无 SMTP 环境；接口可替换。生产启用真实 Sender 前，日志会包含一次性链接（已在验收文档标注） |
| 管理员通过 `AUTHSVC_ADMIN_EMAILS` 启动时提升 | 无需首启口令；账号必须先注册。生产建议改为一次性管理 CLI（P2） |
| 管理后台仍是服务端渲染表单 | 无额外前端构建链，CSP 简单，审计与 CSRF 复用同一套机制 |

### 15.3 新增数据表

`oidc_clients`、`consents`、`auth_codes`、`access_tokens`、`refresh_tokens`、`webauthn_credentials`、`webauthn_challenges`、`email_tokens`，并在 `users` 上新增 `role`（默认 `user`）。schema 版本升至 v2，`Open` 时对 v1 库执行 `ALTER TABLE` 迁移（有测试覆盖）。

### 15.4 会话/令牌生命周期（P1 生效值）

| 对象 | 生命周期 | 撤销方式 |
| --- | --- | --- |
| 浏览器会话 | idle 30 min / absolute 12 h | 登出、改密、停用、管理员重置 |
| 授权码 | 60 s、一次性 | 使用即焚烧；过期清理 |
| access token | 1 h、不透明 | 改密/停用/重置时全量吊销 |
| refresh token | 30 天、轮换 | 重用检测吊销 family；改密/停用全量吊销 |
| ID Token | 1 h（`exp`） | 依赖短期有效 + JWKS 密钥轮换 |
| 邮箱令牌 | 验证 30 min / 重置 30 min、一次性（P2 按验收标准统一） | 新令牌签发时旧令牌作废 |

### 15.5 CSP 与前端

- 无 JS 页面：`default-src 'none'; style-src 'self'; ...`
- 登录页与通行密钥页：追加 `script-src 'self'`，脚本仅 `static/auth.js`，无内联、无第三方。
- 所有表单仍带 HMAC 签名 CSRF 令牌；fetch 调用使用 `X-CSRF-Token` 头，服务端同时校验 `Origin`/`Sec-Fetch-Site`。

### 15.6 与五个项目的接入建议（P1 更新）

P1 已具备真实可用的 OIDC 端点，建议按 §12.1 六步迁移，首个试点选 todo，再按 duebook → rss-reader → sdwan 控制台 → autopeer。每个项目在 authsvc 注册独立 client：

| 项目 | 客户端类型 | scope | 备注 |
| --- | --- | --- | --- |
| todo | confidential（BFF） | openid profile email | 试点，验证完整链路 |
| duebook Web | confidential（BFF） | openid profile email offline_access | 需要长期会话 |
| duebook Android/iOS | public + PKCE | openid profile email offline_access | 系统浏览器 + Keychain/Keystore |
| rss-reader | confidential（BFF） | openid profile email | 若存在分享链接，保持“公开只读”不走 OIDC |
| sdwan 控制台 | confidential（BFF） | openid profile email | 设备令牌迁移另行排期（P2 API 令牌） |
| autopeer | public（CLI，设备授权 P2） | openid email | 过渡期可用 P1 的授权码 + 手动粘贴，P2 提供设备授权 |

迁移时注意：旧会话不可迁移，需接受一次重新登录；旧系统令牌必须设定强制失效时间点；用户以邮箱映射，业务库保存 `sub` 而非邮箱。


---

## 16. P2 实现补充（设备授权、API 令牌、密钥轮换、管理 CLI）

### 16.1 范围与状态

| P2 验收项 | 状态 | 实现 |
| --- | --- | --- |
| WebAuthn 注册/认证 | P1 已交付，P2 补 sign_count 异常审计 | `passkey.go`、事件 `passkey.sign_count_anomaly` |
| 改密后全部会话与刷新令牌失效 | P1 已交付并测试 | `account.go` + `TestPasswordChangeRevokesOtherSessions` |
| 邮件令牌一次性、30 分钟过期 | 已统一为 30 min | `VerifyTokenTTL` 默认改为 30m（原 P1 为 24h，见 16.3） |
| 密钥轮换后旧 kid 仍发布，重叠期后可下线 | 已实现 | `key rotate` / `key retire`，JWKS 立即反映；`TestSigningKeyRotationKeepsOverlap` |
| 设备授权完成一次 CLI 登录 | 已实现 | `/device_authorization`、`/device`、`/device/decision`、device_code grant |

新增：API 令牌（`asv_` 前缀、哈希存储、scope、过期、吊销）、RFC 7662 内省、管理 CLI、JWKS 即时重载。

### 16.2 关键取舍

| 决策 | 理由 |
| --- | --- |
| 设备流用户码 8 位、去混淆字符集、服务端存去连字符形式 | 手工输入友好；DB 唯一约束 + 冲突重试保证不重复 |
| `slow_down` 将 interval +5s 并持久化 | 符合 RFC 8628；防止轮询放大 |
| 设备码一次性消费用事务内条件更新 | 并发轮询只会有一次换到令牌 |
| API 令牌不参与 OIDC，仅作为 Bearer 供 /userinfo 与 /introspect | 语义简单、可即时吊销；避免把长期令牌塞进 OIDC 流程 |
| 内省仅允许机密客户端 | 资源服务器需注册；公共客户端无法自证身份 |
| JWKS 每次请求都从 DB 重载密钥 | 轮换/退役立即可见，且保证“签发用的密钥一定在已发布集合中”；单机低频调用，开销可忽略 |
| 密钥退役只做显式命令，不自动按时间 | 避免误退役仍在有效期内的 token；运维按 runbook 控制 |
| CLI 直接操作 SQLite，不依赖 HTTP | 断网/服务异常时仍可处置账号与密钥；审计带 cli 标识 |
| 邮件验证 TTL 由 24h 改为 30m | 设计文档 P2 验收明确“邮件令牌 30 min 过期”；按用户要求以文档为准，取舍见 16.3 |

### 16.3 与现状冲突的处理

1. **邮件令牌 TTL**：P1 的实现与设计文档 §15.4 为验证 24 h、重置 30 min；P2 验收标准要求“邮件令牌一次性、30 min 过期”。本次按 P2 验收执行：两者默认均为 30 min，`docs/api.md` 同步。副作用是验证邮件时效变短，可通过 `AUTHSVC_VERIFY_TOKEN_TTL` 调回。
2. **密钥缓存策略**：P1 设计曾描述“运行中 30 秒内加载新密钥”。P2 改为每次 JWKS/签发都重载，以消除“签发密钥不在已发布 JWKS”的窗口；CLI 输出与文档已同步，不再依赖 30 秒缓存。
3. **新增表**：schema 升至 v3（`device_codes`、`api_tokens`）。v2 数据库打开时自动建表并记录版本，无需手工迁移；旧二进制会拒绝打开 v3 数据库。

### 16.4 运维注意

- 设备码默认 10 分钟、轮询间隔 5 秒，可用 `AUTHSVC_DEVICE_CODE_TTL` / `AUTHSVC_DEVICE_POLL_INTERVAL` 调整。
- API 令牌上限 365 天，建议按用途命名并在用完后吊销。
- 密钥轮换顺序必须是：`rotate` → 等待 ≥ access token 寿命 → `retire`。反过来会导致旧 token 立即失效。
- 本环境无法验证：真机 WebAuthn、真实 SMTP、`-race`、Playwright；见 `docs/verification.md`。


---

## 17. P3 实现补充（MFA、指标、备份/恢复、接入能力）

### 17.1 验收对照

| P3 验收项 | 本次交付 | 说明 |
| --- | --- | --- |
| 五个项目逐个切换、旧路径下线 | **未执行（按用户约束）** | 五个仓库正在并行修改，本任务不触碰；改由 `docs/integration.md` 提供服务端能力与逐项目接入清单 |
| 2 周无认证故障 | 无法在本环境验证 | 提供指标/告警建议与迁移检查表，观察期由运维执行 |
| 恢复演练（DB + KEK） | 已实现并通过冒烟 | `authsvcd backup`（VACUUM INTO）+ `verify`（校验 KEK 可解密、签名可用）；`docs/operations.md` §3 给出步骤与 RPO/RTO |
| 单实例故障 SLA | 已明确 | `docs/operations.md` §1：单实例、99.5%、RPO 24h、RTO 30min、降级行为 |
| MFA（TOTP） | 已实现 | 绑定/确认/关闭、恢复码、登录二次验证、CLI 重置、重放防护（严格递增 step） |
| 指标与告警 | 已实现 | `/metrics` Prometheus 文本；登录/限流/锁定/MFA/通行密钥/令牌/5xx 计数；`/readyz` |
| 合规与隐私评审 | 已文档化 | `docs/operations.md` §6 数据清单、保留期、最小化与删除流程 |

### 17.2 关键实现

- **TOTP**（`internal/totp`）：RFC 6238 / HMAC-SHA1 / 30s / 6 位，±1 步容差；`AcceptMFAStep` 保证同一时间步不可重放；恢复码 10 枚、SHA-256 存储、一次性。
- **登录流程**：密码校验通过后若已启用 MFA，签发 5 分钟挑战（DB + HttpOnly Cookie），跳 `/login/mfa`；TOTP 或恢复码成功后调用统一的 `completeLogin`（会话轮换、审计、指标）。Passkey 登录本身即双因子，不再叠加 TOTP（文档化）。
- **指标**：进程内计数器，无外部依赖；标签集合有限，避免高基数；`/metrics` 不含用户数据。
- **备份**：SQLite `VACUUM INTO` 生成一致性快照；`verify` 通过 `oidc.Ensure` 验证 KEK 能解密私钥。
- **客户端接入**：新增 CLI `client create/list/disable/enable/rotate-secret`，让接入方无需人工建库记录即可开通 OIDC 客户端。
- **审计保留**：启动时按 `AUTHSVC_AUDIT_RETENTION`（默认 90 天）清理，另有 `audit purge` 命令。
- **Schema v4**：`mfa_totp`、`mfa_recovery_codes`、`mfa_challenges`；打开 v3 库时自动建表并记录版本。

### 17.3 取舍与限制

| 项 | 取舍 |
| --- | --- |
| 单实例 | 不为 P3 引入 PostgreSQL/Redis；SLA 与扩容前提写入运维手册，避免“看似可扩容” |
| MFA 对 Passkey | Passkey 视为已满足双因子，避免重复验证；若合规要求“所有登录都必须 TOTP”，需在 P4 明确 |
| MFA 密钥存储 | 复用 DB 文件权限；生产应确保 `AUTHSVC_KEY_KEK` 与 DB 分离（与签名私钥同一保护级别，P4 可做字段级加密） |
| 指标 | 仅进程内、无 5xx 历史；重启清零。多实例前必须外置 |
| 备份 | 不含自动定时任务；由部署层 cron 调用 `backup`，避免服务内再引入调度器 |
| 五项目迁移 | 明确不在本仓库执行；仅提供服务端能力、示例与检查表 |
