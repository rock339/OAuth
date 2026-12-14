# 运维手册（P3）

## 1. 部署形态与 SLA

P3 明确采用**单实例 + SQLite**：

| 项 | 承诺 |
| --- | --- |
| 实例数 | 1（不支持多副本共享 SQLite） |
| 可用性目标 | 月度 99.5%（计划内维护除外） |
| RPO | ≤ 24 小时（每日 `backup` 快照；可加密后异地保存） |
| RTO | ≤ 30 分钟（恢复 DB + KEK + 启动 + `verify`） |
| 维护窗口 | 提前通知；滚动重启会造成 ≤ 30 秒登录中断 |
| 故障降级 | authsvc 不可用时，已登录会话在业务侧仍可用（各项目本地会话缓存），新登录失败并显示“稍后重试”；不静默放行 |

**多实例前必须解决**：限流外置、SQLite 换 PostgreSQL、会话/令牌共享（见设计文档 R1/R2）。在此之前不要做水平扩容。

## 2. 指标与告警

`GET /metrics`（Prometheus 文本格式；`AUTHSVC_METRICS=false` 可关闭）。指标不含用户数据。

| 指标 | 建议告警 |
| --- | --- |
| `auth_login_total{result="invalid"}` | 5 分钟速率 > 50 或较基线翻 3 倍（撞库） |
| `auth_login_total{result="throttled"}` | 持续 > 0 十分钟（攻击或配置过严） |
| `auth_login_total{result="locked"}` | 突增（定向锁定 DoS） |
| `rate_limit_total{scope=...}` | 按来源 IP 聚合，识别扫描 |
| `auth_mfa_total{result="failure"}` | 单账号 5 分钟 > 5 次 |
| `auth_passkey_total{result="failure"}` | 突增（兼容性问题或攻击） |
| `oidc_token_total{result=...}` | `invalid_client` 突增（配置漂移） |
| `http_5xx_total` | 任意非零持续 5 分钟 |
| `/readyz` | 非 200 持续 1 分钟 |

日志：JSON 到 stderr；审计表保留 90 天（`AUTHSVC_AUDIT_RETENTION`，0 表示不自动清理）。审计包含邮箱/IP/UA，不含密码、Cookie、令牌。

## 3. 备份与恢复演练

```bash
# 备份（SQLite 一致性快照，目标文件必须不存在）
authsvcd -config /etc/authsvc.json backup /backup/authsvc-$(date +%F).db
# 备份文件与 KEK 分开保管：KEK 在环境变量/密钥管理系统，不能与备份同处
```

恢复步骤（每季度演练一次）：

1. 停止服务。
2. 还原 DB 文件到配置的 `database_path`（保留原文件以便回滚）。
3. 注入原 `AUTHSVC_KEY_KEK` 与 `AUTHSVC_SESSION_SECRET`。
4. 运行 `authsvcd -config /etc/authsvc.json verify`，应输出 `OK users=... signing_keys=... active_kid=...`。
5. 启动服务，检查 `/readyz`、`/jwks.json`、一次真实登录与一次 OIDC 授权。
6. 记录演练时间、RTO 实际值、异常项。

注意：

- 缺少 KEK 时 `verify` 会失败（签名私钥无法解密），这是预期保护。
- 会话/刷新令牌在备份时点之后签发的会失效；恢复后用户需重新登录。
- 备份含个人数据（邮箱/IP/UA），需加密存储并限制访问。

## 4. 签名密钥轮换

1. `authsvcd key rotate`（无需重启，JWKS 立即包含新旧两把）。
2. 等待 ≥ access token 寿命（默认 1h）+ 时钟偏移。
3. `authsvcd key retire <old_kid>`。
4. 验证：`key list` 中仅一把 `active`；`/jwks.json` 只剩新 kid。

## 5. 账号与 MFA 处置

| 场景 | 操作 |
| --- | --- |
| 用户丢失认证器 | `authsvcd user reset-mfa <email>`（清除 TOTP 与恢复码） |
| 怀疑账号泄露 | `authsvcd user revoke-sessions <email>`，必要时 `user disable` |
| 管理员离职 | `user disable` + `revoke-sessions`；管理员角色无法自助降级，需 DB/后续 CLI 处理 |
| 批量停用 | 逐个执行 CLI；审计事件 `admin.user.status` 带 `cli` 标识 |

## 6. 隐私与合规

- 数据清单：邮箱、口令哈希（Argon2id）、会话/令牌哈希、通行密钥公钥、TOTP 密钥、审计（邮箱/IP/UA/事件）。
- 最小化：不采集设备指纹、不接第三方分析、页面无外部资源。
- 保留期：审计 90 天；会话/令牌按各自 TTL 过期并清理；删除账号会级联删除凭据与会话，审计保留。
- 导出与删除请求：通过 `sqlite3` 只读查询与 `DELETE FROM users`（先停用并保留审计）。
- 传输：生产强制 HTTPS；Cookie `__Host-` 前缀 + `Secure`。

## 7. 变更检查表

- [ ] `go build ./...`、`go vet ./...`、`go test ./...`、`golangci-lint run` 通过
- [ ] schema 版本变更：确认迁移可回滚（保留旧 DB 快照）
- [ ] 新增配置项已写入 `config.example.json` 与部署清单
- [ ] 新端点已更新 `docs/api.md` 与发现文档
- [ ] 备份/恢复演练结果已记录
