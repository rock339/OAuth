// Package cli implements the administrative commands of the authsvcd binary:
// account state changes, session revocation and signing-key lifecycle. The
// commands operate directly on the SQLite database and emit audit rows.
package cli

import (
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"authsvc/internal/auth"
	"authsvc/internal/config"
	"authsvc/internal/oidc"
	"authsvc/internal/store"
)

const usage = `用法：authsvcd [-config 文件] <命令>

  user disable <email>          停用账号并吊销全部会话/令牌
  user enable <email>           启用账号
  user revoke-sessions <email>  吊销该账号的全部会话与令牌
  user promote <email>          授予管理员角色
  user reset-mfa <email>        重置该账号的两步验证（清除 TOTP 与恢复码）
  key rotate                    生成新的签名密钥（新密钥立即成为活跃密钥）
  key list                      列出签名密钥（含已退役）
  key retire <kid>              退役指定密钥（至少保留一个活跃密钥）
  client create -name N -type confidential -redirect URL [-logout URL] [-scopes a,b]
  client list
  client disable|enable <client_id>
  client rotate-secret <client_id>
  backup <file>                 生成一致性快照（文件必须不存在）
  verify                        检查数据库、迁移版本与签名密钥可用性
  audit purge [-days 90]        删除早于保留期的审计日志
`

// Runner holds the dependencies of the CLI.
type Runner struct {
	Store  *store.Store
	Config config.Config
	Logger *slog.Logger
	Out    io.Writer
	Now    func() time.Time
}

// Run dispatches a CLI invocation.
func Run(ctx context.Context, args []string, cfg config.Config, st *store.Store, logger *slog.Logger, out io.Writer) error {
	r := &Runner{Store: st, Config: cfg, Logger: logger, Out: out, Now: time.Now}
	return r.Run(ctx, args)
}

// Run executes one command.
func (r *Runner) Run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("缺少子命令")
	}
	if r.Out == nil {
		r.Out = io.Discard
	}
	if r.Now == nil {
		r.Now = time.Now
	}
	switch args[0] {
	case "help", "-h", "--help":
		_, _ = fmt.Fprint(r.Out, usage)
		return nil
	case "user":
		return r.runUser(ctx, args[1:])
	case "key":
		return r.runKey(ctx, args[1:])
	case "client":
		return r.runClient(ctx, args[1:])
	case "backup":
		return r.runBackup(ctx, args[1:])
	case "verify":
		return r.runVerify(ctx, args[1:])
	case "audit":
		return r.runAudit(ctx, args[1:])
	default:
		return fmt.Errorf("未知命令 %q\n%s", args[0], usage)
	}
}

func (r *Runner) runUser(ctx context.Context, args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("用法：authsvcd user <disable|enable|revoke-sessions|promote|reset-mfa> <email>")
	}
	action, email := args[0], strings.TrimSpace(args[1])
	user, err := r.Store.UserByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("账号不存在：%s", email)
		}
		return err
	}
	now := r.Now()

	switch action {
	case "disable":
		if err := r.Store.SetStatus(ctx, user.ID, store.UserStatusDisabled, now); err != nil {
			return err
		}
		r.revokeAll(ctx, user.ID, now)
		r.audit(ctx, store.EventAdminUserStatus, user, "cli disabled")
		_, _ = fmt.Fprintf(r.Out, "已停用 %s，并吊销其全部会话与令牌。\n", user.Email)
	case "enable":
		if err := r.Store.SetStatus(ctx, user.ID, store.UserStatusActive, now); err != nil {
			return err
		}
		r.audit(ctx, store.EventAdminUserStatus, user, "cli enabled")
		_, _ = fmt.Fprintf(r.Out, "已启用 %s。\n", user.Email)
	case "revoke-sessions":
		r.revokeAll(ctx, user.ID, now)
		r.audit(ctx, store.EventSessionRevoked, user, "cli revoke all")
		_, _ = fmt.Fprintf(r.Out, "已吊销 %s 的全部会话与令牌。\n", user.Email)
	case "promote":
		if err := r.Store.SetRole(ctx, user.ID, store.RoleAdmin, now); err != nil {
			return err
		}
		r.audit(ctx, store.EventAdminUserStatus, user, "cli promoted to admin")
		_, _ = fmt.Fprintf(r.Out, "已授予 %s 管理员角色。\n", user.Email)
	case "reset-mfa":
		if err := r.Store.DisableMFA(ctx, user.ID); err != nil {
			return err
		}
		r.audit(ctx, store.EventMFAReset, user, "cli reset mfa")
		_, _ = fmt.Fprintf(r.Out, "已重置 %s 的两步验证，下次登录只需密码。\n", user.Email)
	default:
		return fmt.Errorf("未知 user 子命令 %q", action)
	}
	return nil
}

func (r *Runner) revokeAll(ctx context.Context, userID string, now time.Time) {
	if _, err := r.Store.RevokeAllForUser(ctx, userID, now); err != nil {
		r.warn("revoke sessions", err)
	}
	if _, err := r.Store.RevokeRefreshTokensForUser(ctx, userID, now); err != nil {
		r.warn("revoke refresh tokens", err)
	}
	if _, err := r.Store.RevokeAccessTokensForUser(ctx, userID, now); err != nil {
		r.warn("revoke access tokens", err)
	}
}

func (r *Runner) runKey(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("用法：authsvcd key <rotate|list|retire>")
	}
	now := r.Now()
	switch args[0] {
	case "rotate":
		kid, err := oidc.Rotate(ctx, r.Store, r.Config.KeyEncryptionKey, now)
		if err != nil {
			return err
		}
		r.auditKey(ctx, store.EventKeyRotated, kid, "")
		_, _ = fmt.Fprintf(r.Out, "已生成新签名密钥：%s\n", kid)
		_, _ = fmt.Fprintf(r.Out, "旧密钥仍在 JWKS 中发布；请等待最长令牌寿命（建议 %s）后再执行 key retire。\n",
			r.Config.AccessTokenTTL.String())
		_, _ = fmt.Fprintln(r.Out, "运行中的服务会在下次签发令牌或拉取 JWKS 时自动加载新密钥，无需重启。")
		return nil
	case "list":
		keys, err := r.Store.ListAllSigningKeys(ctx)
		if err != nil {
			return err
		}
		if len(keys) == 0 {
			_, _ = fmt.Fprintln(r.Out, "还没有签名密钥（服务首次启动时会自动生成）。")
			return nil
		}
		active := ""
		for _, key := range keys {
			if key.RetiredAt == 0 {
				active = key.KID
				break
			}
		}
		for _, key := range keys {
			state := "published"
			if key.KID == active {
				state = "active"
			}
			if key.RetiredAt != 0 {
				state = "retired"
			}
			_, _ = fmt.Fprintf(r.Out, "%s\t%s\t%s\t%s\n", key.KID, key.Alg,
				time.Unix(key.CreatedAt, 0).UTC().Format(time.RFC3339), state)
		}
		return nil
	case "retire":
		if len(args) != 2 {
			return fmt.Errorf("用法：authsvcd key retire <kid>")
		}
		kid := args[1]
		keys, err := r.Store.ListAllSigningKeys(ctx)
		if err != nil {
			return err
		}
		published := 0
		for _, key := range keys {
			if key.RetiredAt == 0 {
				published++
			}
		}
		if published <= 1 {
			return errors.New("拒绝退役：至少需要保留一个未退役的签名密钥")
		}
		if err := oidc.Retire(ctx, r.Store, kid, now); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("密钥不存在或已退役：%s", kid)
			}
			return err
		}
		r.auditKey(ctx, store.EventKeyRetired, kid, "")
		_, _ = fmt.Fprintf(r.Out, "已退役密钥 %s；JWKS 中不再发布。\n", kid)
		return nil
	default:
		return fmt.Errorf("未知 key 子命令 %q", args[0])
	}
}

func (r *Runner) audit(ctx context.Context, event string, user store.User, detail string) {
	entry := store.AuditEvent{
		At:        r.Now(),
		Event:     event,
		Outcome:   store.OutcomeSuccess,
		UserID:    user.ID,
		Email:     user.Email,
		RequestID: "cli",
		UserAgent: "authsvcd-cli",
		Detail:    detail,
	}
	if err := r.Store.AppendAudit(ctx, entry); err != nil {
		r.warn("append audit", err)
	}
}

func (r *Runner) auditKey(ctx context.Context, event, kid, detail string) {
	entry := store.AuditEvent{
		At:        r.Now(),
		Event:     event,
		Outcome:   store.OutcomeSuccess,
		RequestID: "cli",
		UserAgent: "authsvcd-cli",
		Detail:    strings.TrimSpace(kid + " " + detail),
	}
	if err := r.Store.AppendAudit(ctx, entry); err != nil {
		r.warn("append audit", err)
	}
}

func (r *Runner) warn(msg string, err error) {
	if r.Logger != nil {
		r.Logger.Warn(msg, "error", err)
	}
}

func (r *Runner) runClient(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("用法：authsvcd client <create|list|disable|enable|rotate-secret>")
	}
	now := r.Now()
	switch args[0] {
	case "create":
		fs := flag.NewFlagSet("client create", flag.ContinueOnError)
		fs.SetOutput(r.Out)
		name := fs.String("name", "", "应用名称")
		typ := fs.String("type", store.ClientTypeConfidential, "confidential|public")
		redirect := fs.String("redirect", "", "回调地址，逗号分隔")
		logout := fs.String("logout", "", "登出后回调，逗号分隔")
		scopes := fs.String("scopes", "openid,profile,email", "允许的 scope，逗号分隔")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *name == "" {
			return errors.New("client create 需要 -name")
		}
		redirects := splitCSV(*redirect)
		if len(redirects) == 0 {
			return errors.New("client create 需要至少一个 -redirect")
		}
		if err := validateURIs(redirects); err != nil {
			return err
		}
		postLogout := splitCSV(*logout)
		if err := validateURIs(postLogout); err != nil {
			return errors.New("登出回调无效：" + err.Error())
		}
		if *typ != store.ClientTypeConfidential && *typ != store.ClientTypePublic {
			return errors.New("client type 只能是 confidential 或 public")
		}
		clientID, err := auth.NewToken(12)
		if err != nil {
			return err
		}
		client := store.Client{
			ClientID:               "rp_" + clientID,
			Name:                   *name,
			Type:                   *typ,
			RedirectURIs:           redirects,
			PostLogoutRedirectURIs: postLogout,
			AllowedScopes:          splitCSV(*scopes),
		}
		secret := ""
		if client.Type == store.ClientTypeConfidential {
			secret, err = auth.NewToken(auth.TokenBytes)
			if err != nil {
				return err
			}
			sum := sha256.Sum256([]byte(secret))
			client.SecretHash = sum[:]
		}
		if err := r.Store.CreateClient(ctx, client, now); err != nil {
			return err
		}
		r.auditKey(ctx, store.EventAdminClientNew, client.ClientID, "cli")
		_, _ = fmt.Fprintf(r.Out, "client_id: %s\n", client.ClientID)
		if secret != "" {
			_, _ = fmt.Fprintf(r.Out, "client_secret: %s\n", secret)
			_, _ = fmt.Fprintln(r.Out, "密钥只显示这一次，请立即保存。")
		}
		return nil
	case "list":
		clients, err := r.Store.ListClients(ctx)
		if err != nil {
			return err
		}
		for _, client := range clients {
			status := "enabled"
			if !client.Enabled() {
				status = "disabled"
			}
			_, _ = fmt.Fprintf(r.Out, "%s\t%s\t%s\t%s\tredirects=%d\n",
				client.ClientID, client.Name, client.Type, status, len(client.RedirectURIs))
		}
		return nil
	case "disable", "enable":
		if len(args) != 2 {
			return fmt.Errorf("用法：authsvcd client %s <client_id>", args[0])
		}
		disabled := args[0] == "disable"
		if err := r.Store.SetClientDisabled(ctx, args[1], disabled, now); err != nil {
			return err
		}
		r.auditKey(ctx, store.EventAdminClientStatus, args[1], fmt.Sprintf("disabled=%t cli", disabled))
		_, _ = fmt.Fprintf(r.Out, "已%s %s。\n", map[bool]string{true: "停用", false: "启用"}[disabled], args[1])
		return nil
	case "rotate-secret":
		if len(args) != 2 {
			return errors.New("用法：authsvcd client rotate-secret <client_id>")
		}
		client, err := r.Store.ClientByID(ctx, args[1])
		if err != nil {
			return err
		}
		if client.IsPublic() {
			return errors.New("公共客户端没有密钥")
		}
		secret, err := auth.NewToken(auth.TokenBytes)
		if err != nil {
			return err
		}
		sum := sha256.Sum256([]byte(secret))
		if err := r.Store.UpdateClientSecret(ctx, client.ClientID, sum[:]); err != nil {
			return err
		}
		r.auditKey(ctx, store.EventAdminClientSecret, client.ClientID, "cli")
		_, _ = fmt.Fprintf(r.Out, "client_id: %s\nclient_secret: %s\n", client.ClientID, secret)
		_, _ = fmt.Fprintln(r.Out, "密钥只显示这一次，请立即保存。")
		return nil
	default:
		return fmt.Errorf("未知 client 子命令 %q", args[0])
	}
}

func (r *Runner) runBackup(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("用法：authsvcd backup <file>")
	}
	dest := args[0]
	if err := r.Store.Backup(ctx, dest); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(r.Out, "备份完成：%s\n请与 KEK（AUTHSVC_KEY_KEK）分开保管。\n", dest)
	return nil
}

func (r *Runner) runVerify(ctx context.Context, args []string) error {
	if len(args) != 0 {
		return errors.New("用法：authsvcd verify")
	}
	if err := r.Store.Ping(ctx); err != nil {
		return fmt.Errorf("数据库不可用：%w", err)
	}
	users, err := r.Store.CountUsers(ctx)
	if err != nil {
		return err
	}
	clients, err := r.Store.CountClients(ctx)
	if err != nil {
		return err
	}
	keys, err := r.Store.ListAllSigningKeys(ctx)
	if err != nil {
		return err
	}
	active := ""
	for _, key := range keys {
		if key.RetiredAt == 0 {
			active = key.KID
			break
		}
	}
	if active == "" {
		return errors.New("没有可用的签名密钥")
	}
	// Ensure also proves the KEK can decrypt the stored private key.
	if _, err := oidc.Ensure(ctx, r.Store, r.Config.KeyEncryptionKey, r.Now()); err != nil {
		return fmt.Errorf("签名密钥不可用（KEK 是否正确？）：%w", err)
	}
	_, _ = fmt.Fprintf(r.Out, "OK users=%d clients=%d signing_keys=%d active_kid=%s\n",
		users, clients, len(keys), active)
	return nil
}

func (r *Runner) runAudit(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "purge" {
		return errors.New("用法：authsvcd audit purge [-days 90]")
	}
	fs := flag.NewFlagSet("audit purge", flag.ContinueOnError)
	fs.SetOutput(r.Out)
	days := fs.Int("days", 90, "保留天数")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *days <= 0 {
		return errors.New("保留天数必须大于 0")
	}
	cutoff := r.Now().Add(-time.Duration(*days) * 24 * time.Hour)
	removed, err := r.Store.DeleteAuditBefore(ctx, cutoff)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(r.Out, "已删除 %d 条早于 %s 的审计日志。\n", removed,
		cutoff.UTC().Format(time.RFC3339))
	return nil
}

func splitCSV(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' })
	out := make([]string, 0, len(fields))
	for _, field := range fields {
		if trimmed := strings.TrimSpace(field); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func validateURIs(uris []string) error {
	for _, raw := range uris {
		parsed, err := url.Parse(raw)
		if err != nil || !parsed.IsAbs() || parsed.Host == "" {
			return fmt.Errorf("不是绝对 URL：%s", raw)
		}
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			return fmt.Errorf("只支持 http/https：%s", raw)
		}
		if parsed.Fragment != "" || strings.Contains(raw, "*") {
			return fmt.Errorf("不允许片段或通配符：%s", raw)
		}
	}
	return nil
}
