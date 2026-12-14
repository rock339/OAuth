// Package cli implements the administrative commands of the authsvcd binary:
// account state changes, session revocation and signing-key lifecycle. The
// commands operate directly on the SQLite database and emit audit rows.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"authsvc/internal/config"
	"authsvc/internal/oidc"
	"authsvc/internal/store"
)

const usage = `用法：authsvcd [-config 文件] <命令>

  user disable <email>          停用账号并吊销全部会话/令牌
  user enable <email>           启用账号
  user revoke-sessions <email>  吊销该账号的全部会话与令牌
  user promote <email>          授予管理员角色
  key rotate                    生成新的签名密钥（新密钥立即成为活跃密钥）
  key list                      列出签名密钥（含已退役）
  key retire <kid>              退役指定密钥（至少保留一个活跃密钥）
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
	default:
		return fmt.Errorf("未知命令 %q\n%s", args[0], usage)
	}
}

func (r *Runner) runUser(ctx context.Context, args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("用法：authsvcd user <disable|enable|revoke-sessions|promote> <email>")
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
