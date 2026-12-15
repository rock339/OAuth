package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"authsvc/internal/auth"
	"authsvc/internal/mail"
	"authsvc/internal/store"
)

type accountView struct {
	Sessions      int
	Passkeys      int
	RefreshTokens int
	APITokens     int
}

type sessionRow struct {
	ID        string
	Created   string
	LastSeen  string
	IP        string
	UserAgent string
	Current   bool
	Active    bool
}

type passkeyRow struct {
	ID       string
	Name     string
	Created  string
	LastUsed string
}

func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request) {
	state, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	ctx := r.Context()

	counts, err := s.st.AccountCounts(ctx, state.User.ID, s.now())
	if err != nil {
		s.log.Error("load account counts", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}

	d := s.baseData(r, "账号")
	d.Data = accountView{
		Sessions:      counts.Sessions,
		Passkeys:      counts.Passkeys,
		RefreshTokens: counts.RefreshTokens,
		APITokens:     counts.APITokens,
	}
	s.render(w, r, http.StatusOK, "account", d)
}

func (s *Server) handlePasswordPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireUser(w, r); !ok {
		return
	}
	s.render(w, r, http.StatusOK, "account_password", s.baseData(r, "修改密码"))
}

func (s *Server) handlePasswordSubmit(w http.ResponseWriter, r *http.Request) {
	state, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderChangePassword(w, r, http.StatusBadRequest, msgInvalidInput)
		return
	}
	if !s.verifyCSRF(r) {
		s.renderChangePassword(w, r, http.StatusForbidden, msgCSRF)
		return
	}
	current := r.PostFormValue("current_password")
	next := r.PostFormValue("new_password")
	confirm := r.PostFormValue("new_password_confirm")

	if msg := passwordMessage(auth.ValidatePassword(next, state.User.Email)); msg != "" {
		s.renderChangePassword(w, r, http.StatusBadRequest, msg)
		return
	}
	if next != confirm {
		s.renderChangePassword(w, r, http.StatusBadRequest, msgMismatch)
		return
	}
	okPassword, _, err := auth.Verify(current, state.User.PasswordHash, s.argon)
	if err != nil || !okPassword {
		s.audit(r, store.AuditEvent{Event: store.EventPasswordChange, Outcome: store.OutcomeDenied,
			UserID: state.User.ID, Email: state.User.Email, Detail: "wrong current password"})
		s.renderChangePassword(w, r, http.StatusUnauthorized, "当前密码不正确。")
		return
	}
	if current == next {
		s.renderChangePassword(w, r, http.StatusBadRequest, "新密码不能与当前密码相同。")
		return
	}

	hash, err := auth.Hash(next, s.argon)
	if err != nil {
		s.log.Error("hash new password", "error", err)
		s.renderChangePassword(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	now := s.now()
	if err := s.st.UpdatePasswordHash(r.Context(), state.User.ID, hash, now); err != nil {
		s.log.Error("update password", "error", err)
		s.renderChangePassword(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	// Changing the password invalidates every other session and token, then
	// issues a fresh session so this browser stays signed in.
	s.revokeEverything(r.Context(), state.User.ID, now)
	refreshed, err := s.st.UserByID(r.Context(), state.User.ID)
	if err != nil {
		refreshed = state.User
	}
	if err := s.establishSession(w, r, refreshed); err != nil {
		s.log.Error("establish session after password change", "error", err)
	}
	s.audit(r, store.AuditEvent{Event: store.EventPasswordChange, Outcome: store.OutcomeSuccess,
		UserID: state.User.ID, Email: state.User.Email})
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

func (s *Server) renderChangePassword(w http.ResponseWriter, r *http.Request, status int, msg string) {
	d := s.baseData(r, "修改密码")
	d.Error = msg
	s.render(w, r, status, "account_password", d)
}

func (s *Server) handleSessionsPage(w http.ResponseWriter, r *http.Request) {
	state, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	sessions, err := s.st.ListSessionsForUser(r.Context(), state.User.ID)
	if err != nil {
		s.log.Error("list sessions", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	now := s.now()
	rows := make([]sessionRow, 0, len(sessions))
	for _, sess := range sessions {
		rows = append(rows, sessionRow{
			ID:        shortSessionID(sess.ID),
			Created:   formatUnixLocal(sess.CreatedAt),
			LastSeen:  formatUnixLocal(sess.LastSeenAt),
			IP:        sess.IP,
			UserAgent: truncate(sess.UserAgent, 80),
			Current:   sess.ID == state.Session.ID,
			Active:    !sess.Expired(now),
		})
	}
	d := s.baseData(r, "登录会话")
	d.Data = struct{ Sessions []sessionRow }{Sessions: rows}
	s.render(w, r, http.StatusOK, "account_sessions", d)
}

// ownSession loads a session by its short id and verifies ownership.
func (s *Server) ownSession(r *http.Request, userID, shortID string) (store.Session, error) {
	sessions, err := s.st.ListSessionsForUser(r.Context(), userID)
	if err != nil {
		return store.Session{}, err
	}
	for _, sess := range sessions {
		if shortSessionID(sess.ID) == shortID {
			return sess, nil
		}
	}
	return store.Session{}, store.ErrNotFound
}

func (s *Server) handleSessionRevoke(w http.ResponseWriter, r *http.Request) {
	state, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, msgInvalidInput)
		return
	}
	if !s.verifyCSRF(r) {
		s.renderError(w, r, http.StatusForbidden, msgCSRF)
		return
	}
	target, err := s.ownSession(r, state.User.ID, r.PostFormValue("session_id"))
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "会话不存在。")
		return
	}
	if err := s.st.RevokeSession(r.Context(), target.ID, s.now()); err != nil {
		s.log.Warn("revoke session", "error", err)
	}
	s.audit(r, store.AuditEvent{Event: store.EventSessionRevoked, Outcome: store.OutcomeSuccess,
		UserID: state.User.ID, Email: state.User.Email, Detail: "self-service"})
	if target.ID == state.Session.ID {
		s.clearSessionCookie(w)
		s.rotateCSRF(w)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/account/sessions", http.StatusSeeOther)
}

func (s *Server) handleSessionRevokeOthers(w http.ResponseWriter, r *http.Request) {
	state, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, msgInvalidInput)
		return
	}
	if !s.verifyCSRF(r) {
		s.renderError(w, r, http.StatusForbidden, msgCSRF)
		return
	}
	now := s.now()
	sessions, err := s.st.ListSessionsForUser(r.Context(), state.User.ID)
	if err != nil {
		s.log.Error("list sessions", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	for _, sess := range sessions {
		if sess.ID == state.Session.ID || sess.Expired(now) {
			continue
		}
		if err := s.st.RevokeSession(r.Context(), sess.ID, now); err != nil {
			s.log.Warn("revoke other session", "error", err)
		}
	}
	s.audit(r, store.AuditEvent{Event: store.EventSessionRevoked, Outcome: store.OutcomeSuccess,
		UserID: state.User.ID, Email: state.User.Email, Detail: "all other sessions"})
	http.Redirect(w, r, "/account/sessions", http.StatusSeeOther)
}

func (s *Server) handleDeactivate(w http.ResponseWriter, r *http.Request) {
	state, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, msgInvalidInput)
		return
	}
	if !s.verifyCSRF(r) {
		s.renderError(w, r, http.StatusForbidden, msgCSRF)
		return
	}
	password := r.PostFormValue("password")
	if okPassword, _, err := auth.Verify(password, state.User.PasswordHash, s.argon); err != nil || !okPassword {
		s.renderMessage(w, r, http.StatusUnauthorized, "停用账号", "", "密码不正确，账号未停用。")
		return
	}
	now := s.now()
	if err := s.st.SetStatus(r.Context(), state.User.ID, store.UserStatusDisabled, now); err != nil {
		s.log.Error("deactivate account", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	s.revokeEverything(r.Context(), state.User.ID, now)
	s.audit(r, store.AuditEvent{Event: store.EventDeactivated, Outcome: store.OutcomeSuccess,
		UserID: state.User.ID, Email: state.User.Email})
	s.clearSessionCookie(w)
	s.rotateCSRF(w)
	s.renderMessage(w, r, http.StatusOK, "账号已停用", "账号已停用，所有会话已退出。如需恢复请联系管理员。", "")
}

func (s *Server) revokeEverything(ctx context.Context, userID string, now time.Time) {
	if _, err := s.st.RevokeAllForUser(ctx, userID, now); err != nil {
		s.log.Error("revoke sessions", "error", err)
	}
	if _, err := s.st.RevokeRefreshTokensForUser(ctx, userID, now); err != nil {
		s.log.Error("revoke refresh tokens", "error", err)
	}
	if _, err := s.st.RevokeAccessTokensForUser(ctx, userID, now); err != nil {
		s.log.Error("revoke access tokens", "error", err)
	}
	if _, err := s.st.RevokeAPITokensForUser(ctx, userID, now); err != nil {
		s.log.Error("revoke api tokens", "error", err)
	}
}

// ----- email verification -----

func (s *Server) newEmailToken(ctx context.Context, user store.User, purpose string, ttl time.Duration) (string, error) {
	raw, err := auth.NewToken(auth.TokenBytes)
	if err != nil {
		return "", err
	}
	now := s.now()
	token := store.EmailToken{
		TokenHash: auth.HashToken(raw),
		UserID:    user.ID,
		Purpose:   purpose,
		CreatedAt: now.Unix(),
		ExpiresAt: now.Add(ttl).Unix(),
	}
	if err := s.st.CreateEmailToken(ctx, token, now); err != nil {
		return "", err
	}
	return raw, nil
}

func (s *Server) sendVerificationEmail(r *http.Request, user store.User) {
	if user.EmailVerified() {
		return
	}
	raw, err := s.newEmailToken(r.Context(), user, store.EmailPurposeVerify, s.cfg.VerifyTokenTTL)
	if err != nil {
		s.log.Error("create verification token", "error", err)
		return
	}
	link := s.cfg.Issuer + "/verify-email?token=" + url.QueryEscape(raw)
	msg := mail.Message{
		To:      user.Email,
		Subject: "验证你的 authsvc 邮箱",
		Text: "请在浏览器打开以下链接完成邮箱验证（" + s.cfg.VerifyTokenTTL.String() + "内有效）：\n\n" +
			link + "\n\n如果这不是你的操作，请忽略本邮件。",
	}
	if err := s.mail.Send(r.Context(), msg); err != nil {
		s.log.Error("send verification email", "error", err)
		return
	}
	s.audit(r, store.AuditEvent{Event: store.EventEmailSent, Outcome: store.OutcomeSuccess,
		UserID: user.ID, Email: user.Email, Detail: "verify link"})
}

func (s *Server) handleVerifyEmailResend(w http.ResponseWriter, r *http.Request) {
	state, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, msgInvalidInput)
		return
	}
	if !s.verifyCSRF(r) {
		s.renderError(w, r, http.StatusForbidden, msgCSRF)
		return
	}
	if state.User.EmailVerified() {
		s.renderMessage(w, r, http.StatusOK, "邮箱已验证", "该邮箱已经验证，无需重复操作。", "")
		return
	}
	if allowed, wait := s.loginEmail.Allow("verify:" + state.User.ID); !allowed {
		s.metrics.Inc("rate_limit_total", "scope", "verify_email")
		s.tooManyRequests(w, r, wait, msgLoginThrottled)
		return
	}
	s.sendVerificationEmail(r, state.User)
	s.renderMessage(w, r, http.StatusOK, "验证邮件已发送", "请查收验证邮件；若未收到，请确认邮箱地址是否正确。", "")
}

func (s *Server) handleVerifyEmail(w http.ResponseWriter, r *http.Request) {
	raw := r.URL.Query().Get("token")
	if raw == "" {
		s.renderMessage(w, r, http.StatusBadRequest, "验证链接无效", "", "缺少验证令牌。")
		return
	}
	token, err := s.st.ConsumeEmailToken(r.Context(), auth.HashToken(raw), store.EmailPurposeVerify, s.now())
	if err != nil {
		s.audit(r, store.AuditEvent{Event: store.EventEmailVerified, Outcome: store.OutcomeFailure,
			Detail: "invalid or reused verification token"})
		s.renderMessage(w, r, http.StatusBadRequest, "验证链接无效",
			"", "链接无效、已被使用或已过期。请登录后重新发送验证邮件。")
		return
	}
	if err := s.st.MarkEmailVerified(r.Context(), token.UserID, s.now()); err != nil {
		s.log.Error("mark email verified", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	user, err := s.st.UserByID(r.Context(), token.UserID)
	if err != nil {
		s.log.Warn("load user after email verified", "error", err, "user_id", token.UserID)
		user = store.User{ID: token.UserID}
	}
	s.audit(r, store.AuditEvent{Event: store.EventEmailVerified, Outcome: store.OutcomeSuccess,
		UserID: token.UserID, Email: user.Email})
	s.renderMessage(w, r, http.StatusOK, "邮箱已验证", "邮箱验证成功，可以继续使用团队账号。", "")
}

// ----- password reset -----

func (s *Server) handleForgotPage(w http.ResponseWriter, r *http.Request) {
	d := s.baseData(r, "找回密码")
	s.render(w, r, http.StatusOK, "forgot", d)
}

func (s *Server) handleForgotSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.renderForgot(w, r, http.StatusBadRequest, msgInvalidInput)
		return
	}
	if !s.verifyCSRF(r) {
		s.renderForgot(w, r, http.StatusForbidden, msgCSRF)
		return
	}
	if ok, wait := s.registerIP.Allow("reset:" + s.clientIP(r)); !ok {
		s.metrics.Inc("rate_limit_total", "scope", "reset")
		s.tooManyRequests(w, r, wait, "请求过于频繁，请稍后再试。")
		return
	}
	email := strings.TrimSpace(r.PostFormValue("email"))
	// Always show the same outcome: the endpoint must not reveal whether an
	// address is registered.
	user, err := s.st.UserByEmail(r.Context(), email)
	if err == nil && user.Status == store.UserStatusActive {
		raw, tokenErr := s.newEmailToken(r.Context(), user, store.EmailPurposeReset, s.cfg.ResetTokenTTL)
		if tokenErr != nil {
			s.log.Error("create reset token", "error", tokenErr)
		} else {
			link := s.cfg.Issuer + "/reset-password?token=" + url.QueryEscape(raw)
			msg := mail.Message{
				To:      user.Email,
				Subject: "重置你的 authsvc 密码",
				Text: "请在浏览器打开以下链接设置新密码（" + s.cfg.ResetTokenTTL.String() + "内有效）：\n\n" +
					link + "\n\n如果这不是你的操作，请忽略本邮件；你的密码不会被修改。",
			}
			if sendErr := s.mail.Send(r.Context(), msg); sendErr != nil {
				s.log.Error("send reset email", "error", sendErr)
			} else {
				s.audit(r, store.AuditEvent{Event: store.EventResetRequested, Outcome: store.OutcomeSuccess,
					UserID: user.ID, Email: user.Email, Detail: "reset link"})
			}
		}
	}
	s.renderMessage(w, r, http.StatusOK, "邮件已发送",
		"如果该邮箱已注册，我们已发送重置链接，请在有效期内完成操作。", "")
}

func (s *Server) renderForgot(w http.ResponseWriter, r *http.Request, status int, msg string) {
	d := s.baseData(r, "找回密码")
	d.Error = msg
	s.render(w, r, status, "forgot", d)
}

func (s *Server) handleResetPage(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	d := s.baseData(r, "重置密码")
	d.Data = struct{ Token string }{Token: token}
	if token == "" {
		d.Error = "缺少重置令牌，请重新发起找回流程。"
	}
	s.render(w, r, http.StatusOK, "reset", d)
}

func (s *Server) handleResetSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.renderReset(w, r, http.StatusBadRequest, msgInvalidInput, "")
		return
	}
	tokenRaw := r.PostFormValue("token")
	if !s.verifyCSRF(r) {
		s.renderReset(w, r, http.StatusForbidden, msgCSRF, tokenRaw)
		return
	}
	password := r.PostFormValue("password")
	confirm := r.PostFormValue("password_confirm")
	if password != confirm {
		s.renderReset(w, r, http.StatusBadRequest, msgMismatch, tokenRaw)
		return
	}
	now := s.now()
	tokenHash := auth.HashToken(tokenRaw)
	tokenUserID, err := s.st.ValidEmailTokenUser(r.Context(), tokenHash, store.EmailPurposeReset, now)
	if err != nil {
		if errors.Is(err, store.ErrAlreadyUsed) {
			s.audit(r, store.AuditEvent{Event: store.EventPasswordReset, Outcome: store.OutcomeDenied,
				Detail: "reused reset token"})
		}
		s.renderReset(w, r, http.StatusBadRequest, "重置链接无效、已被使用或已过期。", "")
		return
	}
	user, err := s.st.UserByID(r.Context(), tokenUserID)
	if err != nil || user.Status != store.UserStatusActive {
		s.renderReset(w, r, http.StatusBadRequest, "账号不可用，请联系管理员。", tokenRaw)
		return
	}
	// Validate against the account email before burning the one-time token, so
	// a rejected password does not force the user to request a new link.
	if msg := passwordMessage(auth.ValidatePassword(password, user.Email)); msg != "" {
		s.renderReset(w, r, http.StatusBadRequest, msg, tokenRaw)
		return
	}
	if _, err := s.st.ConsumeEmailToken(r.Context(), tokenHash, store.EmailPurposeReset, now); err != nil {
		if errors.Is(err, store.ErrAlreadyUsed) {
			s.audit(r, store.AuditEvent{Event: store.EventPasswordReset, Outcome: store.OutcomeDenied,
				Detail: "reused reset token"})
		}
		s.renderReset(w, r, http.StatusBadRequest, "重置链接无效、已被使用或已过期。", "")
		return
	}
	hash, err := auth.Hash(password, s.argon)
	if err != nil {
		s.log.Error("hash reset password", "error", err)
		s.renderReset(w, r, http.StatusInternalServerError, msgInternal, "")
		return
	}
	if err := s.st.UpdatePasswordHash(r.Context(), user.ID, hash, now); err != nil {
		s.log.Error("update password after reset", "error", err)
		s.renderReset(w, r, http.StatusInternalServerError, msgInternal, "")
		return
	}
	// Controlling the mailbox proves ownership, so the address is verified.
	if err := s.st.MarkEmailVerified(r.Context(), user.ID, now); err != nil {
		s.log.Warn("mark email verified after reset", "error", err)
	}
	s.revokeEverything(r.Context(), user.ID, now)
	s.audit(r, store.AuditEvent{Event: store.EventPasswordReset, Outcome: store.OutcomeSuccess,
		UserID: user.ID, Email: user.Email})
	s.renderMessage(w, r, http.StatusOK, "密码已重置", "新密码已生效，所有旧会话已退出。请使用新密码登录。", "")
}

func (s *Server) renderReset(w http.ResponseWriter, r *http.Request, status int, msg, token string) {
	d := s.baseData(r, "重置密码")
	d.Error = msg
	d.Data = struct{ Token string }{Token: token}
	s.render(w, r, status, "reset", d)
}

func shortSessionID(id string) string {
	if len(id) <= 8 {
		return id
	}
	return id[len(id)-8:]
}
