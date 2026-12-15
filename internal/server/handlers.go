package server

import (
	"errors"
	"math"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"

	"authsvc/internal/auth"
	"authsvc/internal/store"
)

const (
	msgLoginGeneric   = "邮箱或密码不正确。"
	msgLoginThrottled = "登录尝试过于频繁，请稍后再试。"
	msgCSRF           = "表单已过期，请刷新页面后重试。"
	msgInvalidInput   = "请填写邮箱和密码。"
	msgEmailInvalid   = "请输入有效的邮箱地址。"
	msgEmailTaken     = "该邮箱已注册，请直接登录。"
	msgMismatch       = "两次输入的密码不一致。"
	msgPasswordShort  = "密码至少需要 10 个字符。"      //nolint:gosec // G101: UI copy
	msgPasswordLong   = "密码过长，请控制在 128 字节以内。" //nolint:gosec // G101: UI copy
	msgPasswordCommon = "该密码过于常见，请换一个。"       //nolint:gosec // G101: UI copy
	msgPasswordMail   = "密码不能与邮箱地址相同。"        //nolint:gosec // G101: UI copy
	msgInternal       = "服务器内部错误，请稍后再试。"
)

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		s.renderError(w, r, http.StatusNotFound, "页面不存在。")
		return
	}
	if _, ok := s.currentSession(r); ok {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	returnTo := safeReturnTo(r.URL.Query().Get("return_to"))
	if _, ok := s.currentSession(r); ok {
		s.redirectAfterLogin(w, r, returnTo)
		return
	}
	s.renderLogin(w, r, http.StatusOK, "", r.URL.Query().Get("email"), returnTo)
}

func (s *Server) handleLoginSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.renderLogin(w, r, http.StatusBadRequest, msgInvalidInput, "", "")
		return
	}
	returnTo := safeReturnTo(r.PostFormValue("return_to"))
	if !s.verifyCSRF(r) {
		s.renderLogin(w, r, http.StatusForbidden, msgCSRF, "", returnTo)
		return
	}

	email := strings.TrimSpace(r.PostFormValue("email"))
	password := r.PostFormValue("password")

	ipKey := "ip:" + s.clientIP(r)
	if ok, wait := s.loginIP.Allow(ipKey); !ok {
		s.metrics.Inc("rate_limit_total", "scope", "login_ip")
		s.metrics.Inc("auth_login_total", "result", "throttled")
		s.audit(r, store.AuditEvent{Event: store.EventLoginThrottled, Outcome: store.OutcomeDenied,
			Email: email, Detail: "per-ip limit"})
		s.tooManyRequests(w, r, wait, msgLoginThrottled)
		return
	}
	accountKey := "acct:" + store.NormalizeEmail(email)
	if email != "" {
		if ok, wait := s.loginEmail.Allow(accountKey); !ok {
			s.metrics.Inc("rate_limit_total", "scope", "login_account")
			s.metrics.Inc("auth_login_total", "result", "throttled")
			s.audit(r, store.AuditEvent{Event: store.EventLoginThrottled, Outcome: store.OutcomeDenied,
				Email: email, Detail: "per-account limit"})
			s.tooManyRequests(w, r, wait, msgLoginThrottled)
			return
		}
	}

	if email == "" || password == "" {
		s.renderLogin(w, r, http.StatusBadRequest, msgInvalidInput, email, returnTo)
		return
	}

	user, err := s.st.UserByEmail(r.Context(), email)
	switch {
	case errors.Is(err, store.ErrNotFound):
		// Verify against the dummy hash so unknown accounts cost the same as
		// wrong passwords (no timing-based account enumeration).
		s.verifyDummyPassword(password)
		s.metrics.Inc("auth_login_total", "result", "invalid")
		s.audit(r, store.AuditEvent{Event: store.EventLoginFailure, Outcome: store.OutcomeFailure,
			Email: email, Detail: "unknown account"})
		s.renderLogin(w, r, http.StatusUnauthorized, msgLoginGeneric, email, returnTo)
		return
	case err != nil:
		s.log.Error("lookup user", "error", err)
		s.renderLogin(w, r, http.StatusInternalServerError, msgInternal, email, returnTo)
		return
	}

	now := s.now()
	if user.Locked(now) {
		// Keep the expensive password-verification step on this path too;
		// otherwise response time reveals that the account exists and is locked.
		s.verifyDummyPassword(password)
		s.metrics.Inc("auth_login_total", "result", "locked")
		s.audit(r, store.AuditEvent{Event: store.EventLoginBlocked, Outcome: store.OutcomeDenied,
			UserID: user.ID, Email: user.Email, Detail: "account locked"})
		s.renderLogin(w, r, http.StatusUnauthorized, msgLoginGeneric, email, returnTo)
		return
	}
	if user.Status != store.UserStatusActive {
		s.verifyDummyPassword(password)
		s.audit(r, store.AuditEvent{Event: store.EventLoginBlocked, Outcome: store.OutcomeDenied,
			UserID: user.ID, Email: user.Email, Detail: "status " + user.Status})
		s.renderLogin(w, r, http.StatusUnauthorized, msgLoginGeneric, email, returnTo)
		return
	}

	ok, needsRehash, err := auth.Verify(password, user.PasswordHash, s.argon)
	if err != nil {
		s.log.Error("verify password", "user_id", user.ID, "error", err)
		s.renderLogin(w, r, http.StatusInternalServerError, msgInternal, email, returnTo)
		return
	}
	if !ok {
		count, failErr := s.st.RecordLoginFailure(r.Context(), user.ID, now, s.cfg.AccountLockThreshold, s.cfg.AccountLockDuration)
		if failErr != nil {
			s.log.Error("record login failure", "error", failErr)
		}
		s.metrics.Inc("auth_login_total", "result", "invalid")
		s.audit(r, store.AuditEvent{Event: store.EventLoginFailure, Outcome: store.OutcomeFailure,
			UserID: user.ID, Email: user.Email, Detail: "wrong password (#" + strconv.Itoa(count) + ")"})
		s.renderLogin(w, r, http.StatusUnauthorized, msgLoginGeneric, email, returnTo)
		return
	}

	// Password is correct: upgrade the hash if the cost increased, then either
	// ask for the second factor or finish the login.
	if needsRehash {
		if hash, hashErr := auth.Hash(password, s.argon); hashErr == nil {
			if updErr := s.st.UpdatePasswordHash(r.Context(), user.ID, hash, now); updErr != nil {
				s.log.Warn("rehash password", "error", updErr)
			}
		}
	}
	mfa, mfaErr := s.st.MFASecretByUser(r.Context(), user.ID)
	switch {
	case mfaErr == nil && mfa.Enabled():
		if err := s.startMFAChallenge(w, r, user); err != nil {
			s.log.Error("start mfa challenge", "error", err)
			s.renderLogin(w, r, http.StatusInternalServerError, msgInternal, email, returnTo)
			return
		}
		s.metrics.Inc("auth_login_total", "result", "mfa_required")
		s.audit(r, store.AuditEvent{Event: store.EventMFAChallenge, Outcome: store.OutcomeSuccess,
			UserID: user.ID, Email: user.Email})
		target := "/login/mfa"
		if returnTo != "" {
			target += "?return_to=" + url.QueryEscape(returnTo)
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
		return
	case mfaErr != nil && !errors.Is(mfaErr, store.ErrNotFound):
		// A storage failure must not silently bypass an enabled second factor.
		s.log.Error("read mfa secret during login", "user_id", user.ID, "error", mfaErr)
		s.renderLogin(w, r, http.StatusInternalServerError, msgInternal, email, returnTo)
		return
	}
	s.completeLogin(w, r, user, returnTo)
}

// verifyDummyPassword spends roughly the same Argon2 cost as a real password
// check for accounts that cannot follow the normal verification path.
func (s *Server) verifyDummyPassword(password string) {
	if _, _, err := auth.Verify(password, s.dummyHash, s.argon); err != nil {
		s.log.Error("dummy verify", "error", err)
	}
}

// completeLogin rotates the session and writes the success audit row. It is
// shared by password login, MFA completion and passkey login.
func (s *Server) completeLogin(w http.ResponseWriter, r *http.Request, user store.User, returnTo string) {
	now := s.now()
	if prev, hasPrev := s.currentSession(r); hasPrev {
		if revokeErr := s.st.RevokeSession(r.Context(), prev.Session.ID, now); revokeErr != nil {
			s.log.Warn("revoke previous session", "error", revokeErr)
		}
	}
	if err := s.st.RecordLoginSuccess(r.Context(), user.ID, now); err != nil {
		s.log.Error("record login success", "error", err)
	}
	if err := s.establishSession(w, r, user); err != nil {
		s.log.Error("establish session", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	s.loginEmail.Reset("acct:" + store.NormalizeEmail(user.Email))
	s.audit(r, store.AuditEvent{Event: store.EventLoginSuccess, Outcome: store.OutcomeSuccess,
		UserID: user.ID, Email: user.Email})
	s.metrics.Inc("auth_login_total", "result", "success")
	s.redirectAfterLogin(w, r, returnTo)
}

// redirectAfterLogin sends the user to the pending authorization request when
// one is in flight, otherwise to the account page.
func (s *Server) redirectAfterLogin(w http.ResponseWriter, r *http.Request, returnTo string) {
	if returnTo != "" {
		// returnTo passed safeReturnTo: local absolute path only.
		http.Redirect(w, r, returnTo, http.StatusSeeOther) //nolint:gosec // G710: local path validated by safeReturnTo
		return
	}
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

func (s *Server) handleRegisterPage(w http.ResponseWriter, r *http.Request) {
	returnTo := safeReturnTo(r.URL.Query().Get("return_to"))
	if _, ok := s.currentSession(r); ok {
		s.redirectAfterLogin(w, r, returnTo)
		return
	}
	s.renderRegister(w, r, http.StatusOK, "", "")
}

func (s *Server) handleRegisterSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.renderRegister(w, r, http.StatusBadRequest, msgInvalidInput, "")
		return
	}
	returnTo := safeReturnTo(r.PostFormValue("return_to"))
	if !s.verifyCSRF(r) {
		s.renderRegister(w, r, http.StatusForbidden, msgCSRF, "")
		return
	}

	email := strings.TrimSpace(r.PostFormValue("email"))
	password := r.PostFormValue("password")
	confirm := r.PostFormValue("password_confirm")

	if ok, wait := s.registerIP.Allow("ip:" + s.clientIP(r)); !ok {
		s.metrics.Inc("rate_limit_total", "scope", "register")
		s.tooManyRequests(w, r, wait, "注册过于频繁，请稍后再试。")
		return
	}
	if !validEmail(email) {
		s.renderRegister(w, r, http.StatusBadRequest, msgEmailInvalid, email)
		return
	}
	if msg := passwordMessage(auth.ValidatePassword(password, email)); msg != "" {
		s.renderRegister(w, r, http.StatusBadRequest, msg, email)
		return
	}
	if password != confirm {
		s.renderRegister(w, r, http.StatusBadRequest, msgMismatch, email)
		return
	}

	hash, err := auth.Hash(password, s.argon)
	if err != nil {
		s.log.Error("hash password", "error", err)
		s.renderRegister(w, r, http.StatusInternalServerError, msgInternal, email)
		return
	}
	user, err := s.st.CreateUser(r.Context(), store.User{
		Email:        email,
		PasswordHash: hash,
	}, s.now())
	if errors.Is(err, store.ErrConflict) {
		s.audit(r, store.AuditEvent{Event: store.EventUserRegistered, Outcome: store.OutcomeDenied,
			Email: email, Detail: "duplicate email"})
		s.renderRegister(w, r, http.StatusConflict, msgEmailTaken, email)
		return
	}
	if err != nil {
		s.log.Error("create user", "error", err)
		s.renderRegister(w, r, http.StatusInternalServerError, msgInternal, email)
		return
	}

	if err := s.establishSession(w, r, user); err != nil {
		s.log.Error("establish session after register", "error", err)
		s.renderRegister(w, r, http.StatusInternalServerError, msgInternal, email)
		return
	}
	s.audit(r, store.AuditEvent{Event: store.EventUserRegistered, Outcome: store.OutcomeSuccess,
		UserID: user.ID, Email: user.Email})
	s.sendVerificationEmail(r, user)
	s.redirectAfterLogin(w, r, returnTo)
}

// handleLogoutSubmit ends the browser session (CSRF-protected). The OIDC
// RP-initiated variant lives in handleRPInitiatedLogout.
func (s *Server) handleLogoutSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, msgInvalidInput)
		return
	}
	if !s.verifyCSRF(r) {
		s.renderError(w, r, http.StatusForbidden, msgCSRF)
		return
	}
	state, ok := s.currentSession(r)
	if ok {
		if err := s.st.RevokeSession(r.Context(), state.Session.ID, s.now()); err != nil {
			s.log.Warn("revoke session on logout", "error", err)
		}
		s.audit(r, store.AuditEvent{Event: store.EventLogout, Outcome: store.OutcomeSuccess,
			UserID: state.User.ID, Email: state.User.Email})
	}
	s.clearSessionCookie(w)
	s.rotateCSRF(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) tooManyRequests(w http.ResponseWriter, r *http.Request, wait time.Duration, msg string) {
	secs := int(math.Ceil(wait.Seconds()))
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	s.renderError(w, r, http.StatusTooManyRequests, msg)
}

func validEmail(email string) bool {
	if email == "" || len(email) > 254 || strings.ContainsAny(email, "\r\n") {
		return false
	}
	addr, err := mail.ParseAddress(email)
	if err != nil {
		return false
	}
	if addr.Address != email || addr.Name != "" {
		return false // reject "Name <a@b>" and other non-bare forms
	}
	_, _, found := strings.Cut(email, "@")
	return found
}

func passwordMessage(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, auth.ErrPasswordTooShort):
		return msgPasswordShort
	case errors.Is(err, auth.ErrPasswordTooLong):
		return msgPasswordLong
	case errors.Is(err, auth.ErrPasswordTooCommon):
		return msgPasswordCommon
	case errors.Is(err, auth.ErrPasswordMatchesEmail):
		return msgPasswordMail
	default:
		return msgInternal
	}
}
