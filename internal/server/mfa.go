package server

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net/http"
	"strings"
	"time"

	"authsvc/internal/auth"
	"authsvc/internal/store"
	"authsvc/internal/totp"
)

const (
	mfaChallengeTTL   = 5 * time.Minute
	recoveryCodeCount = 10
	recoveryAlphabet  = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
)

func (s *Server) mfaCookieName() string {
	if s.cfg.CookieSecure {
		return "__Host-authsvc_mfa"
	}
	return "authsvc_mfa"
}

func (s *Server) setMFAChallengeCookie(w http.ResponseWriter, id string) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure from config, HttpOnly/SameSite always set
		Name:     s.mfaCookieName(),
		Value:    id,
		Path:     "/",
		MaxAge:   int(mfaChallengeTTL.Seconds()),
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearMFAChallengeCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure from config, HttpOnly/SameSite always set
		Name:     s.mfaCookieName(),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

// startMFAChallenge records the post-password state and sets its cookie.
func (s *Server) startMFAChallenge(w http.ResponseWriter, r *http.Request, user store.User) error {
	id, err := auth.NewToken(24)
	if err != nil {
		return err
	}
	if err := s.st.CreateMFAChallenge(r.Context(), id, user.ID, s.now(), mfaChallengeTTL); err != nil {
		return err
	}
	s.setMFAChallengeCookie(w, id)
	return nil
}

func (s *Server) mfaChallengeUser(w http.ResponseWriter, r *http.Request) (store.User, bool) {
	cookie, err := r.Cookie(s.mfaCookieName())
	if err != nil || cookie.Value == "" {
		s.clearMFAChallengeCookie(w)
		s.renderLogin(w, r, http.StatusBadRequest, "验证会话已过期，请重新登录。", "", "")
		return store.User{}, false
	}
	userID, err := s.st.MFAChallengeUser(r.Context(), cookie.Value, s.now())
	if err != nil {
		s.clearMFAChallengeCookie(w)
		s.renderLogin(w, r, http.StatusBadRequest, "验证会话已过期，请重新登录。", "", "")
		return store.User{}, false
	}
	user, err := s.st.UserByID(r.Context(), userID)
	if err != nil || user.Status != store.UserStatusActive {
		s.clearMFAChallengeCookie(w)
		s.renderLogin(w, r, http.StatusBadRequest, "账号不可用。", "", "")
		return store.User{}, false
	}
	return user, true
}

func (s *Server) handleMFAPage(w http.ResponseWriter, r *http.Request) {
	user, ok := s.mfaChallengeUser(w, r)
	if !ok {
		return
	}
	returnTo := safeReturnTo(r.URL.Query().Get("return_to"))
	d := s.baseData(r, "两步验证")
	d.Email = user.Email
	d.ReturnTo = returnTo
	s.render(w, r, http.StatusOK, "login_mfa", d)
}

func (s *Server) handleMFASubmit(w http.ResponseWriter, r *http.Request) {
	user, ok := s.mfaChallengeUser(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderMFAStep(w, r, user, http.StatusBadRequest, msgInvalidInput)
		return
	}
	if !s.verifyCSRF(r) {
		s.renderMFAStep(w, r, user, http.StatusForbidden, msgCSRF)
		return
	}
	returnTo := safeReturnTo(r.PostFormValue("return_to"))

	if allowed, wait := s.loginIP.Allow("mfa:" + s.clientIP(r)); !allowed {
		s.metrics.Inc("rate_limit_total", "scope", "mfa_ip")
		s.tooManyRequests(w, r, wait, msgLoginThrottled)
		return
	}
	if allowed, wait := s.loginEmail.Allow("mfa:" + user.ID); !allowed {
		s.metrics.Inc("rate_limit_total", "scope", "mfa_account")
		s.tooManyRequests(w, r, wait, msgLoginThrottled)
		return
	}

	code := strings.TrimSpace(r.PostFormValue("code"))
	secret, err := s.st.MFASecretByUser(r.Context(), user.ID)
	if err != nil || !secret.Enabled() {
		s.clearMFAChallengeCookie(w)
		s.renderLogin(w, r, http.StatusBadRequest, "该账号未启用两步验证。", "", "")
		return
	}

	verified := false
	recoveryUsed := false
	if len(code) == totp.Digits && isDigits(code) {
		if step, valid := totp.Validate(secret.Secret, code, s.now(), 1); valid {
			// Reject replays of the same or an older time step.
			accepted, acceptErr := s.st.AcceptMFAStep(r.Context(), user.ID, step)
			if acceptErr != nil {
				s.log.Error("accept mfa step", "error", acceptErr)
			}
			verified = accepted
		}
	} else if normalized := normalizeRecoveryCode(code); normalized != "" {
		sum := sha256.Sum256([]byte(normalized))
		if consumeErr := s.st.ConsumeRecoveryCode(r.Context(), user.ID, sum[:], s.now()); consumeErr == nil {
			verified = true
			recoveryUsed = true
		}
	}

	if !verified {
		s.metrics.Inc("auth_mfa_total", "result", "failure")
		s.audit(r, store.AuditEvent{Event: store.EventMFAFailed, Outcome: store.OutcomeFailure,
			UserID: user.ID, Email: user.Email, Detail: "invalid code"})
		s.renderMFAStep(w, r, user, http.StatusUnauthorized, "验证码不正确或已过期，请重试。")
		return
	}

	if cookie, cookieErr := r.Cookie(s.mfaCookieName()); cookieErr == nil && cookie.Value != "" {
		if deleteErr := s.st.DeleteMFAChallenge(r.Context(), cookie.Value); deleteErr != nil {
			s.log.Warn("delete mfa challenge", "error", deleteErr)
		}
	}
	s.clearMFAChallengeCookie(w)
	s.metrics.Inc("auth_mfa_total", "result", "success")
	detail := "totp"
	if recoveryUsed {
		detail = "recovery code"
	}
	s.audit(r, store.AuditEvent{Event: store.EventMFAVerified, Outcome: store.OutcomeSuccess,
		UserID: user.ID, Email: user.Email, Detail: detail})
	s.completeLogin(w, r, user, returnTo)
}

func (s *Server) renderMFAStep(w http.ResponseWriter, r *http.Request, user store.User, status int, msg string) {
	d := s.baseData(r, "两步验证")
	d.Email = user.Email
	d.Error = msg
	d.ReturnTo = safeReturnTo(r.PostFormValue("return_to"))
	s.render(w, r, status, "login_mfa", d)
}

// ----- account settings -----

type mfaView struct {
	Enabled       bool
	Pending       bool
	Secret        string
	Provisioning  string
	Remaining     int
	RecoveryCodes []string
}

func (s *Server) handleMFASettings(w http.ResponseWriter, r *http.Request) {
	state, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	s.renderMFASettings(w, r, state, http.StatusOK, "", nil)
}

func (s *Server) renderMFASettings(w http.ResponseWriter, r *http.Request, state *sessionState, status int, errMsg string, codes []string) {
	view := mfaView{}
	secret, err := s.st.MFASecretByUser(r.Context(), state.User.ID)
	switch {
	case err == nil && secret.Enabled():
		view.Enabled = true
		view.Remaining, _ = s.st.CountUnusedRecoveryCodes(r.Context(), state.User.ID)
	case err == nil:
		view.Pending = true
		view.Secret = secret.Secret
		view.Provisioning = totp.ProvisioningURI(s.cfg.MFAIssuer, state.User.Email, secret.Secret)
	case !errors.Is(err, store.ErrNotFound):
		s.log.Error("read mfa secret", "error", err)
	}
	view.RecoveryCodes = codes

	d := s.baseData(r, "两步验证")
	d.Error = errMsg
	d.Data = view
	s.render(w, r, status, "account_mfa", d)
}

func (s *Server) handleMFABegin(w http.ResponseWriter, r *http.Request) {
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
	// Replacing an active factor is a sensitive operation: require the account
	// password (same bar as disable) so a hijacked session cannot swap it out.
	existing, err := s.st.MFASecretByUser(r.Context(), state.User.ID)
	if err == nil && existing.Enabled() {
		password := r.PostFormValue("password")
		if valid, _, verifyErr := auth.Verify(password, state.User.PasswordHash, s.argon); verifyErr != nil || !valid {
			s.renderMFASettings(w, r, state, http.StatusUnauthorized, "密码不正确，未重置两步验证。", nil)
			return
		}
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.log.Error("read mfa secret", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	secret, err := totp.GenerateSecret()
	if err != nil {
		s.log.Error("generate totp secret", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	if err := s.st.UpsertMFASecret(r.Context(), state.User.ID, secret, s.now()); err != nil {
		s.log.Error("store totp secret", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	http.Redirect(w, r, "/account/mfa", http.StatusSeeOther)
}

func (s *Server) handleMFAConfirm(w http.ResponseWriter, r *http.Request) {
	state, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderMFASettings(w, r, state, http.StatusBadRequest, msgInvalidInput, nil)
		return
	}
	if !s.verifyCSRF(r) {
		s.renderMFASettings(w, r, state, http.StatusForbidden, msgCSRF, nil)
		return
	}
	secret, err := s.st.MFASecretByUser(r.Context(), state.User.ID)
	if err != nil {
		s.renderMFASettings(w, r, state, http.StatusBadRequest, "请先开始绑定两步验证。", nil)
		return
	}
	code := strings.TrimSpace(r.PostFormValue("code"))
	step, valid := totp.Validate(secret.Secret, code, s.now(), 1)
	if !valid {
		s.renderMFASettings(w, r, state, http.StatusBadRequest, "验证码不正确，请确认设备时间后重试。", nil)
		return
	}
	if _, err := s.st.AcceptMFAStep(r.Context(), state.User.ID, step); err != nil {
		s.log.Warn("accept mfa step on confirm", "error", err)
	}
	if err := s.st.EnableMFA(r.Context(), state.User.ID, s.now()); err != nil {
		s.log.Error("enable mfa", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	codes, hashes, err := newRecoveryCodes(recoveryCodeCount)
	if err != nil {
		s.log.Error("generate recovery codes", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	if err := s.st.ReplaceRecoveryCodes(r.Context(), state.User.ID, hashes); err != nil {
		s.log.Error("store recovery codes", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	s.audit(r, store.AuditEvent{Event: store.EventMFAEnabled, Outcome: store.OutcomeSuccess,
		UserID: state.User.ID, Email: state.User.Email})
	s.renderMFASettings(w, r, state, http.StatusOK, "", codes)
}

func (s *Server) handleMFADisable(w http.ResponseWriter, r *http.Request) {
	state, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderMFASettings(w, r, state, http.StatusBadRequest, msgInvalidInput, nil)
		return
	}
	if !s.verifyCSRF(r) {
		s.renderMFASettings(w, r, state, http.StatusForbidden, msgCSRF, nil)
		return
	}
	password := r.PostFormValue("password")
	if valid, _, err := auth.Verify(password, state.User.PasswordHash, s.argon); err != nil || !valid {
		s.renderMFASettings(w, r, state, http.StatusUnauthorized, "密码不正确，两步验证未关闭。", nil)
		return
	}
	if err := s.st.DisableMFA(r.Context(), state.User.ID); err != nil {
		s.log.Error("disable mfa", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	s.audit(r, store.AuditEvent{Event: store.EventMFADisabled, Outcome: store.OutcomeSuccess,
		UserID: state.User.ID, Email: state.User.Email})
	s.renderMFASettings(w, r, state, http.StatusOK, "", nil)
}

// newRecoveryCodes returns display codes and their SHA-256 hashes.
func newRecoveryCodes(n int) ([]string, [][]byte, error) {
	codes := make([]string, 0, n)
	hashes := make([][]byte, 0, n)
	for i := 0; i < n; i++ {
		raw, err := randomRecoveryCode()
		if err != nil {
			return nil, nil, err
		}
		codes = append(codes, raw)
		normalized := normalizeRecoveryCode(raw)
		sum := sha256.Sum256([]byte(normalized))
		hashes = append(hashes, sum[:])
	}
	return codes, hashes, nil
}

func randomRecoveryCode() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	var b strings.Builder
	for i, v := range buf {
		if i == 4 {
			b.WriteByte('-')
		}
		b.WriteByte(recoveryAlphabet[int(v)&31])
	}
	return b.String(), nil
}

func normalizeRecoveryCode(code string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(code)) {
		switch r {
		case '-', ' ', '\t', '\n':
			continue
		}
		if !strings.ContainsRune(recoveryAlphabet, r) {
			return ""
		}
		b.WriteRune(r)
	}
	if b.Len() != 8 {
		return ""
	}
	return b.String()
}

func isDigits(value string) bool {
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
