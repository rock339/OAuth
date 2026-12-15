package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"authsvc/internal/auth"
	"authsvc/internal/store"
)

// waUser adapts a store.User to the WebAuthn library's User interface.
type waUser struct {
	user  store.User
	creds []store.WebAuthnCredential
}

func (u waUser) WebAuthnID() []byte { return []byte(u.user.ID) }

func (u waUser) WebAuthnName() string { return u.user.Email }

func (u waUser) WebAuthnDisplayName() string {
	if u.user.DisplayName != "" {
		return u.user.DisplayName
	}
	return u.user.Email
}

func (u waUser) WebAuthnCredentials() []webauthn.Credential {
	out := make([]webauthn.Credential, 0, len(u.creds))
	for _, c := range u.creds {
		out = append(out, toWebAuthnCredential(c))
	}
	return out
}

func toWebAuthnCredential(c store.WebAuthnCredential) webauthn.Credential {
	transports := make([]protocol.AuthenticatorTransport, 0, len(c.Transports))
	for _, t := range c.Transports {
		transports = append(transports, protocol.AuthenticatorTransport(t))
	}
	flags := protocol.AuthenticatorFlags(0)
	if c.Flags >= 0 && c.Flags <= math.MaxUint8 {
		flags = protocol.AuthenticatorFlags(c.Flags) //nolint:gosec // G115: flags are a single byte by definition
	}
	return webauthn.Credential{
		ID:        c.ID,
		PublicKey: c.PublicKey,
		Transport: transports,
		Flags:     webauthn.NewCredentialFlags(flags),
		Authenticator: webauthn.Authenticator{
			AAGUID:    c.AAGUID,
			SignCount: uint32(c.SignCount), //nolint:gosec // G115: stored counters are non-negative and clamped on write
		},
	}
}

func flagsFromCredential(c *webauthn.Credential) protocol.AuthenticatorFlags {
	var flags protocol.AuthenticatorFlags
	if c.Flags.UserPresent {
		flags |= protocol.FlagUserPresent
	}
	if c.Flags.UserVerified {
		flags |= protocol.FlagUserVerified
	}
	if c.Flags.BackupEligible {
		flags |= protocol.FlagBackupEligible
	}
	if c.Flags.BackupState {
		flags |= protocol.FlagBackupState
	}
	return flags
}

func transportsFromCredential(c *webauthn.Credential) []string {
	out := make([]string, 0, len(c.Transport))
	for _, t := range c.Transport {
		out = append(out, string(t))
	}
	return out
}

// ----- challenge cookie -----

func (s *Server) waCookieName() string {
	if s.cfg.CookieSecure {
		return "__Host-authsvc_wa"
	}
	return "authsvc_wa"
}

func (s *Server) setWACookie(w http.ResponseWriter, id string) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure from config, HttpOnly/SameSite always set
		Name:     s.waCookieName(),
		Value:    id,
		Path:     "/",
		MaxAge:   300,
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearWACookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure from config, HttpOnly/SameSite always set
		Name:     s.waCookieName(),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

// takeChallenge consumes the ceremony state referenced by the cookie.
func (s *Server) takeChallenge(w http.ResponseWriter, r *http.Request, kind string) (store.WebAuthnChallenge, bool) {
	cookie, err := r.Cookie(s.waCookieName())
	if err != nil || cookie.Value == "" {
		writeAPIError(w, http.StatusBadRequest, CodeInvalidRequest, "认证会话已过期，请重试。")
		return store.WebAuthnChallenge{}, false
	}
	s.clearWACookie(w)
	challenge, err := s.st.TakeWebAuthnChallenge(r.Context(), cookie.Value, s.now())
	if err != nil || challenge.Kind != kind {
		writeAPIError(w, http.StatusBadRequest, CodeInvalidRequest, "认证会话已过期，请重试。")
		return store.WebAuthnChallenge{}, false
	}
	return challenge, true
}

// ----- registration -----

func (s *Server) handlePasskeyPage(w http.ResponseWriter, r *http.Request) {
	state, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	creds, err := s.st.ListWebAuthnCredentials(r.Context(), state.User.ID)
	if err != nil {
		s.log.Error("list passkeys", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	rows := make([]passkeyRow, 0, len(creds))
	for _, c := range creds {
		name := c.Name
		if name == "" {
			name = "通行密钥"
		}
		rows = append(rows, passkeyRow{
			ID:       base64.RawURLEncoding.EncodeToString(c.ID),
			Name:     name,
			Created:  formatUnixLocal(c.CreatedAt),
			LastUsed: formatUnixLocal(c.LastUsedAt),
		})
	}
	d := s.baseData(r, "通行密钥")
	d.Scripts = true
	d.Data = struct{ Passkeys []passkeyRow }{Passkeys: rows}
	s.render(w, r, http.StatusOK, "account_passkeys", d)
}

func (s *Server) handlePasskeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	state, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	if !s.verifyCSRF(r) {
		writeAPIError(w, http.StatusForbidden, CodeBadCSRF, msgCSRF)
		return
	}
	creds, err := s.st.ListWebAuthnCredentials(r.Context(), state.User.ID)
	if err != nil {
		s.log.Error("list passkeys", "error", err)
		writeAPIError(w, http.StatusInternalServerError, CodeInternal, msgInternal)
		return
	}
	creation, sessionData, err := s.wa.BeginRegistration(waUser{user: state.User, creds: creds})
	if err != nil {
		s.log.Error("begin passkey registration", "error", err)
		writeAPIError(w, http.StatusBadRequest, CodeInvalidRequest, "无法开始注册通行密钥。")
		return
	}
	payload, err := json.Marshal(sessionData)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, CodeInternal, msgInternal)
		return
	}
	id, err := newChallengeID()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, CodeInternal, msgInternal)
		return
	}
	if err := s.st.CreateWebAuthnChallenge(r.Context(), store.WebAuthnChallenge{
		ID:          id,
		Kind:        store.WebAuthnKindRegister,
		UserID:      state.User.ID,
		SessionData: string(payload),
		CreatedAt:   s.now().Unix(),
	}, s.now()); err != nil {
		s.log.Error("store passkey challenge", "error", err)
		writeAPIError(w, http.StatusInternalServerError, CodeInternal, msgInternal)
		return
	}
	s.setWACookie(w, id)
	writeJSON(w, http.StatusOK, creation)
}

func (s *Server) handlePasskeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	state, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	if !s.verifyCSRF(r) {
		writeAPIError(w, http.StatusForbidden, CodeBadCSRF, msgCSRF)
		return
	}
	challenge, ok := s.takeChallenge(w, r, store.WebAuthnKindRegister)
	if !ok {
		return
	}
	if challenge.UserID != state.User.ID {
		writeAPIError(w, http.StatusBadRequest, CodeInvalidRequest, "认证会话与当前账号不匹配。")
		return
	}
	var sessionData webauthn.SessionData
	if err := json.Unmarshal([]byte(challenge.SessionData), &sessionData); err != nil {
		writeAPIError(w, http.StatusBadRequest, CodeInvalidRequest, "认证会话已损坏，请重试。")
		return
	}
	creds, err := s.st.ListWebAuthnCredentials(r.Context(), state.User.ID)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, CodeInternal, msgInternal)
		return
	}
	credential, err := s.wa.FinishRegistration(waUser{user: state.User, creds: creds}, sessionData, r)
	if err != nil {
		s.log.Warn("finish passkey registration", "error", err)
		writeAPIError(w, http.StatusBadRequest, CodeInvalidRequest, "通行密钥注册失败，请重试。")
		return
	}
	now := s.now()
	record := store.WebAuthnCredential{
		ID:             credential.ID,
		UserID:         state.User.ID,
		PublicKey:      credential.PublicKey,
		AAGUID:         credential.Authenticator.AAGUID,
		SignCount:      int64(credential.Authenticator.SignCount),
		Transports:     transportsFromCredential(credential),
		Flags:          int64(flagsFromCredential(credential)),
		Name:           "通行密钥",
		BackupEligible: credential.Flags.BackupEligible,
	}
	if err := s.st.CreateWebAuthnCredential(r.Context(), record, now); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeAPIError(w, http.StatusConflict, CodeConflict, "该通行密钥已注册。")
			return
		}
		s.log.Error("store passkey", "error", err)
		writeAPIError(w, http.StatusInternalServerError, CodeInternal, msgInternal)
		return
	}
	s.metrics.Inc("auth_passkey_total", "result", "registered")
	s.audit(r, store.AuditEvent{Event: store.EventPasskeyRegistered, Outcome: store.OutcomeSuccess,
		UserID: state.User.ID, Email: state.User.Email, Detail: "backup_eligible=" + boolString(record.BackupEligible)})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ----- login -----

type passkeyLoginRequest struct {
	Email string `json:"email"`
}

func (s *Server) handlePasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	if !s.verifyCSRF(r) {
		writeAPIError(w, http.StatusForbidden, CodeBadCSRF, msgCSRF)
		return
	}
	var body passkeyLoginRequest
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
			writeAPIError(w, http.StatusBadRequest, CodeInvalidRequest, "请求格式不正确。")
			return
		}
	} else {
		if err := r.ParseForm(); err != nil {
			writeAPIError(w, http.StatusBadRequest, CodeInvalidRequest, "请求格式不正确。")
			return
		}
		body.Email = r.PostFormValue("email")
	}

	var (
		assertion *protocol.CredentialAssertion
		session   *webauthn.SessionData
		userID    string
		err       error
	)
	email := strings.TrimSpace(body.Email)
	if email != "" {
		user, lookupErr := s.st.UserByEmail(r.Context(), email)
		if lookupErr != nil || user.Status != store.UserStatusActive {
			writeAPIError(w, http.StatusBadRequest, CodeInvalidRequest, "无法使用通行密钥登录，请改用密码。")
			return
		}
		creds, listErr := s.st.ListWebAuthnCredentials(r.Context(), user.ID)
		if listErr != nil {
			writeAPIError(w, http.StatusInternalServerError, CodeInternal, msgInternal)
			return
		}
		if len(creds) == 0 {
			writeAPIError(w, http.StatusBadRequest, CodeInvalidRequest, "该账号尚未注册通行密钥。")
			return
		}
		assertion, session, err = s.wa.BeginLogin(waUser{user: user, creds: creds})
		userID = user.ID
	} else {
		assertion, session, err = s.wa.BeginDiscoverableLogin()
	}
	if err != nil {
		s.log.Error("begin passkey login", "error", err)
		writeAPIError(w, http.StatusBadRequest, CodeInvalidRequest, "无法开始通行密钥登录。")
		return
	}
	payload, err := json.Marshal(session)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, CodeInternal, msgInternal)
		return
	}
	id, err := newChallengeID()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, CodeInternal, msgInternal)
		return
	}
	if err := s.st.CreateWebAuthnChallenge(r.Context(), store.WebAuthnChallenge{
		ID:          id,
		Kind:        store.WebAuthnKindLogin,
		UserID:      userID,
		SessionData: string(payload),
		CreatedAt:   s.now().Unix(),
	}, s.now()); err != nil {
		s.log.Error("store login challenge", "error", err)
		writeAPIError(w, http.StatusInternalServerError, CodeInternal, msgInternal)
		return
	}
	s.setWACookie(w, id)
	writeJSON(w, http.StatusOK, assertion)
}

func (s *Server) handlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	if !s.verifyCSRF(r) {
		writeAPIError(w, http.StatusForbidden, CodeBadCSRF, msgCSRF)
		return
	}
	challenge, ok := s.takeChallenge(w, r, store.WebAuthnKindLogin)
	if !ok {
		return
	}
	var sessionData webauthn.SessionData
	if err := json.Unmarshal([]byte(challenge.SessionData), &sessionData); err != nil {
		writeAPIError(w, http.StatusBadRequest, CodeInvalidRequest, "认证会话已损坏，请重试。")
		return
	}

	var (
		user       *store.User
		credential *webauthn.Credential
		err        error
	)
	if challenge.UserID != "" {
		loaded, loadErr := s.st.UserByID(r.Context(), challenge.UserID)
		if loadErr != nil {
			writeAPIError(w, http.StatusBadRequest, CodeInvalidRequest, "账号不可用。")
			return
		}
		creds, listErr := s.st.ListWebAuthnCredentials(r.Context(), loaded.ID)
		if listErr != nil {
			writeAPIError(w, http.StatusInternalServerError, CodeInternal, msgInternal)
			return
		}
		credential, err = s.wa.FinishLogin(waUser{user: loaded, creds: creds}, sessionData, r)
		user = &loaded
	} else {
		var resolved webauthn.User
		reqCtx := r.Context()
		resolved, credential, err = s.wa.FinishPasskeyLogin(
			func(rawID, userHandle []byte) (webauthn.User, error) {
				return s.resolvePasskeyUser(reqCtx, rawID, userHandle)
			}, sessionData, r)
		if err == nil {
			if wa, ok := resolved.(waUser); ok {
				loaded := wa.user
				user = &loaded
			}
		}
	}
	if err != nil || user == nil || credential == nil {
		s.log.Warn("passkey login failed", "error", err)
		s.metrics.Inc("auth_passkey_total", "result", "failure")
		s.audit(r, store.AuditEvent{Event: store.EventPasskeyLoginFail, Outcome: store.OutcomeFailure,
			Detail: "assertion rejected"})
		writeAPIError(w, http.StatusUnauthorized, CodeInvalidCredentials, "通行密钥验证失败，请重试或改用密码。")
		return
	}
	if user.Status != store.UserStatusActive {
		s.audit(r, store.AuditEvent{Event: store.EventPasskeyLoginFail, Outcome: store.OutcomeDenied,
			UserID: user.ID, Email: user.Email, Detail: "account disabled"})
		writeAPIError(w, http.StatusUnauthorized, CodeInvalidCredentials, "账号不可用。")
		return
	}
	if credential.Authenticator.CloneWarning {
		// A non-increasing counter can mean a cloned authenticator. It is
		// audited rather than blocked (synced passkeys legitimately reset it).
		s.log.Warn("passkey sign counter did not increase", "user_id", user.ID)
		s.audit(r, store.AuditEvent{Event: store.EventPasskeyAnomaly, Outcome: store.OutcomeFailure,
			UserID: user.ID, Email: user.Email, Detail: "sign_count did not increase"})
	}
	if err := s.st.UpdateWebAuthnUsage(r.Context(), credential.ID,
		int64(credential.Authenticator.SignCount), int64(flagsFromCredential(credential)), s.now()); err != nil {
		s.log.Warn("update passkey usage", "error", err)
	}

	if prev, hasPrev := s.currentSession(r); hasPrev {
		if err := s.st.RevokeSession(r.Context(), prev.Session.ID, s.now()); err != nil {
			s.log.Warn("revoke previous session", "error", err)
		}
	}
	if err := s.st.RecordLoginSuccess(r.Context(), user.ID, s.now()); err != nil {
		s.log.Warn("record passkey login success", "error", err)
	}
	if err := s.establishSession(w, r, *user); err != nil {
		s.log.Error("establish session after passkey login", "error", err)
		writeAPIError(w, http.StatusInternalServerError, CodeInternal, msgInternal)
		return
	}
	s.metrics.Inc("auth_passkey_total", "result", "success")
	s.audit(r, store.AuditEvent{Event: store.EventPasskeyLoginOK, Outcome: store.OutcomeSuccess,
		UserID: user.ID, Email: user.Email})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "redirect": "/account"})
}

// resolvePasskeyUser maps a discoverable credential back to its owner.
func (s *Server) resolvePasskeyUser(ctx context.Context, rawID, userHandle []byte) (webauthn.User, error) {
	cred, err := s.st.WebAuthnCredentialByID(ctx, rawID)
	if err != nil {
		return nil, errors.New("unknown credential")
	}
	user, err := s.st.UserByID(ctx, cred.UserID)
	if err != nil {
		return nil, errors.New("unknown user")
	}
	if len(userHandle) > 0 && !bytes.Equal(userHandle, []byte(user.ID)) {
		return nil, errors.New("user handle mismatch")
	}
	creds, err := s.st.ListWebAuthnCredentials(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	return waUser{user: user, creds: creds}, nil
}

// ----- management -----

func (s *Server) handlePasskeyDelete(w http.ResponseWriter, r *http.Request) {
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
	id, err := base64.RawURLEncoding.DecodeString(r.PostFormValue("credential_id"))
	if err != nil || len(id) == 0 {
		s.renderError(w, r, http.StatusBadRequest, "凭据 ID 无效。")
		return
	}
	if err := s.st.DeleteWebAuthnCredential(r.Context(), state.User.ID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.renderError(w, r, http.StatusNotFound, "通行密钥不存在。")
			return
		}
		s.log.Error("delete passkey", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	s.audit(r, store.AuditEvent{Event: store.EventPasskeyDeleted, Outcome: store.OutcomeSuccess,
		UserID: state.User.ID, Email: state.User.Email})
	http.Redirect(w, r, "/account/passkeys", http.StatusSeeOther)
}

func (s *Server) handlePasskeyRename(w http.ResponseWriter, r *http.Request) {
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
	id, err := base64.RawURLEncoding.DecodeString(r.PostFormValue("credential_id"))
	if err != nil || len(id) == 0 {
		s.renderError(w, r, http.StatusBadRequest, "凭据 ID 无效。")
		return
	}
	name := strings.TrimSpace(r.PostFormValue("name"))
	if len(name) > 40 {
		name = name[:40]
	}
	if name == "" {
		name = "通行密钥"
	}
	if err := s.st.RenameWebAuthnCredential(r.Context(), state.User.ID, id, name); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.renderError(w, r, http.StatusNotFound, "通行密钥不存在。")
			return
		}
		s.log.Error("rename passkey", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	http.Redirect(w, r, "/account/passkeys", http.StatusSeeOther)
}

func newChallengeID() (string, error) {
	return auth.NewToken(18)
}

func boolString(v bool) string {
	if v {
		return "true"
	}
	return "false"
}
