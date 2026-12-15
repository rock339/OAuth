package server

import (
	"crypto/rand"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"authsvc/internal/auth"
	"authsvc/internal/store"
)

// deviceGrantType is the RFC 8628 token grant identifier.
const deviceGrantType = "urn:ietf:params:oauth:grant-type:device_code"

// userCodeAlphabet omits I, L, O and U to avoid transcription mistakes.
const userCodeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// newUserCode returns an 8 character code formatted as XXXX-XXXX.
func newUserCode() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	var b strings.Builder
	for i, v := range buf {
		if i == 4 {
			b.WriteByte('-')
		}
		b.WriteByte(userCodeAlphabet[int(v)&31])
	}
	return b.String(), nil
}

// normalizeUserCode strips separators and upper-cases the typed code.
// formatUserCode renders the stored (separator-free) code for humans.
func formatUserCode(code string) string {
	if len(code) == 8 {
		return code[:4] + "-" + code[4:]
	}
	return code
}

func normalizeUserCode(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(raw)) {
		switch r {
		case '-', ' ', '\t', '\n':
			continue
		}
		b.WriteRune(r)
	}
	code := b.String()
	if len(code) != 8 {
		return ""
	}
	for _, r := range code {
		if !strings.ContainsRune(userCodeAlphabet, r) {
			return ""
		}
	}
	return code
}

type deviceAuthorizationResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int64  `json:"expires_in"`
	Interval                int    `json:"interval"`
}

func (s *Server) handleDeviceAuthorization(w http.ResponseWriter, r *http.Request) {
	// Unauthenticated besides client credentials; share the token IP bucket.
	if !s.limitTokenIP(w, r) {
		return
	}
	if err := r.ParseForm(); err != nil {
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_request", "请求体无法解析")
		return
	}
	client, ok := s.authenticateClient(r)
	if !ok {
		oauthErrorJSON(w, http.StatusUnauthorized, "invalid_client", "客户端认证失败")
		return
	}
	scope := strings.TrimSpace(r.PostFormValue("scope"))
	if scope == "" {
		scope = defaultDeviceScope(client)
	}
	if !scopeContains(scope, scopeOpenID) {
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_scope", "scope 必须包含 openid")
		return
	}
	if !client.AllowsScope(scope) {
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_scope", "请求的 scope 未在客户端注册")
		return
	}

	deviceRaw, err := auth.NewToken(auth.TokenBytes)
	if err != nil {
		oauthErrorJSON(w, http.StatusInternalServerError, "server_error", msgInternal)
		return
	}
	interval := int(s.cfg.DevicePollInterval.Seconds())
	var userCode string
	created := false
	for attempt := 0; attempt < 5; attempt++ {
		userCode, err = newUserCode()
		if err != nil {
			oauthErrorJSON(w, http.StatusInternalServerError, "server_error", msgInternal)
			return
		}
		code := store.DeviceCode{
			DeviceHash: auth.HashToken(deviceRaw),
			UserCode:   strings.ReplaceAll(userCode, "-", ""),
			ClientID:   client.ClientID,
			Scope:      scope,
			ExpiresAt:  s.now().Add(s.cfg.DeviceCodeTTL).Unix(),
			Interval:   interval,
		}
		err = s.st.CreateDeviceCode(r.Context(), code, s.now())
		if err == nil {
			created = true
			break
		}
		if !errors.Is(err, store.ErrConflict) {
			s.log.Error("create device code", "error", err)
			oauthErrorJSON(w, http.StatusInternalServerError, "server_error", msgInternal)
			return
		}
	}
	if !created {
		oauthErrorJSON(w, http.StatusInternalServerError, "server_error", "无法分配用户码，请重试")
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, deviceAuthorizationResponse{
		DeviceCode:              deviceRaw,
		UserCode:                formatUserCode(strings.ReplaceAll(userCode, "-", "")),
		VerificationURI:         s.cfg.Issuer + "/device",
		VerificationURIComplete: s.cfg.Issuer + "/device?user_code=" + url.QueryEscape(userCode),
		ExpiresIn:               int64(s.cfg.DeviceCodeTTL.Seconds()),
		Interval:                interval,
	})
}

func defaultDeviceScope(client store.Client) string {
	scopes := []string{scopeOpenID}
	for _, optional := range []string{scopeProfile, scopeEmail} {
		if slices.Contains(client.AllowedScopes, optional) {
			scopes = append(scopes, optional)
		}
	}
	return strings.Join(scopes, " ")
}

type deviceView struct {
	NeedCode   bool
	UserCode   string
	ClientName string
	Scopes     []consentScope
}

func (s *Server) handleDevicePage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireUser(w, r); !ok {
		return
	}
	typed := r.URL.Query().Get("user_code")
	code := normalizeUserCode(typed)
	if code == "" {
		d := s.baseData(r, "设备授权")
		d.Data = deviceView{NeedCode: typed == ""}
		if typed != "" {
			d.Error = "用户码格式不正确，应为 8 位字符（例如 ABCD-EFGH）。"
		}
		s.render(w, r, http.StatusOK, "device", d)
		return
	}

	device, err := s.st.DeviceCodeByUserCode(r.Context(), code)
	if err != nil || device.Expired(s.now()) || device.Status != store.DeviceStatusPending {
		d := s.baseData(r, "设备授权")
		d.Data = deviceView{NeedCode: true, UserCode: formatUserCode(code)}
		d.Error = "该用户码无效、已被使用或已过期。"
		s.render(w, r, http.StatusBadRequest, "device", d)
		return
	}
	client, err := s.st.ClientByID(r.Context(), device.ClientID)
	if err != nil || !client.Enabled() {
		s.renderMessage(w, r, http.StatusBadRequest, "设备授权", "", "应用不存在或已停用。")
		return
	}
	d := s.baseData(r, "设备授权")
	d.Data = deviceView{
		UserCode:   formatUserCode(code),
		ClientName: client.Name,
		Scopes:     describeScopes(device.Scope),
	}
	s.render(w, r, http.StatusOK, "device", d)
}

func (s *Server) handleDeviceDecision(w http.ResponseWriter, r *http.Request) {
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
	code := normalizeUserCode(r.PostFormValue("user_code"))
	if code == "" {
		s.renderMessage(w, r, http.StatusBadRequest, "设备授权", "", "用户码格式不正确。")
		return
	}
	device, err := s.st.DeviceCodeByUserCode(r.Context(), code)
	if err != nil || device.Expired(s.now()) || device.Status != store.DeviceStatusPending {
		s.renderMessage(w, r, http.StatusBadRequest, "设备授权", "", "该用户码无效、已被使用或已过期。")
		return
	}
	if r.PostFormValue("action") == "deny" {
		if err := s.st.DenyDeviceCode(r.Context(), code, s.now()); err != nil {
			s.log.Warn("deny device code", "error", err)
		}
		s.audit(r, store.AuditEvent{Event: store.EventDeviceDenied, Outcome: store.OutcomeDenied,
			UserID: state.User.ID, Email: state.User.Email, Detail: device.ClientID})
		s.renderMessage(w, r, http.StatusOK, "已拒绝授权", "设备不会获得访问权限。", "")
		return
	}
	if _, err := s.st.ApproveDeviceCode(r.Context(), code, state.User.ID, s.now()); err != nil {
		s.log.Error("approve device code", "error", err)
		s.renderMessage(w, r, http.StatusBadRequest, "设备授权", "", "用户码已失效，请重新发起设备登录。")
		return
	}
	if err := s.st.UpsertConsent(r.Context(), state.User.ID, device.ClientID, device.Scope, s.now()); err != nil {
		s.log.Warn("store device consent", "error", err)
	}
	s.audit(r, store.AuditEvent{Event: store.EventDeviceApproved, Outcome: store.OutcomeSuccess,
		UserID: state.User.ID, Email: state.User.Email, Detail: device.ClientID})
	s.renderMessage(w, r, http.StatusOK, "设备授权成功", "请返回设备，应用会自动完成登录。", "")
}

// grantDeviceCode implements the device_code token grant with RFC 8628 polling
// errors (authorization_pending, slow_down, access_denied, expired_token).
func (s *Server) grantDeviceCode(w http.ResponseWriter, r *http.Request, client store.Client) {
	raw := r.PostFormValue("device_code")
	if raw == "" {
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_request", "缺少 device_code")
		return
	}
	now := s.now()
	hash := auth.HashToken(raw)
	device, err := s.st.DeviceCodeByDeviceHash(r.Context(), hash)
	if err != nil {
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_grant", "device_code 无效")
		return
	}
	if device.ClientID != client.ClientID {
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_grant", "device_code 与客户端不匹配")
		return
	}
	if device.Expired(now) {
		oauthErrorJSON(w, http.StatusBadRequest, "expired_token", "设备码已过期")
		return
	}

	switch device.Status {
	case store.DeviceStatusDenied:
		oauthErrorJSON(w, http.StatusBadRequest, "access_denied", "用户在设备上拒绝了授权")
	case store.DeviceStatusConsumed:
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_grant", "device_code 已被使用")
	case store.DeviceStatusPending:
		interval := device.Interval
		if interval <= 0 {
			interval = int(s.cfg.DevicePollInterval.Seconds())
		}
		if device.LastPolledAt != 0 && now.Unix() < device.LastPolledAt+int64(interval) {
			next := interval + 5
			if pollErr := s.st.RecordDevicePoll(r.Context(), hash, now, next); pollErr != nil {
				s.log.Warn("record device poll", "error", pollErr)
			}
			oauthErrorJSON(w, http.StatusBadRequest, "slow_down", "轮询过快，请降低频率")
			return
		}
		if pollErr := s.st.RecordDevicePoll(r.Context(), hash, now, interval); pollErr != nil {
			s.log.Warn("record device poll", "error", pollErr)
		}
		oauthErrorJSON(w, http.StatusBadRequest, "authorization_pending", "用户尚未完成授权")
	case store.DeviceStatusApproved:
		approved, err := s.st.ConsumeApprovedDeviceCode(r.Context(), hash)
		if err != nil {
			oauthErrorJSON(w, http.StatusBadRequest, "invalid_grant", "device_code 不可用")
			return
		}
		user, err := s.st.UserByID(r.Context(), approved.UserID)
		if err != nil || user.Status != store.UserStatusActive {
			oauthErrorJSON(w, http.StatusBadRequest, "invalid_grant", "账号不可用")
			return
		}
		accessToken, err := s.mintAccessToken(r.Context(), user.ID, client.ClientID, approved.Scope)
		if err != nil {
			s.log.Error("mint device access token", "error", err)
			oauthErrorJSON(w, http.StatusInternalServerError, "server_error", msgInternal)
			return
		}
		idToken, err := s.buildIDToken(r.Context(), user, client.ClientID, "", approved.Scope, accessToken, approved.ApprovedAt)
		if err != nil {
			s.log.Error("build device id token", "error", err)
			oauthErrorJSON(w, http.StatusInternalServerError, "server_error", msgInternal)
			return
		}
		resp := tokenResponse{
			AccessToken: accessToken,
			TokenType:   "Bearer",
			ExpiresIn:   int64(s.cfg.AccessTokenTTL.Seconds()),
			IDToken:     idToken,
			Scope:       approved.Scope,
		}
		if scopeContains(approved.Scope, scopeOffline) {
			refreshRaw, refreshErr := s.newRefreshToken(r.Context(), user.ID, client.ClientID,
				approved.Scope, "", approved.ApprovedAt, "")
			if refreshErr != nil {
				s.log.Error("mint device refresh token", "error", refreshErr)
				oauthErrorJSON(w, http.StatusInternalServerError, "server_error", msgInternal)
				return
			}
			resp.RefreshToken = refreshRaw
		}
		s.metrics.Inc("oidc_token_total", "grant", "device_code", "result", "success")
		s.audit(r, store.AuditEvent{Event: store.EventDeviceToken, Outcome: store.OutcomeSuccess,
			UserID: user.ID, Email: user.Email, Detail: client.ClientID})
		writeTokenResponse(w, resp)
	default:
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_grant", "device_code 状态异常")
	}
}
