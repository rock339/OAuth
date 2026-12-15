package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"authsvc/internal/auth"
	"authsvc/internal/oidc"
	"authsvc/internal/store"
)

// OIDC scopes understood by the provider.
const (
	scopeOpenID  = "openid"
	scopeProfile = "profile"
	scopeEmail   = "email"
	scopeOffline = "offline_access"
)

// refreshReuseGrace tolerates a second refresh request racing the first one.
// Replays after this window still revoke the whole rotation family.
const refreshReuseGrace = 5 * time.Second

// authorizeParams is the parsed /authorize request, shared with the consent
// form (which round-trips the same values as hidden fields).
type authorizeParams struct {
	ClientID            string
	RedirectURI         string
	ResponseType        string
	Scope               string
	State               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	Prompt              string
	LoginHint           string
}

func parseAuthorizeParams(values url.Values) authorizeParams {
	return authorizeParams{
		ClientID:            values.Get("client_id"),
		RedirectURI:         values.Get("redirect_uri"),
		ResponseType:        values.Get("response_type"),
		Scope:               values.Get("scope"),
		State:               values.Get("state"),
		Nonce:               values.Get("nonce"),
		CodeChallenge:       values.Get("code_challenge"),
		CodeChallengeMethod: values.Get("code_challenge_method"),
		Prompt:              values.Get("prompt"),
		LoginHint:           values.Get("login_hint"),
	}
}

// formField is a hidden input rendered on the consent page.
type formField struct {
	Name  string
	Value string
}

func (p authorizeParams) fields() []formField {
	return []formField{
		{"client_id", p.ClientID},
		{"redirect_uri", p.RedirectURI},
		{"response_type", p.ResponseType},
		{"scope", p.Scope},
		{"state", p.State},
		{"nonce", p.Nonce},
		{"code_challenge", p.CodeChallenge},
		{"code_challenge_method", p.CodeChallengeMethod},
		{"prompt", p.Prompt},
		{"login_hint", p.LoginHint},
	}
}

func (p authorizeParams) query() url.Values {
	return url.Values{
		"client_id":             {p.ClientID},
		"redirect_uri":          {p.RedirectURI},
		"response_type":         {p.ResponseType},
		"scope":                 {p.Scope},
		"state":                 {p.State},
		"nonce":                 {p.Nonce},
		"code_challenge":        {p.CodeChallenge},
		"code_challenge_method": {p.CodeChallengeMethod},
		"prompt":                {p.Prompt},
		"login_hint":            {p.LoginHint},
	}
}

func (s *Server) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	p := parseAuthorizeParams(r.URL.Query())

	client, ok := s.resolveAuthorizeClient(w, r, p)
	if !ok {
		return
	}
	if code, desc, ok := validateAuthorizeParams(client, p); !ok {
		redirectError(w, r, p.RedirectURI, p.State, code, desc)
		return
	}

	state, signedIn := s.currentSession(r)
	if !signedIn || strings.Contains(p.Prompt, "login") {
		if p.Prompt == "none" {
			redirectError(w, r, p.RedirectURI, p.State, "login_required", "用户尚未登录")
			return
		}
		target := "/login?return_to=" + url.QueryEscape(r.URL.RequestURI())
		if p.LoginHint != "" {
			target += "&email=" + url.QueryEscape(p.LoginHint)
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
		return
	}

	covered := false
	if granted, err := s.st.ConsentScope(r.Context(), state.User.ID, client.ClientID); err == nil {
		covered = scopeCovers(granted, p.Scope)
	}
	if p.Prompt == "consent" || !covered {
		if p.Prompt == "none" {
			redirectError(w, r, p.RedirectURI, p.State, "consent_required", "需要用户确认授权")
			return
		}
		s.renderConsent(w, r, client, p)
		return
	}
	s.issueCodeAndRedirect(w, r, client, state, p)
}

// resolveAuthorizeClient validates the client and redirect_uri. Failures here
// must never redirect, otherwise the endpoint becomes an open redirector.
func (s *Server) resolveAuthorizeClient(w http.ResponseWriter, r *http.Request, p authorizeParams) (store.Client, bool) {
	if p.ClientID == "" {
		s.renderError(w, r, http.StatusBadRequest, "缺少 client_id。")
		return store.Client{}, false
	}
	client, err := s.st.ClientByID(r.Context(), p.ClientID)
	if err != nil || !client.Enabled() {
		s.renderError(w, r, http.StatusBadRequest, "客户端不存在或已停用。")
		return store.Client{}, false
	}
	if p.RedirectURI == "" || !client.AllowsRedirect(p.RedirectURI) {
		s.renderError(w, r, http.StatusBadRequest, "redirect_uri 未在客户端注册。")
		return store.Client{}, false
	}
	return client, true
}

// validateAuthorizeParams returns the OAuth error code to redirect with.
func validateAuthorizeParams(client store.Client, p authorizeParams) (code, description string, ok bool) {
	if p.ResponseType != "code" {
		return "unsupported_response_type", "仅支持 response_type=code", false
	}
	if p.State == "" {
		return "invalid_request", "state 必填", false
	}
	if p.Nonce == "" {
		return "invalid_request", "nonce 必填（OpenID Connect 要求）", false
	}
	if !scopeContains(p.Scope, scopeOpenID) {
		return "invalid_scope", "scope 必须包含 openid", false
	}
	if !client.AllowsScope(p.Scope) {
		return "invalid_scope", "请求的 scope 未在客户端注册", false
	}
	if p.CodeChallenge == "" {
		return "invalid_request", "必须使用 PKCE（code_challenge）", false
	}
	if p.CodeChallengeMethod != "S256" {
		return "invalid_request", "code_challenge_method 必须为 S256", false
	}
	return "", "", true
}

type consentScope struct {
	Name        string
	Description string
}

type consentView struct {
	ClientName string
	Scopes     []consentScope
	Fields     []formField
}

func describeScopes(scope string) []consentScope {
	descriptions := map[string]string{
		scopeOpenID:  "确认你的身份（必需）",
		scopeProfile: "读取你的显示名称",
		scopeEmail:   "读取你的邮箱与验证状态",
		scopeOffline: "在你离线时保持登录（刷新令牌）",
	}
	var out []consentScope
	for _, s := range strings.Fields(scope) {
		desc, known := descriptions[s]
		if !known {
			desc = "未知权限"
		}
		out = append(out, consentScope{Name: s, Description: desc})
	}
	return out
}

func (s *Server) renderConsent(w http.ResponseWriter, r *http.Request, client store.Client, p authorizeParams) {
	d := s.baseData(r, "授权确认")
	d.Data = consentView{
		ClientName: client.Name,
		Scopes:     describeScopes(p.Scope),
		Fields:     p.fields(),
	}
	s.render(w, r, http.StatusOK, "consent", d)
}

func (s *Server) handleConsentSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, msgInvalidInput)
		return
	}
	p := parseAuthorizeParams(r.PostForm)
	client, ok := s.resolveAuthorizeClient(w, r, p)
	if !ok {
		return
	}
	if !s.verifyCSRF(r) {
		s.renderError(w, r, http.StatusForbidden, msgCSRF)
		return
	}
	if code, desc, valid := validateAuthorizeParams(client, p); !valid {
		redirectError(w, r, p.RedirectURI, p.State, code, desc)
		return
	}
	state, signedIn := s.currentSession(r)
	if !signedIn {
		target := "/authorize?" + p.query().Encode()
		http.Redirect(w, r, "/login?return_to="+url.QueryEscape(target), http.StatusSeeOther)
		return
	}
	if r.PostFormValue("action") == "deny" {
		s.audit(r, store.AuditEvent{Event: store.EventConsent, Outcome: store.OutcomeDenied,
			UserID: state.User.ID, Email: state.User.Email, Detail: "denied " + client.ClientID})
		redirectError(w, r, p.RedirectURI, p.State, "access_denied", "用户拒绝授权")
		return
	}
	if err := s.st.UpsertConsent(r.Context(), state.User.ID, client.ClientID, p.Scope, s.now()); err != nil {
		s.log.Error("upsert consent", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	s.audit(r, store.AuditEvent{Event: store.EventConsent, Outcome: store.OutcomeSuccess,
		UserID: state.User.ID, Email: state.User.Email, Detail: client.ClientID + " scope=" + p.Scope})
	s.issueCodeAndRedirect(w, r, client, state, p)
}

func (s *Server) issueCodeAndRedirect(w http.ResponseWriter, r *http.Request, client store.Client, state *sessionState, p authorizeParams) {
	raw, err := auth.NewToken(auth.TokenBytes)
	if err != nil {
		s.log.Error("generate auth code", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	now := s.now()
	code := store.AuthCode{
		CodeHash:            auth.HashToken(raw),
		ClientID:            client.ClientID,
		UserID:              state.User.ID,
		RedirectURI:         p.RedirectURI,
		Scope:               p.Scope,
		Nonce:               p.Nonce,
		CodeChallenge:       p.CodeChallenge,
		CodeChallengeMethod: p.CodeChallengeMethod,
		AuthTime:            state.Session.CreatedAt,
		SessionID:           state.Session.ID,
		CreatedAt:           now.Unix(),
		ExpiresAt:           now.Add(s.cfg.AuthCodeTTL).Unix(),
	}
	if err := s.st.CreateAuthCode(r.Context(), code); err != nil {
		s.log.Error("store auth code", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	s.audit(r, store.AuditEvent{Event: store.EventAuthorize, Outcome: store.OutcomeSuccess,
		UserID: state.User.ID, Email: state.User.Email, Detail: client.ClientID})
	target, err := appendQuery(p.RedirectURI, url.Values{"code": {raw}, "state": {p.State}})
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "redirect_uri 无效。")
		return
	}
	http.Redirect(w, r, target, http.StatusFound)
}

// ----- token endpoint -----

// limitTokenIP throttles per-IP traffic on the OAuth token and introspection
// endpoints. They have no browser session and are prime brute-force targets
// (client secrets, refresh tokens), so they get their own bucket.
func (s *Server) limitTokenIP(w http.ResponseWriter, r *http.Request) bool {
	if ok, wait := s.tokenIP.Allow("ip:" + s.clientIP(r)); !ok {
		s.metrics.Inc("rate_limit_total", "scope", "token_ip")
		if sec := int(wait.Seconds()); sec >= 1 {
			w.Header().Set("Retry-After", strconv.Itoa(sec))
		}
		oauthErrorJSON(w, http.StatusTooManyRequests, "slow_down", "请求过于频繁，请稍后再试")
		return false
	}
	return true
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	if !s.limitTokenIP(w, r) {
		return
	}
	if err := r.ParseForm(); err != nil {
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_request", "请求体无法解析")
		return
	}
	client, ok := s.authenticateClient(r)
	if !ok {
		s.metrics.Inc("oidc_token_total", "grant", "unknown", "result", "invalid_client")
		oauthErrorJSON(w, http.StatusUnauthorized, "invalid_client", "客户端认证失败")
		return
	}
	switch r.PostFormValue("grant_type") {
	case "authorization_code":
		s.grantAuthorizationCode(w, r, client)
	case "refresh_token":
		s.grantRefreshToken(w, r, client)
	case deviceGrantType:
		s.grantDeviceCode(w, r, client)
	default:
		s.metrics.Inc("oidc_token_total", "grant", "unsupported", "result", "error")
		oauthErrorJSON(w, http.StatusBadRequest, "unsupported_grant_type", "仅支持 authorization_code、refresh_token 与设备码授权")
	}
}

// authenticateClient implements client_secret_basic, client_secret_post and
// the public-client (no secret) mode.
func (s *Server) authenticateClient(r *http.Request) (store.Client, bool) {
	clientID, secret, viaBasic := basicCredentials(r)
	if !viaBasic {
		clientID = r.PostFormValue("client_id")
		secret = r.PostFormValue("client_secret")
	}
	if clientID == "" {
		return store.Client{}, false
	}
	client, err := s.st.ClientByID(r.Context(), clientID)
	if err != nil || !client.Enabled() {
		return store.Client{}, false
	}
	if client.IsPublic() {
		return client, true
	}
	if secret == "" || len(client.SecretHash) == 0 {
		return store.Client{}, false
	}
	sum := sha256.Sum256([]byte(secret))
	return client, subtle.ConstantTimeCompare(sum[:], client.SecretHash) == 1
}

// basicCredentials decodes HTTP Basic client credentials. RFC 6749 requires the
// id/secret to be form-urlencoded before base64, so try decoding and fall back
// to the raw value.
func basicCredentials(r *http.Request) (clientID, secret string, ok bool) {
	rawID, rawSecret, hasBasic := r.BasicAuth()
	if !hasBasic {
		return "", "", false
	}
	if decoded, err := url.QueryUnescape(rawID); err == nil {
		rawID = decoded
	}
	if decoded, err := url.QueryUnescape(rawSecret); err == nil {
		rawSecret = decoded
	}
	return rawID, rawSecret, true
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope"`
}

func (s *Server) grantAuthorizationCode(w http.ResponseWriter, r *http.Request, client store.Client) {
	codeRaw := r.PostFormValue("code")
	if codeRaw == "" {
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_request", "缺少 code")
		return
	}
	code, err := s.st.ConsumeAuthCode(r.Context(), auth.HashToken(codeRaw), s.now())
	switch {
	case errors.Is(err, store.ErrNotFound):
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_grant", "授权码无效或已过期")
		return
	case errors.Is(err, store.ErrAlreadyUsed):
		// Replay of a consumed code: treat as a security event.
		s.audit(r, store.AuditEvent{Event: store.EventTokenIssued, Outcome: store.OutcomeDenied,
			Detail: "code replay for client " + client.ClientID})
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_grant", "授权码已被使用")
		return
	case err != nil:
		s.log.Error("consume auth code", "error", err)
		oauthErrorJSON(w, http.StatusInternalServerError, "server_error", msgInternal)
		return
	}
	if code.Expired(s.now()) {
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_grant", "授权码已过期")
		return
	}
	if code.ClientID != client.ClientID {
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_grant", "授权码与客户端不匹配")
		return
	}
	if r.PostFormValue("redirect_uri") != code.RedirectURI {
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_grant", "redirect_uri 与授权请求不一致")
		return
	}
	if !verifyPKCE(r.PostFormValue("code_verifier"), code.CodeChallenge) {
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_grant", "code_verifier 校验失败")
		return
	}
	user, err := s.st.UserByID(r.Context(), code.UserID)
	if err != nil || user.Status != store.UserStatusActive {
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_grant", "账号不可用")
		return
	}

	accessToken, err := s.mintAccessToken(r.Context(), user.ID, client.ClientID, code.Scope)
	if err != nil {
		s.log.Error("mint access token", "error", err)
		oauthErrorJSON(w, http.StatusInternalServerError, "server_error", msgInternal)
		return
	}
	idToken, err := s.buildIDToken(r.Context(), user, client.ClientID, code.Nonce, code.Scope, accessToken, code.AuthTime)
	if err != nil {
		s.log.Error("build id token", "error", err)
		oauthErrorJSON(w, http.StatusInternalServerError, "server_error", msgInternal)
		return
	}
	resp := tokenResponse{
		AccessToken: accessToken,
		TokenType:   "Bearer",
		ExpiresIn:   int64(s.cfg.AccessTokenTTL.Seconds()),
		IDToken:     idToken,
		Scope:       code.Scope,
	}
	if scopeContains(code.Scope, scopeOffline) {
		refreshRaw, err := s.newRefreshToken(r.Context(), user.ID, client.ClientID, code.Scope, code.Nonce, code.AuthTime, "")
		if err != nil {
			s.log.Error("mint refresh token", "error", err)
			oauthErrorJSON(w, http.StatusInternalServerError, "server_error", msgInternal)
			return
		}
		resp.RefreshToken = refreshRaw
	}
	s.metrics.Inc("oidc_token_total", "grant", "authorization_code", "result", "success")
	s.audit(r, store.AuditEvent{Event: store.EventTokenIssued, Outcome: store.OutcomeSuccess,
		UserID: user.ID, Email: user.Email, Detail: client.ClientID})
	writeTokenResponse(w, resp)
}

func (s *Server) grantRefreshToken(w http.ResponseWriter, r *http.Request, client store.Client) {
	raw := r.PostFormValue("refresh_token")
	if raw == "" {
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_request", "缺少 refresh_token")
		return
	}
	now := s.now()
	current, err := s.st.RefreshTokenByHash(r.Context(), auth.HashToken(raw))
	switch {
	case errors.Is(err, store.ErrNotFound):
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_grant", "刷新令牌无效")
		return
	case err != nil:
		s.log.Error("read refresh token", "error", err)
		oauthErrorJSON(w, http.StatusInternalServerError, "server_error", msgInternal)
		return
	}
	if current.RevokedAt != 0 {
		// Revoked by logout/password change/disable: reject without claiming a leak.
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_grant", "刷新令牌已失效")
		return
	}
	if current.RotatedAt != 0 {
		// Clients sometimes fire two refreshes concurrently. A replay within the
		// short grace window is treated as that benign race: reject this request
		// but do not burn the freshly rotated family. Older replays are reuse.
		if now.Unix()-current.RotatedAt <= int64(refreshReuseGrace/time.Second) {
			oauthErrorJSON(w, http.StatusBadRequest, "invalid_grant", "刷新令牌正在轮换，请重试")
			return
		}
		s.detectRefreshReuse(r, current, client)
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_grant", "刷新令牌已失效")
		return
	}
	if current.ExpiresAt <= now.Unix() {
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_grant", "刷新令牌已过期")
		return
	}
	if current.ClientID != client.ClientID {
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_grant", "刷新令牌与客户端不匹配")
		return
	}
	user, err := s.st.UserByID(r.Context(), current.UserID)
	if err != nil || user.Status != store.UserStatusActive {
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_grant", "账号不可用")
		return
	}

	nextRaw, err := auth.NewToken(auth.TokenBytes)
	if err != nil {
		s.log.Error("generate refresh token", "error", err)
		oauthErrorJSON(w, http.StatusInternalServerError, "server_error", msgInternal)
		return
	}
	next := store.RefreshToken{
		TokenHash: auth.HashToken(nextRaw),
		FamilyID:  current.FamilyID,
		UserID:    user.ID,
		ClientID:  client.ClientID,
		Scope:     current.Scope,
		Nonce:     current.Nonce,
		AuthTime:  current.AuthTime,
		CreatedAt: now.Unix(),
		ExpiresAt: now.Add(s.cfg.RefreshTokenTTL).Unix(),
	}
	if err := s.st.RotateRefreshToken(r.Context(), current.TokenHash, next, now); err != nil {
		if errors.Is(err, store.ErrAlreadyUsed) {
			// Another request won the rotation race. If it happened inside the
			// grace window, skip reuse detection and keep the family alive.
			latest, readErr := s.st.RefreshTokenByHash(r.Context(), current.TokenHash)
			benignRace := readErr == nil && latest.RevokedAt == 0 && latest.RotatedAt != 0 &&
				now.Unix()-latest.RotatedAt <= int64(refreshReuseGrace/time.Second)
			if !benignRace {
				s.detectRefreshReuse(r, current, client)
			}
		}
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_grant", "刷新令牌不可用")
		return
	}

	accessToken, err := s.mintAccessToken(r.Context(), user.ID, client.ClientID, current.Scope)
	if err != nil {
		s.log.Error("mint access token", "error", err)
		oauthErrorJSON(w, http.StatusInternalServerError, "server_error", msgInternal)
		return
	}
	idToken, err := s.buildIDToken(r.Context(), user, client.ClientID, current.Nonce, current.Scope, accessToken, current.AuthTime)
	if err != nil {
		s.log.Error("build id token", "error", err)
		oauthErrorJSON(w, http.StatusInternalServerError, "server_error", msgInternal)
		return
	}
	s.metrics.Inc("oidc_token_total", "grant", "refresh_token", "result", "success")
	s.audit(r, store.AuditEvent{Event: store.EventRefreshIssued, Outcome: store.OutcomeSuccess,
		UserID: user.ID, Email: user.Email, Detail: client.ClientID})
	writeTokenResponse(w, tokenResponse{
		AccessToken:  accessToken,
		TokenType:    "Bearer",
		ExpiresIn:    int64(s.cfg.AccessTokenTTL.Seconds()),
		IDToken:      idToken,
		RefreshToken: nextRaw,
		Scope:        current.Scope,
	})
}

// detectRefreshReuse revokes the whole rotation family. A rotated token coming
// back means either a leak or a replay, so every descendant is burned.
func (s *Server) detectRefreshReuse(r *http.Request, token store.RefreshToken, client store.Client) {
	if _, err := s.st.RevokeRefreshFamily(r.Context(), token.FamilyID, s.now()); err != nil {
		s.log.Error("revoke refresh family", "error", err)
	}
	s.audit(r, store.AuditEvent{Event: store.EventRefreshReuse, Outcome: store.OutcomeDenied,
		UserID: token.UserID, Detail: "family " + token.FamilyID + " client " + client.ClientID})
	s.log.Warn("refresh token reuse detected",
		"user_id", token.UserID,
		"family_id", token.FamilyID,
		"client_id", client.ClientID,
		"request_id", requestIDFrom(r))
}

func (s *Server) mintAccessToken(ctx context.Context, userID, clientID, scope string) (string, error) {
	raw, err := auth.NewToken(auth.TokenBytes)
	if err != nil {
		return "", err
	}
	now := s.now()
	token := store.AccessToken{
		TokenHash: auth.HashToken(raw),
		UserID:    userID,
		ClientID:  clientID,
		Scope:     scope,
		CreatedAt: now.Unix(),
		ExpiresAt: now.Add(s.cfg.AccessTokenTTL).Unix(),
	}
	if err := s.st.CreateAccessToken(ctx, token); err != nil {
		return "", err
	}
	return raw, nil
}

func (s *Server) newRefreshToken(ctx context.Context, userID, clientID, scope, nonce string, authTime int64, familyID string) (string, error) {
	raw, err := auth.NewToken(auth.TokenBytes)
	if err != nil {
		return "", err
	}
	if familyID == "" {
		if familyID, err = auth.NewToken(18); err != nil {
			return "", err
		}
	}
	now := s.now()
	token := store.RefreshToken{
		TokenHash: auth.HashToken(raw),
		FamilyID:  familyID,
		UserID:    userID,
		ClientID:  clientID,
		Scope:     scope,
		Nonce:     nonce,
		AuthTime:  authTime,
		CreatedAt: now.Unix(),
		ExpiresAt: now.Add(s.cfg.RefreshTokenTTL).Unix(),
	}
	if err := s.st.CreateRefreshToken(ctx, token); err != nil {
		return "", err
	}
	return raw, nil
}

func (s *Server) buildIDToken(ctx context.Context, user store.User, clientID, nonce, scope, accessToken string, authTime int64) (string, error) {
	now := s.now()
	jti, err := auth.NewToken(12)
	if err != nil {
		return "", err
	}
	claims := map[string]any{
		"iss":       s.cfg.Issuer,
		"sub":       user.ID,
		"aud":       clientID,
		"exp":       now.Add(s.cfg.AccessTokenTTL).Unix(),
		"iat":       now.Unix(),
		"auth_time": authTime,
		"jti":       jti,
		"at_hash":   accessTokenHash(accessToken),
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	if scopeContains(scope, scopeEmail) {
		claims["email"] = user.Email
		claims["email_verified"] = user.EmailVerified()
	}
	if scopeContains(scope, scopeProfile) {
		name := user.DisplayName
		if name == "" {
			name = user.Email
		}
		claims["name"] = name
	}
	return s.currentKeys(ctx).SignJWT(claims)
}

func accessTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

func writeTokenResponse(w http.ResponseWriter, tr tokenResponse) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, tr)
}

// verifyPKCE checks S256(verifier) against the stored challenge.
func verifyPKCE(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 || challenge == "" {
		return false
	}
	for _, ch := range verifier {
		switch {
		case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z', ch >= '0' && ch <= '9':
		case ch == '-', ch == '.', ch == '_', ch == '~':
		default:
			return false
		}
	}
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
}

// ----- userinfo -----

func (s *Server) handleUserinfo(w http.ResponseWriter, r *http.Request) {
	raw := bearerToken(r)
	if raw == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="authsvc", error="invalid_token"`)
		oauthErrorJSON(w, http.StatusUnauthorized, "invalid_token", "缺少访问令牌")
		return
	}
	user, scope, ok := s.resolveBearer(r.Context(), raw, s.now())
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer realm="authsvc", error="invalid_token"`)
		oauthErrorJSON(w, http.StatusUnauthorized, "invalid_token", "访问令牌无效或已过期")
		return
	}
	claims := map[string]any{"sub": user.ID}
	if scopeContains(scope, scopeEmail) {
		claims["email"] = user.Email
		claims["email_verified"] = user.EmailVerified()
	}
	if scopeContains(scope, scopeProfile) {
		name := user.DisplayName
		if name == "" {
			name = user.Email
		}
		claims["name"] = name
		claims["updated_at"] = user.UpdatedAt
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, claims)
}

func bearerToken(r *http.Request) string {
	header := r.Header.Get("Authorization")
	scheme, value, found := strings.Cut(header, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(value)
}

// ----- RP-initiated logout -----

func (s *Server) handleRPInitiatedLogout(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	hint := query.Get("id_token_hint")
	postLogout := query.Get("post_logout_redirect_uri")
	stateParam := query.Get("state")

	clientID := ""
	if hint != "" {
		claims, err := s.currentKeys(r.Context()).VerifyJWT(hint)
		if err != nil {
			s.renderError(w, r, http.StatusBadRequest, "id_token_hint 无效。")
			return
		}
		if iss, _ := oidc.ClaimString(claims, "iss"); iss != s.cfg.Issuer {
			s.renderError(w, r, http.StatusBadRequest, "id_token_hint 的 issuer 不匹配。")
			return
		}
		if audiences := oidc.ClaimAudience(claims); len(audiences) > 0 {
			clientID = audiences[0]
		}
	}
	if clientID == "" {
		clientID = query.Get("client_id")
	}

	if postLogout != "" {
		if clientID == "" {
			s.renderError(w, r, http.StatusBadRequest, "缺少 client_id，无法校验登出回调地址。")
			return
		}
		client, err := s.st.ClientByID(r.Context(), clientID)
		if err != nil || !client.AllowsPostLogoutRedirect(postLogout) {
			s.renderError(w, r, http.StatusBadRequest, "post_logout_redirect_uri 未注册。")
			return
		}
	}

	// Without a hint we cannot assume the RP relationship, so ask for an
	// explicit confirmation instead of logging the user out from a bare link.
	if hint == "" {
		if _, ok := s.currentSession(r); !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		d := s.baseData(r, "退出登录")
		d.Notice = "确认退出当前账号？"
		d.Data = struct{ ShowLogoutForm bool }{ShowLogoutForm: true}
		s.render(w, r, http.StatusOK, "message", d)
		return
	}

	if state, ok := s.currentSession(r); ok {
		if err := s.st.RevokeSession(r.Context(), state.Session.ID, s.now()); err != nil {
			s.log.Warn("revoke session on RP logout", "error", err)
		}
		s.audit(r, store.AuditEvent{Event: store.EventRPInitLogout, Outcome: store.OutcomeSuccess,
			UserID: state.User.ID, Email: state.User.Email, Detail: clientID})
	}
	s.clearSessionCookie(w)
	s.rotateCSRF(w)

	if postLogout != "" {
		target, err := appendQuery(postLogout, url.Values{"state": {stateParam}})
		if err != nil {
			s.renderError(w, r, http.StatusBadRequest, "登出回调地址无效。")
			return
		}
		// target comes from a redirect URI registered for this client.
		http.Redirect(w, r, target, http.StatusFound) //nolint:gosec // G710: registered post_logout_redirect_uri
		return
	}
	d := s.baseData(r, "已退出")
	d.Notice = "已安全退出登录。"
	s.render(w, r, http.StatusOK, "message", d)
}
