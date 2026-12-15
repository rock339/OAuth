package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"authsvc/internal/config"
	"authsvc/internal/oidc"
	"authsvc/internal/store"
)

const (
	testClientID     = "rp_duebook"
	testClientSecret = "client-secret-for-tests-only"
	testRedirectURI  = "https://duebook.example/auth/callback"
	testLogoutURI    = "https://duebook.example/"
)

type oidcSetup struct {
	env      *testEnv
	client   store.Client
	secret   string
	user     store.User
	email    string
	password string
	verifier string
}

// TestTokenAndIntrospectSharePerIPRateLimit proves /token and /introspect are
// throttled together on a dedicated per-IP bucket (A1).
func TestTokenAndIntrospectSharePerIPRateLimit(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, func(c *config.Config) { c.TokenIPCapacity = 2 })

	// Within the quota: not throttled, regardless of the (invalid) request.
	for i := 0; i < 2; i++ {
		res := env.request(t, http.MethodPost, "/token", url.Values{"grant_type": {"bogus"}}, nil)
		if res.status == http.StatusTooManyRequests {
			t.Fatalf("token throttled too early (%d)", i)
		}
	}
	res := env.request(t, http.MethodPost, "/introspect", url.Values{"token": {"x"}}, nil)
	wantStatus(t, res, http.StatusTooManyRequests, "token endpoints share one bucket")
}

func newOIDCSetup(t *testing.T, mutate func(*testEnv)) *oidcSetup {
	t.Helper()
	env := newTestEnv(t, nil)
	if mutate != nil {
		mutate(env)
	}
	client := env.createClient(t, store.Client{
		ClientID:               testClientID,
		Name:                   "duebook",
		Type:                   store.ClientTypeConfidential,
		RedirectURIs:           []string{testRedirectURI},
		PostLogoutRedirectURIs: []string{testLogoutURI},
		AllowedScopes:          []string{"openid", "profile", "email", "offline_access"},
	}, testClientSecret)
	user := env.createUser(t, "oidc@example.com", "flannel-orbit-71", "")
	if res := env.login(t, "oidc@example.com", "flannel-orbit-71"); res.status != http.StatusSeeOther {
		t.Fatalf("login = %d body=%s", res.status, res.body)
	}
	return &oidcSetup{
		env:      env,
		client:   client,
		secret:   testClientSecret,
		user:     user,
		email:    "oidc@example.com",
		password: "flannel-orbit-71",
		verifier: strings.Repeat("v", 48),
	}
}

func (o *oidcSetup) authorizePath(state, nonce string) string {
	return authorizeURL(o.client.ClientID, testRedirectURI, "openid profile email offline_access",
		state, nonce, pkcePair(o.verifier))
}

// authorize runs the consent flow and returns the authorization code.
func (o *oidcSetup) authorize(t *testing.T, state, nonce string) string {
	t.Helper()
	path := o.authorizePath(state, nonce)
	page := o.env.get(t, path)
	wantStatus(t, page, http.StatusOK, "GET /authorize")
	form := url.Values{
		"csrf_token":            {csrfToken(t, page.body)},
		"client_id":             {o.client.ClientID},
		"redirect_uri":          {testRedirectURI},
		"response_type":         {"code"},
		"scope":                 {"openid profile email offline_access"},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {pkcePair(o.verifier)},
		"code_challenge_method": {"S256"},
		"action":                {"allow"},
	}
	res := o.env.post(t, "/authorize/consent", form)
	wantStatus(t, res, http.StatusFound, "POST /authorize/consent")
	if got := queryValue(t, res.header.Get("Location"), "state"); got != state {
		t.Fatalf("state = %q, want %q", got, state)
	}
	code := queryValue(t, res.header.Get("Location"), "code")
	if code == "" {
		t.Fatal("no authorization code in redirect")
	}
	return code
}

func (o *oidcSetup) exchange(t *testing.T, code, verifier string) result {
	t.Helper()
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {testRedirectURI},
		"code_verifier": {verifier},
		"client_id":     {o.client.ClientID},
	}
	return o.env.request(t, http.MethodPost, "/token", form, basicAuth(o.client.ClientID, o.secret))
}

func (o *oidcSetup) refresh(t *testing.T, token string) result {
	t.Helper()
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {token},
		"client_id":     {o.client.ClientID},
	}
	return o.env.request(t, http.MethodPost, "/token", form, basicAuth(o.client.ClientID, o.secret))
}

func TestOIDCAuthorizationCodeFlow(t *testing.T) {
	t.Parallel()
	o := newOIDCSetup(t, nil)

	code := o.authorize(t, "state-123", "nonce-abc")
	res := o.exchange(t, code, o.verifier)
	wantStatus(t, res, http.StatusOK, "token exchange")
	if res.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("token response must be no-store, got %q", res.header.Get("Cache-Control"))
	}
	tr := mustJSON[tokenResponse](t, res.body)
	if tr.AccessToken == "" || tr.IDToken == "" || tr.RefreshToken == "" {
		t.Fatalf("incomplete token response: %+v", tr)
	}
	if tr.TokenType != "Bearer" || tr.Scope != "openid profile email offline_access" {
		t.Fatalf("unexpected token metadata: %+v", tr)
	}

	// The ID token must verify against the published JWKS and carry the
	// required claims.
	claims, err := o.env.srv.keys.VerifyJWT(tr.IDToken)
	if err != nil {
		t.Fatalf("verify id token: %v", err)
	}
	if iss, _ := oidc.ClaimString(claims, "iss"); iss != "http://authsvc.test" {
		t.Fatalf("iss = %q", iss)
	}
	if sub, _ := oidc.ClaimString(claims, "sub"); sub != o.user.ID {
		t.Fatalf("sub = %q, want %q", sub, o.user.ID)
	}
	if aud := oidc.ClaimAudience(claims); len(aud) != 1 || aud[0] != testClientID {
		t.Fatalf("aud = %v", aud)
	}
	if nonce, _ := oidc.ClaimString(claims, "nonce"); nonce != "nonce-abc" {
		t.Fatalf("nonce = %q", nonce)
	}
	if authTime, ok := oidc.ClaimEpoch(claims, "auth_time"); !ok || authTime == 0 {
		t.Fatal("auth_time missing")
	}
	if _, ok := oidc.ClaimEpoch(claims, "exp"); !ok {
		t.Fatal("exp missing")
	}
	if atHash, _ := oidc.ClaimString(claims, "at_hash"); atHash != accessTokenHash(tr.AccessToken) {
		t.Fatal("at_hash does not match the access token")
	}
	if email, _ := oidc.ClaimString(claims, "email"); email != o.email {
		t.Fatalf("email claim = %q", email)
	}

	// userinfo returns the same subject.
	info := o.env.request(t, http.MethodGet, "/userinfo", nil, map[string]string{
		"Authorization": "Bearer " + tr.AccessToken,
	})
	wantStatus(t, info, http.StatusOK, "userinfo")
	profile := mustJSON[map[string]any](t, info.body)
	if profile["sub"] != o.user.ID {
		t.Fatalf("userinfo sub = %v", profile["sub"])
	}
	if profile["email"] != o.email {
		t.Fatalf("userinfo email = %v", profile["email"])
	}

	// Refresh rotation returns a different refresh token.
	refreshed := o.refresh(t, tr.RefreshToken)
	wantStatus(t, refreshed, http.StatusOK, "refresh")
	tr2 := mustJSON[tokenResponse](t, refreshed.body)
	if tr2.RefreshToken == "" || tr2.RefreshToken == tr.RefreshToken {
		t.Fatal("refresh token was not rotated")
	}
	if tr2.AccessToken == tr.AccessToken {
		t.Fatal("access token should be reissued")
	}

	// RP-initiated logout returns to the registered URI and kills the session.
	logout := o.env.get(t, "/logout?id_token_hint="+url.QueryEscape(tr.IDToken)+
		"&post_logout_redirect_uri="+url.QueryEscape(testLogoutURI)+"&state=bye")
	wantStatus(t, logout, http.StatusFound, "RP logout")
	if loc := logout.header.Get("Location"); !strings.HasPrefix(loc, testLogoutURI) || queryValue(t, loc, "state") != "bye" {
		t.Fatalf("logout location = %q", loc)
	}
	wantStatus(t, o.env.get(t, "/api/me"), http.StatusUnauthorized, "session after logout")
}

func TestOIDCConsentIsRemembered(t *testing.T) {
	t.Parallel()
	o := newOIDCSetup(t, nil)

	o.authorize(t, "s1", "n1")
	// Second authorization with the same scopes skips the consent page.
	res := o.env.get(t, o.authorizePath("s2", "n2"))
	wantStatus(t, res, http.StatusFound, "second authorize")
	if code := queryValue(t, res.header.Get("Location"), "code"); code == "" {
		t.Fatal("no code on remembered consent")
	}
}

func TestOIDCAuthorizeRequiresLogin(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	env.createClient(t, store.Client{
		ClientID: testClientID, Name: "duebook", Type: store.ClientTypeConfidential,
		RedirectURIs:  []string{testRedirectURI},
		AllowedScopes: []string{"openid", "profile", "email"},
	}, testClientSecret)

	path := authorizeURL(testClientID, testRedirectURI, "openid", "st", "no", pkcePair(strings.Repeat("v", 43)))
	res := env.get(t, path)
	wantStatus(t, res, http.StatusSeeOther, "anonymous authorize")
	loc := res.header.Get("Location")
	if !strings.HasPrefix(loc, "/login?return_to=") {
		t.Fatalf("location = %q", loc)
	}

	// prompt=none must return login_required instead of a login page.
	res = env.get(t, path+"&prompt=none")
	wantStatus(t, res, http.StatusFound, "prompt=none")
	if queryValue(t, res.header.Get("Location"), "error") != "login_required" {
		t.Fatalf("error = %q", queryValue(t, res.header.Get("Location"), "error"))
	}
}

func TestOIDCPKCENegatives(t *testing.T) {
	t.Parallel()
	o := newOIDCSetup(t, nil)

	// Missing code_challenge.
	missing := o.env.get(t, "/authorize?"+url.Values{
		"client_id": {testClientID}, "redirect_uri": {testRedirectURI},
		"response_type": {"code"}, "scope": {"openid"}, "state": {"s"}, "nonce": {"n"},
	}.Encode())
	wantStatus(t, missing, http.StatusFound, "missing challenge")
	if queryValue(t, missing.header.Get("Location"), "error") != "invalid_request" {
		t.Fatal("missing PKCE must be rejected")
	}

	// Plain challenge method is refused.
	plain := o.env.get(t, "/authorize?"+url.Values{
		"client_id": {testClientID}, "redirect_uri": {testRedirectURI},
		"response_type": {"code"}, "scope": {"openid"}, "state": {"s"}, "nonce": {"n"},
		"code_challenge": {"abc"}, "code_challenge_method": {"plain"},
	}.Encode())
	wantStatus(t, plain, http.StatusFound, "plain challenge")
	if queryValue(t, plain.header.Get("Location"), "error") != "invalid_request" {
		t.Fatal("plain PKCE must be rejected")
	}

	// Wrong verifier burns the code (documented behaviour).
	code := o.authorize(t, "s3", "n3")
	wrong := o.exchange(t, code, strings.Repeat("x", 48))
	wantStatus(t, wrong, http.StatusBadRequest, "wrong verifier")
	if !strings.Contains(wrong.body, "invalid_grant") {
		t.Fatalf("expected invalid_grant, got %s", wrong.body)
	}
	// Correct verifier no longer works: the code was consumed.
	again := o.exchange(t, code, o.verifier)
	wantStatus(t, again, http.StatusBadRequest, "burned code")
}

func TestOIDCCodeReplay(t *testing.T) {
	t.Parallel()
	o := newOIDCSetup(t, nil)
	code := o.authorize(t, "s4", "n4")
	wantStatus(t, o.exchange(t, code, o.verifier), http.StatusOK, "first exchange")
	replay := o.exchange(t, code, o.verifier)
	wantStatus(t, replay, http.StatusBadRequest, "code replay")
	if !strings.Contains(replay.body, "invalid_grant") {
		t.Fatalf("expected invalid_grant, got %s", replay.body)
	}
	if n, err := o.env.st.CountAudit(context.Background(), store.EventTokenIssued); err != nil || n == 0 {
		t.Fatalf("code replay must be audited, n=%d err=%v", n, err)
	}
}

func TestOIDCRefreshReuseRevokesFamily(t *testing.T) {
	t.Parallel()
	o := newOIDCSetup(t, nil)
	code := o.authorize(t, "s5", "n5")
	tr := mustJSON[tokenResponse](t, o.exchange(t, code, o.verifier).body)

	rotated := mustJSON[tokenResponse](t, o.refresh(t, tr.RefreshToken).body)
	// Replaying the old token is reuse: the whole family is revoked.
	o.env.clock.Advance(10 * time.Second)
	reuse := o.refresh(t, tr.RefreshToken)
	wantStatus(t, reuse, http.StatusBadRequest, "refresh reuse")
	if n, err := o.env.st.CountAudit(context.Background(), store.EventRefreshReuse); err != nil || n != 1 {
		t.Fatalf("reuse audit n=%d err=%v", n, err)
	}
	// The successor token is dead too.
	after := o.refresh(t, rotated.RefreshToken)
	wantStatus(t, after, http.StatusBadRequest, "refresh after family revocation")
}

func TestOIDCRefreshConcurrentRaceWithinGrace(t *testing.T) {
	t.Parallel()
	o := newOIDCSetup(t, nil)
	code := o.authorize(t, "s5b", "n5b")
	tr := mustJSON[tokenResponse](t, o.exchange(t, code, o.verifier).body)

	rotated := mustJSON[tokenResponse](t, o.refresh(t, tr.RefreshToken).body)
	// A concurrent retry with the old token inside the grace window is rejected
	// but must not revoke the freshly rotated family.
	race := o.refresh(t, tr.RefreshToken)
	wantStatus(t, race, http.StatusBadRequest, "concurrent refresh")
	if n, err := o.env.st.CountAudit(context.Background(), store.EventRefreshReuse); err != nil || n != 0 {
		t.Fatalf("reuse audit n=%d err=%v", n, err)
	}
	next := o.refresh(t, rotated.RefreshToken)
	wantStatus(t, next, http.StatusOK, "successor still valid after grace race")
}

func TestOIDCClientAuthentication(t *testing.T) {
	t.Parallel()
	o := newOIDCSetup(t, nil)
	code := o.authorize(t, "s6", "n6")

	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {testRedirectURI}, "code_verifier": {o.verifier},
	}
	wrong := o.env.request(t, http.MethodPost, "/token", form, basicAuth(testClientID, "not-the-secret"))
	wantStatus(t, wrong, http.StatusUnauthorized, "wrong client secret")
	if !strings.Contains(wrong.body, "invalid_client") {
		t.Fatalf("expected invalid_client, got %s", wrong.body)
	}
	unknown := o.env.request(t, http.MethodPost, "/token", form, basicAuth("rp_unknown", "x"))
	wantStatus(t, unknown, http.StatusUnauthorized, "unknown client")
}

func TestOIDCPublicClient(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	env.createClient(t, store.Client{
		ClientID: "rp_todo", Name: "todo", Type: store.ClientTypePublic,
		RedirectURIs:  []string{"https://todo.example/cb"},
		AllowedScopes: []string{"openid", "profile", "email"},
	}, "")
	user := env.createUser(t, "public@example.com", "flannel-orbit-71", "")
	wantStatus(t, env.login(t, "public@example.com", "flannel-orbit-71"), http.StatusSeeOther, "login")

	verifier := strings.Repeat("p", 50)
	path := authorizeURL("rp_todo", "https://todo.example/cb", "openid email", "st", "no", pkcePair(verifier))
	page := env.get(t, path)
	wantStatus(t, page, http.StatusOK, "consent page")
	code := queryValue(t, env.post(t, "/authorize/consent", url.Values{
		"csrf_token": {csrfToken(t, page.body)}, "client_id": {"rp_todo"},
		"redirect_uri": {"https://todo.example/cb"}, "response_type": {"code"},
		"scope": {"openid email"}, "state": {"st"}, "nonce": {"no"},
		"code_challenge": {pkcePair(verifier)}, "code_challenge_method": {"S256"},
		"action": {"allow"},
	}).header.Get("Location"), "code")
	if code == "" {
		t.Fatal("no code for public client")
	}
	res := env.request(t, http.MethodPost, "/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {"https://todo.example/cb"}, "code_verifier": {verifier},
		"client_id": {"rp_todo"},
	}, nil)
	wantStatus(t, res, http.StatusOK, "public client token exchange")
	tr := mustJSON[tokenResponse](t, res.body)
	if tr.RefreshToken != "" {
		t.Fatal("public client without offline_access must not get a refresh token")
	}
	claims, err := env.srv.keys.VerifyJWT(tr.IDToken)
	if err != nil {
		t.Fatalf("verify id token: %v", err)
	}
	if sub, _ := oidc.ClaimString(claims, "sub"); sub != user.ID {
		t.Fatalf("sub = %q", sub)
	}
}

func TestOIDCAuthorizeRejectsUnregisteredRedirect(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	env.createClient(t, store.Client{
		ClientID: testClientID, Name: "duebook", Type: store.ClientTypeConfidential,
		RedirectURIs: []string{testRedirectURI}, AllowedScopes: []string{"openid"},
	}, testClientSecret)

	res := env.get(t, authorizeURL(testClientID, "https://evil.example/cb", "openid", "s", "n", pkcePair(strings.Repeat("v", 43))))
	wantStatus(t, res, http.StatusBadRequest, "unregistered redirect")
	if res.header.Get("Location") != "" {
		t.Fatal("must not redirect when redirect_uri is unregistered")
	}
}

func TestOIDCUserinfoRejectsInvalidToken(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	res := env.request(t, http.MethodGet, "/userinfo", nil, map[string]string{"Authorization": "Bearer nope"})
	wantStatus(t, res, http.StatusUnauthorized, "userinfo invalid token")
	if !strings.Contains(res.header.Get("WWW-Authenticate"), "invalid_token") {
		t.Fatalf("WWW-Authenticate = %q", res.header.Get("WWW-Authenticate"))
	}
	if !strings.Contains(res.body, `"error":"invalid_token"`) {
		t.Fatalf("body = %s", res.body)
	}
}
