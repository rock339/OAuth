package server

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"authsvc/internal/config"
	"authsvc/internal/store"
)

var sessionIDPattern = regexp.MustCompile(`name="session_id" value="([^"]+)"`)

func TestSessionRevokeCurrentSession(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	env.createUser(t, "revoke@example.com", "flannel-orbit-71", "")
	wantStatus(t, env.login(t, "revoke@example.com", "flannel-orbit-71"), http.StatusSeeOther, "login")

	page := env.get(t, "/account/sessions")
	wantStatus(t, page, http.StatusOK, "sessions page")
	m := sessionIDPattern.FindStringSubmatch(page.body)
	if len(m) != 2 {
		t.Fatalf("session id missing: %.300s", page.body)
	}
	res := env.post(t, "/account/sessions/revoke", url.Values{
		"csrf_token": {csrfToken(t, page.body)}, "session_id": {m[1]},
	})
	wantStatus(t, res, http.StatusSeeOther, "revoke current")
	if res.header.Get("Location") != "/login" {
		t.Fatalf("location = %q", res.header.Get("Location"))
	}
	wantStatus(t, env.get(t, "/api/me"), http.StatusUnauthorized, "session after revoke")
}

func TestSessionRevokeUnknownSession(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	env.createUser(t, "unknown-session@example.com", "flannel-orbit-71", "")
	wantStatus(t, env.login(t, "unknown-session@example.com", "flannel-orbit-71"), http.StatusSeeOther, "login")
	page := env.get(t, "/account/sessions")
	res := env.post(t, "/account/sessions/revoke", url.Values{
		"csrf_token": {csrfToken(t, page.body)}, "session_id": {"zzzzzzzz"},
	})
	wantStatus(t, res, http.StatusNotFound, "unknown session")
}

func TestPasskeyPageRendersScriptCSP(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	env.createUser(t, "passkey-page@example.com", "flannel-orbit-71", "")
	wantStatus(t, env.login(t, "passkey-page@example.com", "flannel-orbit-71"), http.StatusSeeOther, "login")

	res := env.get(t, "/account/passkeys")
	wantStatus(t, res, http.StatusOK, "passkey page")
	if !strings.Contains(res.body, "注册新的通行密钥") || !strings.Contains(res.body, "/static/auth.js") {
		t.Fatalf("unexpected page: %.400s", res.body)
	}
	if csp := res.header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("passkey page CSP = %q", csp)
	}

	// The login page needs the script too, and keeps everything else strict.
	anon := newClient(t, env.ts)
	loginPage := env.requestWithClient(t, anon, http.MethodGet, "/login", nil, nil)
	if csp := loginPage.header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Fatalf("login CSP = %q", csp)
	}
}

func TestAdminClientsListAndDetail(t *testing.T) {
	t.Parallel()
	env, _ := adminEnv(t)
	client := env.createClient(t, store.Client{
		ClientID: "rp_listed", Name: "listed app", Type: store.ClientTypePublic,
		RedirectURIs:           []string{"https://listed.example/cb"},
		PostLogoutRedirectURIs: []string{"https://listed.example/"},
		AllowedScopes:          []string{"openid", "email"},
	}, "")

	list := env.get(t, "/admin/clients")
	wantStatus(t, list, http.StatusOK, "clients list")
	if !strings.Contains(list.body, "listed app") || !strings.Contains(list.body, "rp_listed") {
		t.Fatalf("client missing from list: %.400s", list.body)
	}

	detail := env.get(t, "/admin/clients/rp_listed")
	wantStatus(t, detail, http.StatusOK, "client detail")
	for _, want := range []string{"https://listed.example/cb", "openid email", "不适用"} {
		if !strings.Contains(detail.body, want) {
			t.Fatalf("detail missing %q: %.500s", want, detail.body)
		}
	}
	// Public clients have no secret to rotate.
	csrf := env.csrfFrom(t, "/admin/clients/rp_listed")
	wantStatus(t, env.post(t, "/admin/clients/rp_listed/secret", url.Values{"csrf_token": {csrf}}),
		http.StatusBadRequest, "rotate public client secret")
	_ = client
}

func TestRPInitiatedLogoutWithoutHint(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	env.createUser(t, "logout-hint@example.com", "flannel-orbit-71", "")
	wantStatus(t, env.login(t, "logout-hint@example.com", "flannel-orbit-71"), http.StatusSeeOther, "login")

	confirm := env.get(t, "/logout")
	wantStatus(t, confirm, http.StatusOK, "logout confirmation")
	if !strings.Contains(confirm.body, "确认退出当前账号") {
		t.Fatalf("unexpected body: %.300s", confirm.body)
	}
	res := env.post(t, "/logout", url.Values{"csrf_token": {csrfToken(t, confirm.body)}})
	wantStatus(t, res, http.StatusSeeOther, "confirmed logout")
	wantStatus(t, env.get(t, "/api/me"), http.StatusUnauthorized, "session after logout")
}

func TestRPInitiatedLogoutInvalidHint(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	wantStatus(t, env.get(t, "/logout?id_token_hint=not-a-jwt"), http.StatusBadRequest, "invalid hint")
	// A valid signature with an unregistered post_logout_redirect_uri.
	o := newOIDCSetup(t, nil)
	code := o.authorize(t, "s-logout", "n-logout")
	tr := mustJSON[tokenResponse](t, o.exchange(t, code, o.verifier).body)
	res := o.env.get(t, "/logout?id_token_hint="+url.QueryEscape(tr.IDToken)+
		"&post_logout_redirect_uri="+url.QueryEscape("https://evil.example/"))
	wantStatus(t, res, http.StatusBadRequest, "unregistered logout uri")
}

func TestVerifyEmailAlreadyVerified(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	wantStatus(t, env.register(t, "verified@example.com", "flannel-orbit-71"), http.StatusSeeOther, "register")
	token := env.mail.tokenFromLast(t)
	wantStatus(t, env.get(t, "/verify-email?token="+url.QueryEscape(token)), http.StatusOK, "verify")

	csrf := env.csrfFrom(t, "/account")
	res := env.post(t, "/account/verify-email", url.Values{"csrf_token": {csrf}})
	wantStatus(t, res, http.StatusOK, "resend after verified")
	if !strings.Contains(res.body, "已经验证") {
		t.Fatalf("unexpected body: %.300s", res.body)
	}
}

func TestPasswordChangeValidation(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	env.createUser(t, "validate@example.com", "flannel-orbit-71", "")
	wantStatus(t, env.login(t, "validate@example.com", "flannel-orbit-71"), http.StatusSeeOther, "login")

	csrf := env.csrfFrom(t, "/account/password")
	cases := []struct {
		name     string
		form     url.Values
		status   int
		contains string
	}{
		{name: "wrong current", status: http.StatusUnauthorized, contains: "当前密码不正确",
			form: url.Values{"current_password": {"wrong-password"}, "new_password": {"another-flannel-72"}, "new_password_confirm": {"another-flannel-72"}}},
		{name: "mismatch", status: http.StatusBadRequest, contains: "不一致",
			form: url.Values{"current_password": {"flannel-orbit-71"}, "new_password": {"another-flannel-72"}, "new_password_confirm": {"another-flannel-73"}}},
		{name: "too short", status: http.StatusBadRequest, contains: "至少 10",
			form: url.Values{"current_password": {"flannel-orbit-71"}, "new_password": {"short"}, "new_password_confirm": {"short"}}},
		{name: "same as current", status: http.StatusBadRequest, contains: "不能与当前密码相同",
			form: url.Values{"current_password": {"flannel-orbit-71"}, "new_password": {"flannel-orbit-71"}, "new_password_confirm": {"flannel-orbit-71"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.form.Set("csrf_token", csrf)
			res := env.post(t, "/account/password", tc.form)
			wantStatus(t, res, tc.status, tc.name)
			if !strings.Contains(res.body, tc.contains) {
				t.Fatalf("want %q in body: %.300s", tc.contains, res.body)
			}
		})
	}
}

func TestAccountPagesRequireSession(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	for _, path := range []string{"/account/password", "/account/sessions", "/account/passkeys"} {
		res := env.get(t, path)
		wantStatus(t, res, http.StatusSeeOther, path)
		if !strings.HasPrefix(res.header.Get("Location"), "/login?return_to=") {
			t.Fatalf("%s location = %q", path, res.header.Get("Location"))
		}
	}
}

func TestForgotPasswordRateLimit(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, func(c *config.Config) {
		c.RegisterIPCapacity = 1
	})
	csrf := env.csrfFrom(t, "/forgot-password")
	body := url.Values{"csrf_token": {csrf}, "email": {"nobody@example.com"}}
	wantStatus(t, env.post(t, "/forgot-password", body), http.StatusOK, "first request")
	res := env.post(t, "/forgot-password", body)
	wantStatus(t, res, http.StatusTooManyRequests, "second request")
	if res.header.Get("Retry-After") == "" {
		t.Fatal("rate limited response must carry Retry-After")
	}
}

func TestAPIMeReturnsRole(t *testing.T) {
	t.Parallel()
	env, _ := adminEnv(t)
	res := env.get(t, "/api/me")
	wantStatus(t, res, http.StatusOK, "api me")
	if !strings.Contains(res.body, `"role":"admin"`) {
		t.Fatalf("role missing: %s", res.body)
	}
}
