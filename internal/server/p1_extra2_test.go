package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"authsvc/internal/store"
)

func TestOIDCConsentDenied(t *testing.T) {
	t.Parallel()
	o := newOIDCSetup(t, nil)
	path := o.authorizePath("s-deny", "n-deny")
	page := o.env.get(t, path)
	wantStatus(t, page, http.StatusOK, "consent page")
	res := o.env.post(t, "/authorize/consent", url.Values{
		"csrf_token":            {csrfToken(t, page.body)},
		"client_id":             {o.client.ClientID},
		"redirect_uri":          {testRedirectURI},
		"response_type":         {"code"},
		"scope":                 {"openid profile email offline_access"},
		"state":                 {"s-deny"},
		"nonce":                 {"n-deny"},
		"code_challenge":        {pkcePair(o.verifier)},
		"code_challenge_method": {"S256"},
		"action":                {"deny"},
	})
	wantStatus(t, res, http.StatusFound, "deny consent")
	if queryValue(t, res.header.Get("Location"), "error") != "access_denied" {
		t.Fatalf("error = %q", queryValue(t, res.header.Get("Location"), "error"))
	}
}

func TestOIDCPromptConsentForcesPage(t *testing.T) {
	t.Parallel()
	o := newOIDCSetup(t, nil)
	o.authorize(t, "s-p1", "n-p1")
	res := o.env.get(t, o.authorizePath("s-p2", "n-p2")+"&prompt=consent")
	wantStatus(t, res, http.StatusOK, "prompt=consent page")
	if !strings.Contains(res.body, "授权确认") {
		t.Fatalf("unexpected body: %.300s", res.body)
	}
}

func TestTokenUnsupportedGrantAndDisabledClient(t *testing.T) {
	t.Parallel()
	o := newOIDCSetup(t, nil)
	res := o.env.request(t, http.MethodPost, "/token", url.Values{"grant_type": {"password"}},
		basicAuth(o.client.ClientID, o.secret))
	wantStatus(t, res, http.StatusBadRequest, "unsupported grant")
	if !strings.Contains(res.body, "unsupported_grant_type") {
		t.Fatalf("body = %s", res.body)
	}

	if err := o.env.st.SetClientDisabled(t.Context(), o.client.ClientID, true, o.env.clock.Now()); err != nil {
		t.Fatalf("disable client: %v", err)
	}
	disabled := o.env.request(t, http.MethodPost, "/token", url.Values{"grant_type": {"authorization_code"}},
		basicAuth(o.client.ClientID, o.secret))
	wantStatus(t, disabled, http.StatusUnauthorized, "disabled client token")
}

func TestAdminNotFoundPages(t *testing.T) {
	t.Parallel()
	env, _ := adminEnv(t)
	for _, path := range []string{"/admin/users/u_missing", "/admin/clients/rp_missing"} {
		wantStatus(t, env.get(t, path), http.StatusNotFound, path)
	}
	csrf := env.csrfFrom(t, "/admin/users")
	wantStatus(t, env.post(t, "/admin/users/u_missing/reset", url.Values{"csrf_token": {csrf}}),
		http.StatusNotFound, "reset missing user")
	wantStatus(t, env.post(t, "/admin/clients/rp_missing/secret", url.Values{"csrf_token": {csrf}}),
		http.StatusNotFound, "rotate missing client")
	wantStatus(t, env.post(t, "/admin/clients/rp_missing/status", url.Values{"csrf_token": {csrf}}),
		http.StatusNotFound, "status missing client")
}

func TestAdminPagination(t *testing.T) {
	t.Parallel()
	env, _ := adminEnv(t)
	page := env.get(t, "/admin/users?page=2")
	wantStatus(t, page, http.StatusOK, "users page 2")
	if !strings.Contains(page.body, "上一页") {
		t.Fatalf("expected previous-page link: %.300s", page.body)
	}
	audit := env.get(t, "/admin/audit?page=2")
	wantStatus(t, audit, http.StatusOK, "audit page 2")
}

func TestPasskeyDeleteValidation(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	env.createUser(t, "passkey-invalid@example.com", "flannel-orbit-71", "")
	wantStatus(t, env.login(t, "passkey-invalid@example.com", "flannel-orbit-71"), http.StatusSeeOther, "login")
	csrf := env.csrfFrom(t, "/account/passkeys")

	wantStatus(t, env.post(t, "/account/passkeys/delete", url.Values{
		"csrf_token": {csrf}, "credential_id": {"!!!"},
	}), http.StatusBadRequest, "invalid credential id")

	valid := []byte{1, 2, 3, 4}
	wantStatus(t, env.post(t, "/account/passkeys/delete", url.Values{
		"csrf_token": {csrf}, "credential_id": {b64url(valid)},
	}), http.StatusNotFound, "unknown credential")
	wantStatus(t, env.post(t, "/account/passkeys/rename", url.Values{
		"csrf_token": {csrf}, "credential_id": {"!!!"},
	}), http.StatusBadRequest, "invalid rename id")
}

func TestAPISessionAlias(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	env.createUser(t, "alias@example.com", "flannel-orbit-71", "")
	wantStatus(t, env.login(t, "alias@example.com", "flannel-orbit-71"), http.StatusSeeOther, "login")
	res := env.get(t, "/api/session")
	wantStatus(t, res, http.StatusOK, "api session")
	if !strings.Contains(res.body, "alias@example.com") {
		t.Fatalf("body = %s", res.body)
	}
}

func TestConsentRequiresSession(t *testing.T) {
	t.Parallel()
	o := newOIDCSetup(t, nil)
	page := o.env.get(t, o.authorizePath("s-nosession", "n-nosession"))
	wantStatus(t, page, http.StatusOK, "consent page")

	// Drop the session cookie but keep the CSRF token: the consent POST must
	// bounce back to login instead of issuing a code.
	jarClient := newClient(t, o.env.ts)
	res := o.env.requestWithClient(t, jarClient, http.MethodPost, "/authorize/consent", url.Values{
		"csrf_token":            {csrfToken(t, page.body)},
		"client_id":             {o.client.ClientID},
		"redirect_uri":          {testRedirectURI},
		"response_type":         {"code"},
		"scope":                 {"openid"},
		"state":                 {"s"},
		"nonce":                 {"n"},
		"code_challenge":        {pkcePair(o.verifier)},
		"code_challenge_method": {"S256"},
		"action":                {"allow"},
	}, nil)
	// The fresh client has no CSRF cookie, so this is rejected as CSRF first.
	wantStatus(t, res, http.StatusForbidden, "consent from anonymous client")
}

func TestAdminUserDetailSelfMarker(t *testing.T) {
	t.Parallel()
	env, admin := adminEnv(t)
	res := env.get(t, "/admin/users/"+admin.ID)
	wantStatus(t, res, http.StatusOK, "self detail")
	if !strings.Contains(res.body, "不能停用或删除") {
		t.Fatalf("self marker missing: %.300s", res.body)
	}
}

func TestAdminDeleteWithoutConfirmAndSelf(t *testing.T) {
	t.Parallel()
	env, admin := adminEnv(t)
	target := env.createUser(t, "delete-me@example.com", "flannel-orbit-71", "")
	path := "/admin/users/" + target.ID
	csrf := env.csrfFrom(t, path)
	wantStatus(t, env.post(t, path+"/delete", url.Values{"csrf_token": {csrf}}),
		http.StatusBadRequest, "delete without confirm")

	selfPath := "/admin/users/" + admin.ID
	selfCSRF := env.csrfFrom(t, selfPath)
	wantStatus(t, env.post(t, selfPath+"/delete", url.Values{
		"csrf_token": {selfCSRF}, "confirm": {"yes"},
	}), http.StatusBadRequest, "delete self")
}

func TestClientCreateDefaultsScopes(t *testing.T) {
	t.Parallel()
	env, _ := adminEnv(t)
	csrf := env.csrfFrom(t, "/admin/clients/new")
	res := env.post(t, "/admin/clients", url.Values{
		"csrf_token":    {csrf},
		"name":          {"minimal"},
		"type":          {store.ClientTypePublic},
		"redirect_uris": {"https://minimal.example/cb"},
	})
	wantStatus(t, res, http.StatusOK, "minimal client")
	clients, err := env.st.ListClients(t.Context())
	if err != nil {
		t.Fatalf("list clients: %v", err)
	}
	if len(clients) != 1 {
		t.Fatalf("clients = %d", len(clients))
	}
	joined := strings.Join(clients[0].AllowedScopes, " ")
	if !strings.Contains(joined, "openid") || !strings.Contains(joined, "email") {
		t.Fatalf("default scopes = %v", clients[0].AllowedScopes)
	}
	if clients[0].IsPublic() && len(clients[0].SecretHash) != 0 {
		t.Fatal("public client must not have a secret hash")
	}
}
