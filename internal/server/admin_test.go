package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"authsvc/internal/store"
)

var secretPattern = regexp.MustCompile(`<p class="ds-code">([^<]{20,})</p>`)

func adminEnv(t *testing.T) (*testEnv, store.User) {
	t.Helper()
	env := newTestEnv(t, nil)
	env.createUser(t, "admin@example.com", "flannel-orbit-71", "")
	env.promote(t, "admin@example.com")
	wantStatus(t, env.login(t, "admin@example.com", "flannel-orbit-71"), http.StatusSeeOther, "admin login")
	user, err := env.st.UserByEmail(context.Background(), "admin@example.com")
	if err != nil {
		t.Fatalf("lookup admin: %v", err)
	}
	return env, user
}

func TestAdminAccessControl(t *testing.T) {
	t.Parallel()
	env, _ := adminEnv(t)
	wantStatus(t, env.get(t, "/admin"), http.StatusOK, "admin dashboard")

	env.createUser(t, "member@example.com", "flannel-orbit-71", "")
	member := newClient(t, env.ts)
	wantStatus(t, env.clientLogin(t, member, "member@example.com", "flannel-orbit-71"), http.StatusSeeOther, "member login")
	forbidden := env.requestWithClient(t, member, http.MethodGet, "/admin", nil, nil)
	wantStatus(t, forbidden, http.StatusForbidden, "non-admin dashboard")
	if !strings.Contains(forbidden.body, "需要管理员权限") {
		t.Fatalf("unexpected body: %.200s", forbidden.body)
	}

	anonymous := newClient(t, env.ts)
	res := env.requestWithClient(t, anonymous, http.MethodGet, "/admin/users", nil, nil)
	wantStatus(t, res, http.StatusSeeOther, "anonymous admin page")
	if !strings.HasPrefix(res.header.Get("Location"), "/login?return_to=") {
		t.Fatalf("location = %q", res.header.Get("Location"))
	}
}

func TestAdminUserLifecycle(t *testing.T) {
	t.Parallel()
	env, admin := adminEnv(t)
	target := env.createUser(t, "target@example.com", "flannel-orbit-71", "")

	list := env.get(t, "/admin/users?q=target")
	wantStatus(t, list, http.StatusOK, "user search")
	if !strings.Contains(list.body, "target@example.com") {
		t.Fatalf("search did not find the user: %.300s", list.body)
	}

	detailPath := "/admin/users/" + target.ID
	detail := env.get(t, detailPath)
	wantStatus(t, detail, http.StatusOK, "user detail")
	csrf := env.csrfFrom(t, detailPath)

	// Disable: existing and future logins are refused.
	wantStatus(t, env.post(t, detailPath+"/status", url.Values{
		"csrf_token": {csrf}, "action": {"disable"},
	}), http.StatusSeeOther, "disable user")
	blocked := newClient(t, env.ts)
	wantStatus(t, env.clientLogin(t, blocked, "target@example.com", "flannel-orbit-71"), http.StatusUnauthorized, "disabled login")

	csrf = env.csrfFrom(t, detailPath)
	wantStatus(t, env.post(t, detailPath+"/status", url.Values{
		"csrf_token": {csrf}, "action": {"enable"},
	}), http.StatusSeeOther, "enable user")

	// Admin-issued reset link.
	csrf = env.csrfFrom(t, detailPath)
	reset := env.post(t, detailPath+"/reset", url.Values{"csrf_token": {csrf}})
	wantStatus(t, reset, http.StatusOK, "admin reset")
	m := secretPattern.FindStringSubmatch(reset.body)
	if len(m) != 2 || !strings.Contains(m[1], "/reset-password?token=") {
		t.Fatalf("reset link missing: %.400s", reset.body)
	}
	link := m[1]
	parsed, err := url.Parse(link)
	if err != nil {
		t.Fatalf("parse reset link: %v", err)
	}
	token := parsed.Query().Get("token")
	page := env.get(t, "/reset-password?token="+url.QueryEscape(token))
	wantStatus(t, page, http.StatusOK, "reset page from admin link")
	wantStatus(t, env.post(t, "/reset-password", url.Values{
		"csrf_token":       {csrfToken(t, page.body)},
		"token":            {token},
		"password":         {"admin-reset-75"},
		"password_confirm": {"admin-reset-75"},
	}), http.StatusOK, "reset via admin link")
	fresh := newClient(t, env.ts)
	wantStatus(t, env.clientLogin(t, fresh, "target@example.com", "admin-reset-75"), http.StatusSeeOther, "login after admin reset")

	// Deleting requires confirmation and removes the account.
	csrf = env.csrfFrom(t, detailPath)
	wantStatus(t, env.post(t, detailPath+"/delete", url.Values{"csrf_token": {csrf}}), http.StatusBadRequest, "delete without confirm")
	wantStatus(t, env.post(t, detailPath+"/delete", url.Values{
		"csrf_token": {csrf}, "confirm": {"yes"},
	}), http.StatusSeeOther, "delete user")
	if _, err := env.st.UserByID(context.Background(), target.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("user still present: %v", err)
	}
	_ = admin
}

func TestAdminCannotDisableSelf(t *testing.T) {
	t.Parallel()
	env, admin := adminEnv(t)
	path := "/admin/users/" + admin.ID
	csrf := env.csrfFrom(t, path)
	res := env.post(t, path+"/status", url.Values{"csrf_token": {csrf}, "action": {"disable"}})
	wantStatus(t, res, http.StatusBadRequest, "self disable")
	if !strings.Contains(res.body, "不能停用自己") {
		t.Fatalf("unexpected body: %.200s", res.body)
	}
}

func TestAdminClientLifecycle(t *testing.T) {
	t.Parallel()
	env, _ := adminEnv(t)
	csrf := env.csrfFrom(t, "/admin/clients/new")

	created := env.post(t, "/admin/clients", url.Values{
		"csrf_token":                {csrf},
		"name":                      {"rp demo"},
		"type":                      {store.ClientTypeConfidential},
		"redirect_uris":             {"https://rp.example/cb"},
		"post_logout_redirect_uris": {"https://rp.example/"},
		"scopes":                    {"openid,email"},
	})
	wantStatus(t, created, http.StatusOK, "create client")
	if !strings.Contains(created.body, "客户端密钥只显示这一次") {
		t.Fatalf("secret was not shown once: %.400s", created.body)
	}
	m := secretPattern.FindStringSubmatch(created.body)
	if len(m) != 2 {
		t.Fatalf("secret not found: %.400s", created.body)
	}
	secret := m[1]

	clients, err := env.st.ListClients(context.Background())
	if err != nil || len(clients) != 1 {
		t.Fatalf("clients = %d err=%v", len(clients), err)
	}
	clientID := clients[0].ClientID
	if !strings.Contains(created.body, clientID) {
		t.Fatal("client id missing from detail page")
	}

	// The new secret authenticates at /token (invalid code proves auth passed).
	authOK := env.request(t, http.MethodPost, "/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {"nope"}, "redirect_uri": {"https://rp.example/cb"},
	}, basicAuth(clientID, secret))
	wantStatus(t, authOK, http.StatusBadRequest, "token with new secret")
	if !strings.Contains(authOK.body, "invalid_grant") {
		t.Fatalf("expected invalid_grant, got %s", authOK.body)
	}

	// Rotate: the new secret replaces the old one.
	csrf = env.csrfFrom(t, "/admin/clients/"+clientID)
	rotated := env.post(t, "/admin/clients/"+clientID+"/secret", url.Values{"csrf_token": {csrf}})
	wantStatus(t, rotated, http.StatusOK, "rotate secret")
	m = secretPattern.FindStringSubmatch(rotated.body)
	if len(m) != 2 || m[1] == secret {
		t.Fatalf("secret was not rotated: %.300s", rotated.body)
	}
	oldSecret := env.request(t, http.MethodPost, "/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {"nope"}, "redirect_uri": {"https://rp.example/cb"},
	}, basicAuth(clientID, secret))
	wantStatus(t, oldSecret, http.StatusUnauthorized, "old secret rejected")

	// Disabling blocks new authorization requests.
	csrf = env.csrfFrom(t, "/admin/clients/"+clientID)
	wantStatus(t, env.post(t, "/admin/clients/"+clientID+"/status", url.Values{
		"csrf_token": {csrf}, "action": {"disable"},
	}), http.StatusSeeOther, "disable client")
	authorize := env.get(t, authorizeURL(clientID, "https://rp.example/cb", "openid", "s", "n", pkcePair(strings.Repeat("v", 43))))
	wantStatus(t, authorize, http.StatusBadRequest, "authorize disabled client")
}

func TestAdminAuditFilters(t *testing.T) {
	t.Parallel()
	env, _ := adminEnv(t)
	env.createUser(t, "audit-target@example.com", "flannel-orbit-71", "")
	badJar := newClient(t, env.ts)
	wantStatus(t, env.clientLogin(t, badJar, "audit-target@example.com", "wrong-password-9"), http.StatusUnauthorized, "failed login")

	res := env.get(t, "/admin/audit?event=auth.login.failure&email=audit-target")
	wantStatus(t, res, http.StatusOK, "audit filter")
	if !strings.Contains(res.body, "auth.login.failure") || !strings.Contains(res.body, "audit-target@example.com") {
		t.Fatalf("filtered audit page missing data: %.500s", res.body)
	}
}

func TestAdminClientValidation(t *testing.T) {
	t.Parallel()
	env, _ := adminEnv(t)
	csrf := env.csrfFrom(t, "/admin/clients/new")
	cases := []struct {
		name string
		form url.Values
		want string
	}{
		{name: "no name", form: url.Values{"redirect_uris": {"https://ok.example/cb"}}, want: "应用名称"},
		{name: "no redirect", form: url.Values{"name": {"x"}}, want: "至少需要"},
		{name: "relative redirect", form: url.Values{"name": {"x"}, "redirect_uris": {"/cb"}}, want: "绝对 URL"},
		{name: "wildcard", form: url.Values{"name": {"x"}, "redirect_uris": {"https://x.example/*"}}, want: "通配符"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			form := tc.form
			form.Set("csrf_token", csrf)
			form.Set("type", store.ClientTypeConfidential)
			res := env.post(t, "/admin/clients", form)
			wantStatus(t, res, http.StatusBadRequest, tc.name)
			if !strings.Contains(res.body, tc.want) {
				t.Fatalf("want %q in body: %.300s", tc.want, res.body)
			}
		})
	}
}
