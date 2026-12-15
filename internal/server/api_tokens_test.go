package server

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"authsvc/internal/auth"
	"authsvc/internal/store"
)

var apiTokenPattern = regexp.MustCompile(`asv_[A-Za-z0-9_-]{40,}`)

func apiTokenEnv(t *testing.T) *testEnv {
	t.Helper()
	env := newTestEnv(t, nil)
	env.createUser(t, "apitoken@example.com", "flannel-orbit-71", "")
	wantStatus(t, env.login(t, "apitoken@example.com", "flannel-orbit-71"), http.StatusSeeOther, "login")
	return env
}

func TestAPITokenLifecycle(t *testing.T) {
	t.Parallel()
	env := apiTokenEnv(t)
	service := env.createClient(t, store.Client{
		ClientID: "rp_service", Name: "service", Type: store.ClientTypeConfidential,
		AllowedScopes: []string{"openid"},
	}, "service-secret-for-tests")

	page := env.get(t, "/account/api-tokens")
	wantStatus(t, page, http.StatusOK, "api token page")
	csrf := csrfToken(t, page.body)
	created := env.post(t, "/account/api-tokens", url.Values{
		"csrf_token": {csrf},
		"name":       {"deploy script"},
		"days":       {"30"},
		"scopes":     {"profile", "email"},
	})
	wantStatus(t, created, http.StatusOK, "create api token")
	raw := apiTokenPattern.FindString(created.body)
	if raw == "" {
		t.Fatalf("token missing from page: %.400s", created.body)
	}
	if !strings.Contains(created.body, "只显示这一次") {
		t.Fatal("page must warn that the token is shown once")
	}
	if !strings.Contains(created.body, raw[:12]) {
		t.Fatal("token prefix missing from listing")
	}

	info := env.request(t, http.MethodGet, "/userinfo", nil,
		map[string]string{"Authorization": "Bearer " + raw})
	wantStatus(t, info, http.StatusOK, "userinfo with api token")
	if !strings.Contains(info.body, `"email":"apitoken@example.com"`) {
		t.Fatalf("body = %s", info.body)
	}

	introspected := env.request(t, http.MethodPost, "/introspect",
		url.Values{"token": {raw}}, basicAuth(service.ClientID, "service-secret-for-tests"))
	wantStatus(t, introspected, http.StatusOK, "introspect api token")
	payload := mustJSON[map[string]any](t, introspected.body)
	if payload["active"] != true || payload["sub"] == "" {
		t.Fatalf("introspection = %v", payload)
	}
	if payload["scope"] != "profile email" {
		t.Fatalf("scope = %v", payload["scope"])
	}

	tokens, err := env.st.ListAPITokens(t.Context(), mustUserID(t, env))
	if err != nil || len(tokens) != 1 {
		t.Fatalf("tokens = %d err=%v", len(tokens), err)
	}
	csrf = env.csrfFrom(t, "/account/api-tokens")
	revoked := env.post(t, "/account/api-tokens/revoke", url.Values{
		"csrf_token": {csrf},
		"id":         {tokens[0].ID},
	})
	wantStatus(t, revoked, http.StatusSeeOther, "revoke api token")

	wantStatus(t, env.request(t, http.MethodGet, "/userinfo", nil,
		map[string]string{"Authorization": "Bearer " + raw}), http.StatusUnauthorized, "userinfo after revoke")
	after := env.request(t, http.MethodPost, "/introspect",
		url.Values{"token": {raw}}, basicAuth(service.ClientID, "service-secret-for-tests"))
	wantStatus(t, after, http.StatusOK, "introspect revoked token")
	if mustJSON[map[string]any](t, after.body)["active"] != false {
		t.Fatalf("revoked token still active: %s", after.body)
	}
}

func mustUserID(t *testing.T, env *testEnv) string {
	t.Helper()
	user, err := env.st.UserByEmail(t.Context(), "apitoken@example.com")
	if err != nil {
		t.Fatalf("lookup user: %v", err)
	}
	return user.ID
}

func TestAPITokenExpiryAndValidation(t *testing.T) {
	t.Parallel()
	env := apiTokenEnv(t)
	csrf := env.csrfFrom(t, "/account/api-tokens")

	noScopes := env.post(t, "/account/api-tokens", url.Values{
		"csrf_token": {csrf}, "name": {"none"}, "days": {"1"},
	})
	wantStatus(t, noScopes, http.StatusBadRequest, "create without scopes")

	created := env.post(t, "/account/api-tokens", url.Values{
		"csrf_token": {csrf}, "name": {strings.Repeat("n", 60)}, "days": {"1"}, "scopes": {"email"},
	})
	wantStatus(t, created, http.StatusOK, "create short-lived token")
	raw := apiTokenPattern.FindString(created.body)
	if raw == "" {
		t.Fatal("token missing")
	}

	env.clock.Advance(25 * time.Hour)
	wantStatus(t, env.request(t, http.MethodGet, "/userinfo", nil,
		map[string]string{"Authorization": "Bearer " + raw}), http.StatusUnauthorized, "expired api token")
}

func TestIntrospectAccessTokenAndPermissions(t *testing.T) {
	t.Parallel()
	env := apiTokenEnv(t)
	service := env.createClient(t, store.Client{
		ClientID: "rp_introspect", Name: "introspect", Type: store.ClientTypeConfidential,
		AllowedScopes: []string{"openid"},
	}, "introspect-secret")
	public := env.createClient(t, store.Client{
		ClientID: "rp_public", Name: "public", Type: store.ClientTypePublic,
		AllowedScopes: []string{"openid"},
	}, "")

	userID := mustUserID(t, env)
	raw := "access-token-for-introspection"
	if err := env.st.CreateAccessToken(t.Context(), store.AccessToken{
		TokenHash: auth.HashToken(raw),
		UserID:    userID,
		ClientID:  "rp_introspect",
		Scope:     "openid email",
		CreatedAt: env.clock.Now().Unix(),
		ExpiresAt: env.clock.Now().Add(time.Hour).Unix(),
	}); err != nil {
		t.Fatalf("create access token: %v", err)
	}

	res := env.request(t, http.MethodPost, "/introspect", url.Values{"token": {raw}},
		basicAuth(service.ClientID, "introspect-secret"))
	wantStatus(t, res, http.StatusOK, "introspect access token")
	payload := mustJSON[map[string]any](t, res.body)
	if payload["active"] != true || payload["client_id"] != "rp_introspect" {
		t.Fatalf("payload = %v", payload)
	}

	// Public clients and unauthenticated callers may not introspect.
	wantStatus(t, env.request(t, http.MethodPost, "/introspect", url.Values{"token": {raw}},
		basicAuth(public.ClientID, "")), http.StatusUnauthorized, "public client introspection")
	wantStatus(t, env.request(t, http.MethodPost, "/introspect", url.Values{"token": {raw}}, nil),
		http.StatusUnauthorized, "anonymous introspection")

	unknown := env.request(t, http.MethodPost, "/introspect", url.Values{"token": {"nope"}},
		basicAuth(service.ClientID, "introspect-secret"))
	wantStatus(t, unknown, http.StatusOK, "unknown token introspection")
	if mustJSON[map[string]any](t, unknown.body)["active"] != false {
		t.Fatal("unknown token must be inactive")
	}
}

// TestIntrospectRejectsForeignClientToken proves an introspection client can
// only query tokens it issued: a token minted for another client reads inactive
// (A2).
func TestIntrospectRejectsForeignClientToken(t *testing.T) {
	t.Parallel()
	env := apiTokenEnv(t)
	service := env.createClient(t, store.Client{
		ClientID: "rp_introspect2", Name: "introspect2", Type: store.ClientTypeConfidential,
		AllowedScopes: []string{"openid"},
	}, "introspect-secret")
	other := env.createClient(t, store.Client{
		ClientID: "rp_other2", Name: "other2", Type: store.ClientTypeConfidential,
		AllowedScopes: []string{"openid"},
	}, "other-secret")

	userID := mustUserID(t, env)
	raw := "foreign-client-token"
	if err := env.st.CreateAccessToken(t.Context(), store.AccessToken{
		TokenHash: auth.HashToken(raw),
		UserID:    userID,
		ClientID:  "rp_other2",
		Scope:     "openid",
		CreatedAt: env.clock.Now().Unix(),
		ExpiresAt: env.clock.Now().Add(time.Hour).Unix(),
	}); err != nil {
		t.Fatalf("create access token: %v", err)
	}

	// The owning client sees it active; the foreign client does not.
	foreign := env.request(t, http.MethodPost, "/introspect", url.Values{"token": {raw}},
		basicAuth(service.ClientID, "introspect-secret"))
	wantStatus(t, foreign, http.StatusOK, "foreign introspection")
	if mustJSON[map[string]any](t, foreign.body)["active"] != false {
		t.Fatal("foreign client must not introspect a token it did not issue")
	}
	own := env.request(t, http.MethodPost, "/introspect", url.Values{"token": {raw}},
		basicAuth(other.ClientID, "other-secret"))
	wantStatus(t, own, http.StatusOK, "owning introspection")
	if mustJSON[map[string]any](t, own.body)["active"] != true {
		t.Fatal("owning client must introspect its token")
	}
}

func TestAPITokenRevokeOtherUser(t *testing.T) {
	t.Parallel()
	env := apiTokenEnv(t)
	csrf := env.csrfFrom(t, "/account/api-tokens")
	res := env.post(t, "/account/api-tokens/revoke", url.Values{
		"csrf_token": {csrf}, "id": {"at_unknown"},
	})
	wantStatus(t, res, http.StatusNotFound, "revoke unknown token")
}

func TestAccountPageShowsAPITokenCount(t *testing.T) {
	t.Parallel()
	env := apiTokenEnv(t)
	res := env.get(t, "/account")
	wantStatus(t, res, http.StatusOK, "account page")
	if !strings.Contains(res.body, "API 令牌") {
		t.Fatalf("account page missing api token link: %.300s", res.body)
	}
}
