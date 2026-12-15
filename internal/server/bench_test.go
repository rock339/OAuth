package server

import (
	"context"
	"crypto/sha256"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"testing"

	"authsvc/internal/auth"
	"authsvc/internal/config"
	"authsvc/internal/store"
)

// HTTP benchmarks for the provider's hot paths. These run against a real
// DB-backed server (MaxOpenConns=1 + WAL, TestParams Argon2) so the numbers
// reflect production behaviour, not stubs.
//
// The per-IP token limiter is raised well above b.N in each bench so it never
// throttles the measurement. Everything else is left at defaults.

func benchConfig() func(*config.Config) {
	return func(c *config.Config) {
		c.TokenIPCapacity = 1 << 30
	}
}

var benchCSRF = regexp.MustCompile(`name="csrf_token" value="([0-9a-f]{64})"`)

func benchQuery(location, key string) string {
	u, err := url.Parse(location)
	if err != nil {
		return ""
	}
	return u.Query().Get(key)
}

// benchOIDCEnv sets up a logged-in user with granted consent and a
// confidential client, ready for the authorize/token flow.
func benchOIDCEnv(b *testing.B) *testEnv {
	b.Helper()
	env := newTestEnvWith(b, benchConfig())
	ctx := context.Background()

	secretSum := sha256.Sum256([]byte(testClientSecret))
	client := store.Client{
		ClientID:               testClientID,
		Name:                   "duebook-bench",
		Type:                   store.ClientTypeConfidential,
		SecretHash:             secretSum[:],
		RedirectURIs:           []string{testRedirectURI},
		PostLogoutRedirectURIs: []string{testLogoutURI},
		AllowedScopes:          []string{"openid", "profile", "email", "offline_access"},
	}
	if err := env.st.CreateClient(ctx, client, env.clock.Now()); err != nil {
		b.Fatalf("create client: %v", err)
	}

	hash, err := auth.Hash("flannel-orbit-71", auth.TestParams)
	if err != nil {
		b.Fatalf("hash: %v", err)
	}
	user, err := env.st.CreateUser(ctx, store.User{
		Email:        "bench@example.com",
		PasswordHash: hash,
		Status:       "",
	}, env.clock.Now())
	if err != nil {
		b.Fatalf("create user: %v", err)
	}

	// Establish a browser session through the real login flow.
	page := env.request(b, http.MethodGet, "/login", nil, nil)
	csrf := benchCSRF.FindStringSubmatch(page.body)
	if len(csrf) != 2 {
		b.Fatalf("no csrf on login page: %.200s", page.body)
	}
	env.request(b, http.MethodPost, "/login", url.Values{
		"csrf_token": {csrf[1]},
		"email":      {"bench@example.com"},
		"password":   {"flannel-orbit-71"},
	}, nil)

	// Grant consent once so /authorize issues a code directly.
	if err := env.st.UpsertConsent(ctx, user.ID, testClientID, "openid profile email offline_access", env.clock.Now()); err != nil {
		b.Fatalf("upsert consent: %v", err)
	}
	return env
}

// BenchmarkJWKS isolates the /jwks.json handler, which per request reloads the
// signing keys from the database (the suspected hotspot).
func BenchmarkJWKS(b *testing.B) {
	env := benchOIDCEnv(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := env.request(b, http.MethodGet, "/jwks.json", nil, nil)
		if res.status != http.StatusOK {
			b.Fatalf("status = %d", res.status)
		}
	}
}

// BenchmarkDiscovery measures the /.well-known/openid-configuration handler.
func BenchmarkDiscovery(b *testing.B) {
	env := benchOIDCEnv(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := env.request(b, http.MethodGet, "/.well-known/openid-configuration", nil, nil)
		if res.status != http.StatusOK {
			b.Fatalf("status = %d", res.status)
		}
	}
}

// BenchmarkAuthenticatedRead measures a lightweight read that loads the
// session (and now the user in the same query): GET /api/me.
func BenchmarkAuthenticatedRead(b *testing.B) {
	env := benchOIDCEnv(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := env.request(b, http.MethodGet, "/api/me", nil, nil)
		if res.status != http.StatusOK {
			b.Fatalf("status = %d", res.status)
		}
	}
}

// BenchmarkTokenExchange runs the realistic authorize (code issuance) followed
// by POST /token (code exchange, ID-token signing).
func BenchmarkTokenExchange(b *testing.B) {
	env := benchOIDCEnv(b)
	const scope = "openid profile email offline_access"
	const verifier = "verifier-bench-pkce-0123456789abcdefghijklmnopqrstuv"
	challenge := pkcePair(verifier)
	headers := basicAuth(testClientID, testClientSecret)

	authz := func(i int) string {
		return authorizeURL(testClientID, testRedirectURI, scope, "st"+strconv.Itoa(i), "n"+strconv.Itoa(i), challenge)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := env.request(b, http.MethodGet, authz(i), nil, nil)
		if res.status != http.StatusFound {
			b.Fatalf("authorize status = %d body=%s", res.status, res.body)
		}
		code := benchQuery(res.header.Get("Location"), "code")
		if code == "" {
			b.Fatal("no code in redirect")
		}
		tok := env.request(b, http.MethodPost, "/token", url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"redirect_uri":  {testRedirectURI},
			"code_verifier": {verifier},
			"client_id":     {testClientID},
		}, headers)
		if tok.status != http.StatusOK {
			b.Fatalf("token status = %d body=%s", tok.status, tok.body)
		}
	}
}
