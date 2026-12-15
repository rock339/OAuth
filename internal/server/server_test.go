package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"authsvc/internal/auth"
	"authsvc/internal/config"
	"authsvc/internal/store"
)

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type testEnv struct {
	srv    *Server
	st     *store.Store
	clock  *testClock
	ts     *httptest.Server
	client *http.Client
	mail   *captureSender
}

func newTestEnv(t *testing.T, mutate func(*config.Config)) *testEnv {
	t.Helper()
	return newTestEnvWith(t, mutate)
}

func newTestEnvWith(t testing.TB, mutate func(*config.Config), opts ...Option) *testEnv {
	t.Helper()

	cfg := config.Defaults()
	cfg.Issuer = "http://authsvc.test"
	cfg.SessionSecret = []byte("dev-only-session-secret-change-me")
	cfg.Argon2 = auth.TestParams
	if mutate != nil {
		mutate(&cfg)
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("normalize config: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("test config invalid: %v", err)
	}

	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "authsvc.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	clock := &testClock{t: time.Now().UTC().Truncate(time.Second)}
	capture := &captureSender{}
	opts = append([]Option{WithClock(clock.Now), WithArgon2Params(auth.TestParams), WithEmailSender(capture)}, opts...)
	srv, err := New(context.Background(), cfg, st,
		slog.New(slog.NewTextHandler(io.Discard, nil)), opts...)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	return &testEnv{srv: srv, st: st, clock: clock, ts: ts, client: newClient(t, ts), mail: capture}
}

func newClient(t testing.TB, ts *httptest.Server) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	client := &http.Client{
		Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // assert redirects instead of following them
		},
	}
	client.Timeout = 10 * time.Second
	return client
}

type result struct {
	status int
	body   string
	header http.Header
}

func (e *testEnv) request(t testing.TB, method, path string, form url.Values, headers map[string]string) result {
	t.Helper()
	return e.requestWithClient(t, e.client, method, path, form, headers)
}

func (e *testEnv) requestWithClient(t testing.TB, client *http.Client, method, path string, form url.Values, headers map[string]string) result {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(context.Background(), method, e.ts.URL+path, body)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return result{status: res.StatusCode, body: string(raw), header: res.Header}
}

func (e *testEnv) get(t *testing.T, path string) result {
	t.Helper()
	return e.request(t, http.MethodGet, path, nil, nil)
}

func (e *testEnv) post(t *testing.T, path string, form url.Values) result {
	t.Helper()
	return e.request(t, http.MethodPost, path, form, nil)
}

var csrfPattern = regexp.MustCompile(`name="csrf_token" value="([0-9a-f]{64})"`)

func csrfToken(t *testing.T, body string) string {
	t.Helper()
	match := csrfPattern.FindStringSubmatch(body)
	if len(match) != 2 {
		t.Fatalf("csrf token missing from page: %.200s", body)
	}
	return match[1]
}

// createUser inserts an account directly so tests do not depend on the
// registration flow.
func (e *testEnv) createUser(t *testing.T, email, password, status string) store.User {
	t.Helper()
	hash, err := auth.Hash(password, auth.TestParams)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	user, err := e.st.CreateUser(context.Background(), store.User{
		Email:        email,
		PasswordHash: hash,
		Status:       status,
	}, e.clock.Now())
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	return user
}

func (e *testEnv) register(t *testing.T, email, password string) result {
	t.Helper()
	page := e.get(t, "/register")
	if page.status != http.StatusOK {
		t.Fatalf("GET /register = %d", page.status)
	}
	return e.post(t, "/register", url.Values{
		"csrf_token":       {csrfToken(t, page.body)},
		"email":            {email},
		"password":         {password},
		"password_confirm": {password},
	})
}

func (e *testEnv) sessionCookie() string {
	base, err := url.Parse(e.ts.URL)
	if err != nil {
		return ""
	}
	for _, c := range e.client.Jar.Cookies(base) {
		if c.Name == "authsvc_session" {
			return c.Value
		}
	}
	return ""
}

func TestHealthz(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)

	res := env.get(t, "/healthz")
	if res.status != http.StatusOK {
		t.Fatalf("status = %d", res.status)
	}
	if !strings.Contains(res.body, `"status":"ok"`) {
		t.Fatalf("unexpected body: %s", res.body)
	}
	if ct := res.header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("content type = %q", ct)
	}
}

func TestDiscoveryMetadata(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)

	res := env.get(t, "/.well-known/openid-configuration")
	if res.status != http.StatusOK {
		t.Fatalf("status = %d", res.status)
	}
	var meta map[string]any
	if err := json.Unmarshal([]byte(res.body), &meta); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if meta["issuer"] != "http://authsvc.test" {
		t.Fatalf("issuer = %v", meta["issuer"])
	}
	if meta["jwks_uri"] != "http://authsvc.test/jwks.json" {
		t.Fatalf("jwks_uri = %v", meta["jwks_uri"])
	}
	methods, ok := meta["code_challenge_methods_supported"].([]any)
	if !ok || len(methods) != 1 || methods[0] != "S256" {
		t.Fatalf("PKCE methods = %v", meta["code_challenge_methods_supported"])
	}
	// P1 advertises the endpoints that now exist.
	for _, key := range []string{"authorization_endpoint", "token_endpoint", "userinfo_endpoint", "end_session_endpoint"} {
		if _, present := meta[key]; !present {
			t.Fatalf("%s missing from discovery metadata", key)
		}
	}
}

func TestJWKSEndpoint(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)

	res := env.get(t, "/jwks.json")
	if res.status != http.StatusOK {
		t.Fatalf("status = %d", res.status)
	}
	if ct := res.header.Get("Content-Type"); ct != "application/jwk-set+json" {
		t.Fatalf("content type = %q", ct)
	}
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal([]byte(res.body), &doc); err != nil {
		t.Fatalf("invalid jwks: %v", err)
	}
	if len(doc.Keys) != 1 {
		t.Fatalf("want 1 key, got %d", len(doc.Keys))
	}
	key := doc.Keys[0]
	if key["kty"] != "RSA" || key["alg"] != "RS256" {
		t.Fatalf("unexpected key: %v", key)
	}
	if key["kid"] != env.srv.ActiveKID() {
		t.Fatalf("kid mismatch: %v vs %s", key["kid"], env.srv.ActiveKID())
	}
	if _, leaked := key["d"]; leaked {
		t.Fatal("private exponent leaked in JWKS")
	}
}

func TestRegisterCreatesSessionAndAccount(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)

	res := env.register(t, "alice@example.com", "flannel-orbit-71")
	if res.status != http.StatusSeeOther {
		t.Fatalf("register status = %d body=%s", res.status, res.body)
	}
	if loc := res.header.Get("Location"); loc != "/account" {
		t.Fatalf("Location = %q", loc)
	}

	setCookie := res.header.Get("Set-Cookie")
	for _, attr := range []string{"HttpOnly", "SameSite=Lax", "Path=/"} {
		if !strings.Contains(setCookie, attr) {
			t.Fatalf("session cookie missing %s: %s", attr, setCookie)
		}
	}
	if env.sessionCookie() == "" {
		t.Fatal("no session cookie stored")
	}

	account := env.get(t, "/account")
	if account.status != http.StatusOK || !strings.Contains(account.body, "alice@example.com") {
		t.Fatalf("account page = %d", account.status)
	}

	me := env.get(t, "/api/me")
	if me.status != http.StatusOK {
		t.Fatalf("/api/me = %d", me.status)
	}
	var payload struct {
		User struct {
			ID    string `json:"id"`
			Email string `json:"email"`
		} `json:"user"`
		Session struct {
			ID string `json:"id"`
		} `json:"session"`
	}
	if err := json.Unmarshal([]byte(me.body), &payload); err != nil {
		t.Fatalf("decode /api/me: %v", err)
	}
	if payload.User.Email != "alice@example.com" || payload.User.ID == "" || payload.Session.ID == "" {
		t.Fatalf("unexpected payload: %+v", payload)
	}
	if strings.Contains(me.body, "flannel-orbit-71") {
		t.Fatal("password must never appear in an API response")
	}

	user, err := env.st.UserByEmail(context.Background(), "alice@example.com")
	if err != nil {
		t.Fatalf("UserByEmail: %v", err)
	}
	if !strings.HasPrefix(user.PasswordHash, "$argon2id$") {
		t.Fatalf("password not hashed with argon2id: %q", user.PasswordHash)
	}
}

func TestRegisterValidation(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)

	if res := env.get(t, "/register"); res.status != http.StatusOK {
		t.Fatalf("GET /register = %d", res.status)
	}

	cases := []struct {
		name     string
		email    string
		password string
		confirm  string
		status   int
		contains string
	}{
		{name: "short password", email: "bob@example.com", password: "abc123", confirm: "abc123",
			status: http.StatusBadRequest, contains: "至少 10"},
		{name: "mismatch", email: "bob@example.com", password: "flannel-orbit-71", confirm: "flannel-orbit-72",
			status: http.StatusBadRequest, contains: "不一致"},
		{name: "bad email", email: "not-an-email", password: "flannel-orbit-71", confirm: "flannel-orbit-71",
			status: http.StatusBadRequest, contains: "有效的邮箱"},
		{name: "common password", email: "bob@example.com", password: "password123", confirm: "password123",
			status: http.StatusBadRequest, contains: "常见"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			page := env.get(t, "/register")
			res := env.post(t, "/register", url.Values{
				"csrf_token":       {csrfToken(t, page.body)},
				"email":            {tc.email},
				"password":         {tc.password},
				"password_confirm": {tc.confirm},
			})
			if res.status != tc.status || !strings.Contains(res.body, tc.contains) {
				t.Fatalf("status = %d, want %d with %q", res.status, tc.status, tc.contains)
			}
		})
	}
}

func TestRegisterDuplicateInSameServer(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)

	if res := env.register(t, "dave@example.com", "flannel-orbit-71"); res.status != http.StatusSeeOther {
		t.Fatalf("first register = %d", res.status)
	}

	// Drop the session cookie so GET /register renders the form instead of
	// redirecting to /account, then try the same address again.
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	env.client.Jar = jar
	if res := env.register(t, "dave@example.com", "flannel-orbit-71"); res.status != http.StatusConflict {
		t.Fatalf("duplicate register = %d, body=%s", res.status, res.body)
	}
}

func TestLoginFlow(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	env.createUser(t, "login@example.com", "flannel-orbit-71", "")

	page := env.get(t, "/login")
	if page.status != http.StatusOK {
		t.Fatalf("GET /login = %d", page.status)
	}
	token := csrfToken(t, page.body)

	failed := env.post(t, "/login", url.Values{
		"csrf_token": {token}, "email": {"login@example.com"}, "password": {"wrong-password-1"},
	})
	if failed.status != http.StatusUnauthorized {
		t.Fatalf("wrong password status = %d", failed.status)
	}
	if !strings.Contains(failed.body, "邮箱或密码不正确") {
		t.Fatal("login failure message should stay generic")
	}
	if strings.Contains(failed.body, "不存在") {
		t.Fatal("failure page must not reveal whether the account exists")
	}

	ok := env.post(t, "/login", url.Values{
		"csrf_token": {token}, "email": {"login@example.com"}, "password": {"flannel-orbit-71"},
	})
	if ok.status != http.StatusSeeOther || ok.header.Get("Location") != "/account" {
		t.Fatalf("login status = %d location=%q", ok.status, ok.header.Get("Location"))
	}
	if env.sessionCookie() == "" {
		t.Fatal("login did not set a session cookie")
	}

	me := env.get(t, "/api/me")
	if me.status != http.StatusOK {
		t.Fatalf("/api/me after login = %d", me.status)
	}

	ctx := context.Background()
	if n, err := env.st.CountAudit(ctx, store.EventLoginFailure); err != nil || n != 1 {
		t.Fatalf("audit failures = %d err=%v, want 1", n, err)
	}
	if n, err := env.st.CountAudit(ctx, store.EventLoginSuccess); err != nil || n != 1 {
		t.Fatalf("audit successes = %d err=%v, want 1", n, err)
	}
}

func TestUnknownAccountHasSameFailureMessage(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)

	page := env.get(t, "/login")
	res := env.post(t, "/login", url.Values{
		"csrf_token": {csrfToken(t, page.body)}, "email": {"ghost@example.com"}, "password": {"flannel-orbit-71"},
	})
	if res.status != http.StatusUnauthorized {
		t.Fatalf("status = %d", res.status)
	}
	if !strings.Contains(res.body, "邮箱或密码不正确") {
		t.Fatal("unknown account must return the generic message")
	}
	if n, err := env.st.CountAudit(context.Background(), store.EventLoginFailure); err != nil || n != 1 {
		t.Fatalf("unknown-account attempt must be audited, n=%d err=%v", n, err)
	}
}

func TestLoginRotatesSessionAndInvalidatesPrevious(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)

	if res := env.register(t, "rotate@example.com", "flannel-orbit-71"); res.status != http.StatusSeeOther {
		t.Fatalf("register = %d", res.status)
	}
	firstCookie := env.sessionCookie()
	if firstCookie == "" {
		t.Fatal("no cookie after register")
	}

	account := env.get(t, "/account")
	again := env.post(t, "/login", url.Values{
		"csrf_token": {csrfToken(t, account.body)},
		"email":      {"rotate@example.com"},
		"password":   {"flannel-orbit-71"},
	})
	if again.status != http.StatusSeeOther {
		t.Fatalf("second login = %d", again.status)
	}
	secondCookie := env.sessionCookie()
	if secondCookie == firstCookie {
		t.Fatal("session token must rotate on login (session fixation defence)")
	}

	// Replaying the pre-login cookie must fail: that record was revoked.
	replay := newClient(t, env.ts)
	base, err := url.Parse(env.ts.URL)
	if err != nil {
		t.Fatalf("parse base url: %v", err)
	}
	replay.Jar.SetCookies(base, []*http.Cookie{{Name: "authsvc_session", Value: firstCookie, Path: "/"}})
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, env.ts.URL+"/api/me", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	res, err := replay.Do(req)
	if err != nil {
		t.Fatalf("replay request: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("pre-login session replay = %d, want 401", res.StatusCode)
	}
}

func TestCSRFProtection(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	env.createUser(t, "csrf@example.com", "flannel-orbit-71", "")

	page := env.get(t, "/login")
	token := csrfToken(t, page.body)

	missing := env.post(t, "/login", url.Values{
		"email": {"csrf@example.com"}, "password": {"flannel-orbit-71"},
	})
	if missing.status != http.StatusForbidden {
		t.Fatalf("missing token = %d, want 403", missing.status)
	}

	crossOrigin := env.request(t, http.MethodPost, "/login", url.Values{
		"csrf_token": {token}, "email": {"csrf@example.com"}, "password": {"flannel-orbit-71"},
	}, map[string]string{"Origin": "https://evil.example"})
	if crossOrigin.status != http.StatusForbidden {
		t.Fatalf("cross-origin post = %d, want 403", crossOrigin.status)
	}

	wrongToken := env.post(t, "/login", url.Values{
		"csrf_token": {strings.Repeat("a", 64)}, "email": {"csrf@example.com"}, "password": {"flannel-orbit-71"},
	})
	if wrongToken.status != http.StatusForbidden {
		t.Fatalf("forged token = %d, want 403", wrongToken.status)
	}
}

func TestLoginRateLimit(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, func(c *config.Config) {
		c.LoginIPCapacity = 1
		c.LoginAccountCapacity = 10
	})
	env.createUser(t, "limited@example.com", "flannel-orbit-71", "")

	page := env.get(t, "/login")
	token := csrfToken(t, page.body)
	body := url.Values{"csrf_token": {token}, "email": {"limited@example.com"}, "password": {"wrong-password-1"}}

	if first := env.post(t, "/login", body); first.status != http.StatusUnauthorized {
		t.Fatalf("first attempt = %d", first.status)
	}
	second := env.post(t, "/login", body)
	if second.status != http.StatusTooManyRequests {
		t.Fatalf("second attempt = %d, want 429", second.status)
	}
	if second.header.Get("Retry-After") == "" {
		t.Fatal("429 must carry Retry-After")
	}
	if n, err := env.st.CountAudit(context.Background(), store.EventLoginThrottled); err != nil || n < 1 {
		t.Fatalf("throttling must be audited, n=%d err=%v", n, err)
	}
}

func TestAccountLockoutAndRecovery(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, func(c *config.Config) {
		c.AccountLockThreshold = 1
		c.AccountLockDuration = 15 * time.Minute
		c.LoginAccountCapacity = 100
	})
	env.createUser(t, "lock@example.com", "flannel-orbit-71", "")

	page := env.get(t, "/login")
	token := csrfToken(t, page.body)
	if res := env.post(t, "/login", url.Values{
		"csrf_token": {token}, "email": {"lock@example.com"}, "password": {"wrong-password-1"},
	}); res.status != http.StatusUnauthorized {
		t.Fatalf("wrong password = %d", res.status)
	}

	blocked := env.post(t, "/login", url.Values{
		"csrf_token": {token}, "email": {"lock@example.com"}, "password": {"flannel-orbit-71"},
	})
	if blocked.status != http.StatusUnauthorized {
		t.Fatalf("locked account must be refused, got %d", blocked.status)
	}
	if n, err := env.st.CountAudit(context.Background(), store.EventLoginBlocked); err != nil || n != 1 {
		t.Fatalf("lockout must be audited, n=%d err=%v", n, err)
	}

	env.clock.Advance(16 * time.Minute)
	if res := env.post(t, "/login", url.Values{
		"csrf_token": {token}, "email": {"lock@example.com"}, "password": {"flannel-orbit-71"},
	}); res.status != http.StatusSeeOther {
		t.Fatalf("login after lock expiry = %d", res.status)
	}
}

func TestSessionExpiry(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	if res := env.register(t, "expiry@example.com", "flannel-orbit-71"); res.status != http.StatusSeeOther {
		t.Fatalf("register = %d", res.status)
	}
	if res := env.get(t, "/api/me"); res.status != http.StatusOK {
		t.Fatalf("/api/me = %d", res.status)
	}

	env.clock.Advance(13 * time.Hour) // beyond the 12h absolute TTL
	if res := env.get(t, "/api/me"); res.status != http.StatusUnauthorized {
		t.Fatalf("expired session = %d, want 401", res.status)
	}
	if page := env.get(t, "/account"); page.status != http.StatusSeeOther {
		t.Fatalf("expired session page = %d, want redirect", page.status)
	}
}

func TestSessionIdleExpiry(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	if res := env.register(t, "idle@example.com", "flannel-orbit-71"); res.status != http.StatusSeeOther {
		t.Fatalf("register = %d", res.status)
	}
	env.clock.Advance(31 * time.Minute)
	if res := env.get(t, "/api/me"); res.status != http.StatusUnauthorized {
		t.Fatalf("idle-expired session = %d, want 401", res.status)
	}
}

func TestLogout(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	if res := env.register(t, "logout@example.com", "flannel-orbit-71"); res.status != http.StatusSeeOther {
		t.Fatalf("register = %d", res.status)
	}

	account := env.get(t, "/account")
	// GET /account issues a fresh CSRF cookie only if none exists; the token from
	// the page matches the current cookie either way.
	out := env.post(t, "/logout", url.Values{"csrf_token": {csrfToken(t, account.body)}})
	if out.status != http.StatusSeeOther || out.header.Get("Location") != "/login" {
		t.Fatalf("logout = %d location=%q", out.status, out.header.Get("Location"))
	}
	if env.sessionCookie() != "" {
		t.Fatal("logout must clear the session cookie")
	}
	if res := env.get(t, "/api/me"); res.status != http.StatusUnauthorized {
		t.Fatalf("/api/me after logout = %d", res.status)
	}
	if n, err := env.st.CountAudit(context.Background(), store.EventLogout); err != nil || n != 1 {
		t.Fatalf("logout audit n=%d err=%v", n, err)
	}
}

func TestSafeReturnTo(t *testing.T) {
	t.Parallel()

	valid := []string{"/account", "/authorize?client_id=demo&state=abc", "/a/b?x=1#frag"}
	for _, value := range valid {
		if got := safeReturnTo(value); got != value {
			t.Errorf("safeReturnTo(%q) = %q, want unchanged", value, got)
		}
	}
	invalid := []string{
		"", "https://evil.example", "evil.example/path",
		"//evil.example", `/\evil.example`, `/\evil.example/path`,
		"/path\r\nLocation: https://evil.example", "/path\x00",
	}
	for _, value := range invalid {
		if got := safeReturnTo(value); got != "" {
			t.Errorf("safeReturnTo(%q) = %q, want empty", value, got)
		}
	}
}

func TestLoginRejectsBackslashReturnTo(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	password := "correct-horse-battery-71"
	env.createUser(t, "return-to@example.com", password, store.UserStatusActive)

	loginPage := env.get(t, "/login?return_to=%2F%5Cevil.example")
	if loginPage.status != http.StatusOK {
		t.Fatalf("GET /login = %d", loginPage.status)
	}
	res := env.post(t, "/login", url.Values{
		"csrf_token": {csrfToken(t, loginPage.body)},
		"email":      {"return-to@example.com"},
		"password":   {password},
		"return_to":  {`/\evil.example`},
	})
	if res.status != http.StatusSeeOther {
		t.Fatalf("POST /login = %d, body %.200s", res.status, res.body)
	}
	if loc := res.header.Get("Location"); loc != "/account" {
		t.Fatalf("Location = %q, want safe fallback /account", loc)
	}
}

func TestAnonymousAccess(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)

	if res := env.get(t, "/account"); res.status != http.StatusSeeOther ||
		res.header.Get("Location") != "/login?return_to=%2Faccount" {
		t.Fatalf("/account anonymous = %d %q", res.status, res.header.Get("Location"))
	}
	if res := env.get(t, "/api/me"); res.status != http.StatusUnauthorized {
		t.Fatalf("/api/me anonymous = %d", res.status)
	} else if !strings.Contains(res.body, `"code":"unauthenticated"`) {
		t.Fatalf("unified error envelope missing: %s", res.body)
	}
	if res := env.get(t, "/"); res.status != http.StatusSeeOther || res.header.Get("Location") != "/login" {
		t.Fatalf("/ anonymous = %d %q", res.status, res.header.Get("Location"))
	}
}

func TestSecurityHeaders(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)

	res := env.get(t, "/login")
	csp := res.header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "frame-ancestors 'none'", "form-action 'self'"} {
		if !strings.Contains(csp, want) {
			t.Fatalf("CSP missing %q: %s", want, csp)
		}
	}
	if res.header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing nosniff")
	}
	if res.header.Get("X-Frame-Options") != "DENY" {
		t.Fatal("missing X-Frame-Options")
	}
	if res.header.Get("Strict-Transport-Security") != "" {
		t.Fatal("HSTS must not be sent for plain-HTTP development servers")
	}
	if res.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("login page cache-control = %q", res.header.Get("Cache-Control"))
	}
}

func TestSecureCookieNamesAndHSTS(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, func(c *config.Config) {
		c.CookieSecure = true
	})

	res := env.get(t, "/login")
	setCookie := res.header.Get("Set-Cookie")
	if !strings.HasPrefix(setCookie, "__Host-authsvc_csrf=") {
		t.Fatalf("expected __Host- prefixed csrf cookie, got %s", setCookie)
	}
	if !strings.Contains(setCookie, "Secure") {
		t.Fatalf("csrf cookie must be Secure: %s", setCookie)
	}
	if res.header.Get("Strict-Transport-Security") == "" {
		t.Fatal("HSTS should be sent when cookies are Secure")
	}
}

func TestDisabledAccountCannotLogIn(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	env.createUser(t, "disabled@example.com", "flannel-orbit-71", store.UserStatusDisabled)

	page := env.get(t, "/login")
	res := env.post(t, "/login", url.Values{
		"csrf_token": {csrfToken(t, page.body)},
		"email":      {"disabled@example.com"},
		"password":   {"flannel-orbit-71"},
	})
	if res.status != http.StatusUnauthorized {
		t.Fatalf("disabled account login = %d", res.status)
	}
	if n, err := env.st.CountAudit(context.Background(), store.EventLoginBlocked); err != nil || n != 1 {
		t.Fatalf("disabled login must be audited, n=%d err=%v", n, err)
	}
}

func TestUnknownPath(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)

	res := env.get(t, "/nope")
	if res.status != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", res.status)
	}
}
