package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"

	"authsvc/internal/mail"
	"authsvc/internal/store"
)

// captureSender records outbound mail so tests can extract one-time links.
type captureSender struct {
	mu   sync.Mutex
	msgs []mail.Message
}

func (c *captureSender) Send(_ context.Context, m mail.Message) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.msgs = append(c.msgs, m)
	return nil
}

func (c *captureSender) last(t *testing.T) mail.Message {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.msgs) == 0 {
		t.Fatal("no outbound email captured")
	}
	return c.msgs[len(c.msgs)-1]
}

// tokenFromLast extracts the token query parameter from the last mail body.
func (c *captureSender) tokenFromLast(t *testing.T) string {
	t.Helper()
	body := c.last(t).Text
	idx := strings.Index(body, "token=")
	if idx < 0 {
		t.Fatalf("no token in mail body: %s", body)
	}
	raw := body[idx+len("token="):]
	if end := strings.IndexAny(raw, "\r\n "); end >= 0 {
		raw = raw[:end]
	}
	decoded, err := url.QueryUnescape(raw)
	if err != nil {
		t.Fatalf("decode token: %v", err)
	}
	return decoded
}

var metaCSRF = regexp.MustCompile(`<meta name="csrf-token" content="([0-9a-f]{64})">`)

// csrfFrom fetches a page and returns its embedded CSRF token.
func (e *testEnv) csrfFrom(t *testing.T, path string) string {
	t.Helper()
	res := e.get(t, path)
	if res.status != 200 {
		t.Fatalf("GET %s = %d", path, res.status)
	}
	m := metaCSRF.FindStringSubmatch(res.body)
	if len(m) != 2 {
		t.Fatalf("csrf meta tag missing on %s", path)
	}
	return m[1]
}

// createClient registers an OIDC client directly in the store.
func (e *testEnv) createClient(t *testing.T, client store.Client, secret string) store.Client {
	t.Helper()
	if client.Type == "" {
		client.Type = store.ClientTypeConfidential
	}
	if client.ClientID == "" {
		client.ClientID = "rp_test"
	}
	if len(client.AllowedScopes) == 0 {
		client.AllowedScopes = []string{"openid", "profile", "email", "offline_access"}
	}
	if client.Type == store.ClientTypeConfidential && secret != "" {
		sum := sha256.Sum256([]byte(secret))
		client.SecretHash = sum[:]
	}
	if err := e.st.CreateClient(context.Background(), client, e.clock.Now()); err != nil {
		t.Fatalf("create client: %v", err)
	}
	return client
}

func (e *testEnv) login(t *testing.T, email, password string) result {
	t.Helper()
	page := e.get(t, "/login")
	if page.status != 200 {
		t.Fatalf("GET /login = %d", page.status)
	}
	return e.post(t, "/login", url.Values{
		"csrf_token": {csrfToken(t, page.body)},
		"email":      {email},
		"password":   {password},
	})
}

func (e *testEnv) promote(t *testing.T, email string) {
	t.Helper()
	user, err := e.st.UserByEmail(context.Background(), email)
	if err != nil {
		t.Fatalf("lookup user: %v", err)
	}
	if err := e.st.SetRole(context.Background(), user.ID, store.RoleAdmin, e.clock.Now()); err != nil {
		t.Fatalf("set role: %v", err)
	}
}

func basicAuth(clientID, secret string) map[string]string {
	raw := base64.StdEncoding.EncodeToString([]byte(clientID + ":" + secret))
	return map[string]string{"Authorization": "Basic " + raw}
}

func mustJSON[T any](t *testing.T, body string) T {
	t.Helper()
	var out T
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("decode json %q: %v", body, err)
	}
	return out
}

func pkcePair(verifier string) (challenge string) {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// authorizeURL builds an /authorize request URL.
func authorizeURL(clientID, redirectURI, scope, state, nonce, challenge string) string {
	q := url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"response_type":         {"code"},
		"scope":                 {scope},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	return "/authorize?" + q.Encode()
}

func queryValue(t *testing.T, location, key string) string {
	t.Helper()
	u, err := url.Parse(location)
	if err != nil {
		t.Fatalf("parse location %q: %v", location, err)
	}
	return u.Query().Get(key)
}

func wantStatus(t *testing.T, res result, status int, context string) {
	t.Helper()
	if res.status != status {
		t.Fatalf("%s: status = %d, want %d, body=%.300s", context, res.status, status, res.body)
	}
}

// requestJSON posts a JSON payload with the CSRF header set.
func (e *testEnv) requestJSON(t *testing.T, path string, payload any, headers map[string]string) result {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, e.ts.URL+path, strings.NewReader(string(raw)))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return result{status: res.StatusCode, body: string(body), header: res.Header}
}

// clientLogin signs a second browser (cookie jar) in as the same user.
func (e *testEnv) clientLogin(t *testing.T, client *http.Client, email, password string) result {
	t.Helper()
	page := e.requestWithClient(t, client, http.MethodGet, "/login", nil, nil)
	if page.status != http.StatusOK {
		t.Fatalf("GET /login = %d", page.status)
	}
	return e.requestWithClient(t, client, http.MethodPost, "/login", url.Values{
		"csrf_token": {csrfToken(t, page.body)},
		"email":      {email},
		"password":   {password},
	}, nil)
}
