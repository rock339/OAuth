// Command rp-minimal is a minimal OpenID Connect relying party that shows how
// the five team projects should integrate with authsvc.
//
// It uses only the standard library: authorization code + PKCE (S256), state
// and nonce validation, RS256 ID Token verification against the provider's
// JWKS, UserInfo, and RP-initiated logout. Tokens stay server-side; the browser
// only receives an opaque session cookie (BFF pattern).
package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

type config struct {
	issuer       string
	clientID     string
	clientSecret string
	redirectURI  string
	listen       string
	postLogout   string
}

func main() {
	cfg := config{
		issuer:       env("OIDC_ISSUER", "http://127.0.0.1:8080"),
		clientID:     env("OIDC_CLIENT_ID", "rp_demo"),
		clientSecret: os.Getenv("OIDC_CLIENT_SECRET"),
		redirectURI:  env("OIDC_REDIRECT_URI", "http://127.0.0.1:9099/callback"),
		listen:       env("RP_LISTEN", "127.0.0.1:9099"),
		postLogout:   env("OIDC_POST_LOGOUT_URI", "http://127.0.0.1:9099/"),
	}
	app := &application{cfg: cfg, client: &http.Client{Timeout: 10 * time.Second}, sessions: map[string]session{}}
	app.secureCookies = strings.HasPrefix(cfg.redirectURI, "https://")

	mux := http.NewServeMux()
	mux.HandleFunc("GET /", app.handleIndex)
	mux.HandleFunc("GET /login", app.handleLogin)
	mux.HandleFunc("GET /callback", app.handleCallback)
	mux.HandleFunc("GET /me", app.handleMe)
	mux.HandleFunc("GET /logout", app.handleLogout)

	server := &http.Server{
		Addr:              cfg.listen,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
	}
	log.Printf("rp-minimal listening on %s (issuer %s, client %s)", cfg.listen, cfg.issuer, cfg.clientID)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

type session struct {
	accessToken string
	idToken     string
	email       string
}

type application struct {
	cfg           config
	client        *http.Client
	secureCookies bool

	mu       sync.Mutex
	sessions map[string]session
}

const (
	pendingCookie = "rp_pending"
	sessionCookie = "rp_session"
)

type pendingAuth struct {
	State    string `json:"state"`
	Verifier string `json:"verifier"`
	Nonce    string `json:"nonce"`
}

func (a *application) handleIndex(w http.ResponseWriter, r *http.Request) {
	_, signedIn := a.currentSession(r)
	render(w, map[string]any{"SignedIn": signedIn, "Issuer": a.cfg.issuer})
}

func (a *application) handleLogin(w http.ResponseWriter, r *http.Request) {
	state, err := randomToken(32)
	if err != nil {
		http.Error(w, "random failure", http.StatusInternalServerError)
		return
	}
	verifier, err := randomToken(48)
	if err != nil {
		http.Error(w, "random failure", http.StatusInternalServerError)
		return
	}
	nonce, err := randomToken(32)
	if err != nil {
		http.Error(w, "random failure", http.StatusInternalServerError)
		return
	}
	payload, err := json.Marshal(pendingAuth{State: state, Verifier: verifier, Nonce: nonce})
	if err != nil {
		http.Error(w, "encode state", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure follows the redirect URI scheme, HttpOnly/SameSite always set
		Name:     pendingCookie,
		Value:    base64.RawURLEncoding.EncodeToString(payload),
		Path:     "/",
		MaxAge:   600,
		HttpOnly: true,
		Secure:   a.secureCookies,
		SameSite: http.SameSiteLaxMode,
	})

	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"client_id":             {a.cfg.clientID},
		"redirect_uri":          {a.cfg.redirectURI},
		"response_type":         {"code"},
		"scope":                 {"openid profile email offline_access"},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
	}
	http.Redirect(w, r, a.cfg.issuer+"/authorize?"+q.Encode(), http.StatusFound)
}

func (a *application) handleCallback(w http.ResponseWriter, r *http.Request) {
	pending, err := a.pendingAuth(r)
	if err != nil {
		http.Error(w, "state cookie missing or invalid: "+err.Error(), http.StatusBadRequest)
		return
	}
	// Clear the one-time cookie.
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure follows the redirect URI scheme, HttpOnly/SameSite always set
		Name: pendingCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: a.secureCookies, SameSite: http.SameSiteLaxMode,
	})

	if errCode := r.URL.Query().Get("error"); errCode != "" {
		http.Error(w, "authorization failed: "+errCode+" "+r.URL.Query().Get("error_description"), http.StatusBadRequest)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("state")), []byte(pending.State)) != 1 {
		http.Error(w, "state mismatch", http.StatusBadRequest)
		return
	}
	code := r.URL.Query().Get("code")
	if code == "" {
		http.Error(w, "missing code", http.StatusBadRequest)
		return
	}

	tokens, err := a.exchange(r.Context(), code, pending.Verifier)
	if err != nil {
		http.Error(w, "token exchange failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	claims, err := a.verifyIDToken(r.Context(), tokens.IDToken, pending.Nonce)
	if err != nil {
		http.Error(w, "id token rejected: "+err.Error(), http.StatusUnauthorized)
		return
	}

	id, err := randomToken(32)
	if err != nil {
		http.Error(w, "random failure", http.StatusInternalServerError)
		return
	}
	a.mu.Lock()
	a.sessions[id] = session{accessToken: tokens.AccessToken, idToken: tokens.IDToken, email: claims.Email}
	a.mu.Unlock()

	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure follows the redirect URI scheme, HttpOnly/SameSite always set
		Name:     sessionCookie,
		Value:    id,
		Path:     "/",
		MaxAge:   3600,
		HttpOnly: true,
		Secure:   a.secureCookies,
		SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, "/me", http.StatusSeeOther)
}

func (a *application) handleMe(w http.ResponseWriter, r *http.Request) {
	current, ok := a.currentSession(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	info, err := a.userInfo(r.Context(), current.accessToken)
	if err != nil {
		http.Error(w, "userinfo failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	render(w, map[string]any{"SignedIn": true, "Email": current.email, "UserInfo": info, "Issuer": a.cfg.issuer})
}

func (a *application) handleLogout(w http.ResponseWriter, r *http.Request) {
	current, _ := a.currentSession(r)
	if id, err := r.Cookie(sessionCookie); err == nil {
		a.mu.Lock()
		delete(a.sessions, id.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure follows the redirect URI scheme, HttpOnly/SameSite always set
		Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: a.secureCookies, SameSite: http.SameSiteLaxMode,
	})
	if current.idToken == "" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	q := url.Values{
		"id_token_hint":            {current.idToken},
		"post_logout_redirect_uri": {a.cfg.postLogout},
		"state":                    {"bye"},
	}
	http.Redirect(w, r, a.cfg.issuer+"/logout?"+q.Encode(), http.StatusFound)
}

func (a *application) currentSession(r *http.Request) (session, bool) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil || cookie.Value == "" {
		return session{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	current, ok := a.sessions[cookie.Value]
	return current, ok
}

func (a *application) pendingAuth(r *http.Request) (pendingAuth, error) {
	cookie, err := r.Cookie(pendingCookie)
	if err != nil || cookie.Value == "" {
		return pendingAuth{}, errors.New("no pending authorization")
	}
	raw, err := base64.RawURLEncoding.DecodeString(cookie.Value)
	if err != nil {
		return pendingAuth{}, err
	}
	var pending pendingAuth
	if err := json.Unmarshal(raw, &pending); err != nil {
		return pendingAuth{}, err
	}
	if pending.State == "" || pending.Verifier == "" || pending.Nonce == "" {
		return pendingAuth{}, errors.New("incomplete pending authorization")
	}
	return pending, nil
}

type tokenSet struct {
	AccessToken  string `json:"access_token"`
	IDToken      string `json:"id_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
}

func (a *application) exchange(ctx context.Context, code, verifier string) (tokenSet, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {a.cfg.redirectURI},
		"code_verifier": {verifier},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.issuer+"/token", strings.NewReader(form.Encode()))
	if err != nil {
		return tokenSet{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if a.cfg.clientSecret != "" {
		req.SetBasicAuth(url.QueryEscape(a.cfg.clientID), url.QueryEscape(a.cfg.clientSecret))
	} else {
		form.Set("client_id", a.cfg.clientID)
		req.Body = io.NopCloser(strings.NewReader(form.Encode()))
		req.ContentLength = int64(len(form.Encode()))
	}
	res, err := a.client.Do(req)
	if err != nil {
		return tokenSet{}, err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return tokenSet{}, err
	}
	if res.StatusCode != http.StatusOK {
		return tokenSet{}, fmt.Errorf("provider returned %d: %s", res.StatusCode, body)
	}
	var tokens tokenSet
	if err := json.Unmarshal(body, &tokens); err != nil {
		return tokenSet{}, err
	}
	if tokens.IDToken == "" || tokens.AccessToken == "" {
		return tokenSet{}, errors.New("token response missing id_token/access_token")
	}
	return tokens, nil
}

func (a *application) userInfo(ctx context.Context, accessToken string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.cfg.issuer+"/userinfo", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	res, err := a.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("userinfo returned %d", res.StatusCode)
	}
	var claims map[string]any
	if err := json.Unmarshal(body, &claims); err != nil {
		return nil, err
	}
	return claims, nil
}

type idClaims struct {
	Issuer   string          `json:"iss"`
	Subject  string          `json:"sub"`
	Audience json.RawMessage `json:"aud"`
	Expiry   int64           `json:"exp"`
	IssuedAt int64           `json:"iat"`
	Nonce    string          `json:"nonce"`
	Email    string          `json:"email"`
}

// verifyIDToken checks the RS256 signature using the provider JWKS and then
// validates iss/aud/nonce/exp. Production code should cache the JWKS by kid.
func (a *application) verifyIDToken(ctx context.Context, raw, expectedNonce string) (idClaims, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return idClaims{}, errors.New("malformed JWT")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return idClaims{}, err
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return idClaims{}, err
	}
	if header.Alg != "RS256" {
		return idClaims{}, fmt.Errorf("unexpected alg %q", header.Alg)
	}
	pub, err := a.publicKey(ctx, header.Kid)
	if err != nil {
		return idClaims{}, err
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return idClaims{}, err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], signature); err != nil {
		return idClaims{}, errors.New("signature verification failed")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return idClaims{}, err
	}
	var claims idClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return idClaims{}, err
	}
	if claims.Issuer != a.cfg.issuer {
		return idClaims{}, fmt.Errorf("issuer mismatch: %q", claims.Issuer)
	}
	if !audienceContains(claims.Audience, a.cfg.clientID) {
		return idClaims{}, errors.New("audience mismatch")
	}
	if claims.Expiry < time.Now().Unix() {
		return idClaims{}, errors.New("id token expired")
	}
	if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(expectedNonce)) != 1 {
		return idClaims{}, errors.New("nonce mismatch")
	}
	return claims, nil
}

func (a *application) publicKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.cfg.issuer+"/jwks.json", nil)
	if err != nil {
		return nil, err
	}
	res, err := a.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&set); err != nil {
		return nil, err
	}
	for _, key := range set.Keys {
		if key.Kid != kid || key.Kty != "RSA" {
			continue
		}
		nBytes, err := base64.RawURLEncoding.DecodeString(key.N)
		if err != nil {
			return nil, err
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(key.E)
		if err != nil {
			return nil, err
		}
		e := new(big.Int).SetBytes(eBytes)
		if !e.IsInt64() {
			return nil, errors.New("invalid exponent")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: int(e.Int64())}, nil
	}
	return nil, fmt.Errorf("no JWKS key for kid %q", kid)
}

func audienceContains(raw json.RawMessage, want string) bool {
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return single == want
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err == nil {
		for _, aud := range many {
			if aud == want {
				return true
			}
		}
	}
	return false
}

func randomToken(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

var page = template.Must(template.New("page").Parse(`<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>rp-minimal</title>
<style>body{font-family:system-ui,sans-serif;max-width:44rem;margin:3rem auto;padding:0 1rem;line-height:1.6}
code,pre{background:#f4f4f5;padding:.2rem .4rem;border-radius:4px}pre{padding:1rem;overflow:auto}</style></head>
<body><h1>rp-minimal</h1>
{{if .SignedIn}}
<p>已登录：{{.Email}}</p>
{{if .UserInfo}}<h2>UserInfo</h2><pre>{{printf "%#v" .UserInfo}}</pre>{{end}}
<p><a href="/logout">退出登录</a></p>
{{else}}
<p>这是一个最小 OIDC 依赖方示例。</p>
<p><a href="/login">使用 authsvc 登录</a></p>
<p>issuer: <code>{{.Issuer}}</code></p>
{{end}}
</body></html>`))

func render(w http.ResponseWriter, data map[string]any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := page.Execute(w, data); err != nil {
		log.Printf("render: %v", err)
	}
}
