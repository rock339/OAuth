package server

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"authsvc/internal/auth"
	"authsvc/internal/config"
	"authsvc/internal/mail"
	"authsvc/internal/metrics"
	"authsvc/internal/oidc"
	"authsvc/internal/ratelimit"
	"authsvc/internal/store"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// Server serves the browser flows, the OIDC provider endpoints, the admin
// console and the JSON API.
type Server struct {
	cfg          config.Config
	st           *store.Store
	log          *slog.Logger
	pages        map[string]*template.Template
	assets       fs.FS
	keys         *oidc.KeySet
	keysMu       sync.RWMutex
	keysCache    *cachedKeys
	discovery    []byte
	wa           *webauthn.WebAuthn
	mail         mail.Sender
	mailProvided bool
	metrics      *metrics.Registry
	argon        auth.Params
	dummyHash    string
	secret       []byte
	origin       string
	loginIP      *ratelimit.Limiter
	loginEmail   *ratelimit.Limiter
	registerIP   *ratelimit.Limiter
	tokenIP      *ratelimit.Limiter
	now          func() time.Time
	handler      http.Handler
}

// Option customises the server, mainly for tests.
type Option func(*Server)

// WithClock replaces the time source (session expiry, token lifetimes).
func WithClock(now func() time.Time) Option {
	return func(s *Server) { s.now = now }
}

// WithArgon2Params replaces the password hashing cost. Tests use
// auth.TestParams to keep the suite fast.
func WithArgon2Params(p auth.Params) Option {
	return func(s *Server) { s.argon = p }
}

// WithEmailSender replaces the outbound mail transport (tests capture links).
func WithEmailSender(sender mail.Sender) Option {
	return func(s *Server) {
		if sender != nil {
			s.mail = sender
			s.mailProvided = true
		}
	}
}

// New builds a server: templates, signing keys, WebAuthn, rate limiters and
// the router.
func New(ctx context.Context, cfg config.Config, st *store.Store, logger *slog.Logger, opts ...Option) (*Server, error) {
	if st == nil {
		return nil, errors.New("server: store is required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{
		cfg:   cfg,
		st:    st,
		log:   logger,
		argon: cfg.Argon2,
		now:   time.Now,
	}
	for _, opt := range opts {
		opt(s)
	}

	issuer, err := url.Parse(cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("server: parse issuer: %w", err)
	}
	s.origin = issuer.Scheme + "://" + issuer.Host
	s.discovery = buildDiscoveryJSON(cfg.Issuer)

	if len(cfg.SessionSecret) > 0 {
		s.secret = cfg.SessionSecret
	} else {
		generated, err := auth.NewToken(auth.TokenBytes)
		if err != nil {
			return nil, err
		}
		s.secret = []byte(generated)
	}
	if s.mail == nil {
		s.mail = mail.NewLogSender(logger)
	}
	if cfg.Env == config.EnvProduction && !s.mailProvided {
		logger.Warn("production instance has no real mail transport; " +
			"password reset and email verification links will be written to the structured log. " +
			"Pass WithEmailSender to deliver mail.")
	}

	s.pages, err = loadTemplates()
	if err != nil {
		return nil, err
	}
	if s.assets, err = fs.Sub(staticFS, "static"); err != nil {
		return nil, fmt.Errorf("server: embed static assets: %w", err)
	}

	s.metrics = metrics.New()

	s.dummyHash, err = auth.DummyHash(s.argon)
	if err != nil {
		return nil, fmt.Errorf("server: build dummy hash: %w", err)
	}

	s.keys, err = oidc.Ensure(ctx, st, cfg.KeyEncryptionKey, s.now())
	if err != nil {
		return nil, err
	}

	s.wa, err = webauthn.New(&webauthn.Config{
		RPDisplayName: cfg.WebAuthnRPName,
		RPID:          cfg.WebAuthnRPID,
		RPOrigins:     cfg.WebAuthnOrigins,
		// Passkeys: no attestation is requested, so "none" is the expected
		// format and no hardware identity is collected.
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			UserVerification: protocol.VerificationPreferred,
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("server: init webauthn: %w", err)
	}

	s.loginIP = ratelimit.New(cfg.LoginIPCapacity, cfg.RateLimitWindow)
	s.loginEmail = ratelimit.New(cfg.LoginAccountCapacity, cfg.RateLimitWindow)
	s.registerIP = ratelimit.New(cfg.RegisterIPCapacity, cfg.RateLimitWindow)
	s.tokenIP = ratelimit.New(cfg.TokenIPCapacity, cfg.RateLimitWindow)
	s.loginIP.SetClock(s.now)
	s.loginEmail.SetClock(s.now)
	s.registerIP.SetClock(s.now)
	s.tokenIP.SetClock(s.now)

	s.handler = s.buildHandler()
	return s, nil
}

// Handler returns the fully wrapped HTTP handler.
func (s *Server) Handler() http.Handler { return s.handler }

// ActiveKID exposes the current signing key id (startup logging, tests).
func (s *Server) ActiveKID() string {
	s.keysMu.RLock()
	defer s.keysMu.RUnlock()
	return s.keys.ActiveKID()
}

// keysCacheTTL bounds how often the signing key set is re-read from the
// database. A rotation or retirement performed through the CLI takes effect
// within one TTL, while hot paths such as /jwks.json and token signing reuse
// the in-memory keys instead of decrypting and parsing the private key on every
// request.
const keysCacheTTL = 1 * time.Second

type cachedKeys struct {
	keys   *oidc.KeySet
	loaded time.Time
}

// currentKeys returns the signing key set, refreshing it from the database at
// most once per keysCacheTTL. The cache makes rotation visible within a bounded
// delay while keeping per-request cost to an in-memory read.
func (s *Server) currentKeys(ctx context.Context) *oidc.KeySet {
	s.keysMu.Lock()
	defer s.keysMu.Unlock()
	if c := s.keysCache; c != nil && s.now().Sub(c.loaded) < keysCacheTTL {
		return c.keys
	}
	return s.fetchKeysLocked(ctx)
}

// reloadKeys re-reads signing keys from the database immediately, bypassing the
// TTL cache. Used after key rotation/retirement and by tests.
func (s *Server) reloadKeys(ctx context.Context) *oidc.KeySet {
	s.keysMu.Lock()
	defer s.keysMu.Unlock()
	return s.fetchKeysLocked(ctx)
}

// fetchKeysLocked updates both the active key set and the TTL cache. Callers
// must hold keysMu.
func (s *Server) fetchKeysLocked(ctx context.Context) *oidc.KeySet {
	keys, err := oidc.Ensure(ctx, s.st, s.cfg.KeyEncryptionKey, s.now())
	if err != nil {
		s.log.Error("reload signing keys", "error", err)
		if c := s.keysCache; c != nil {
			return c.keys
		}
		return s.keys
	}
	s.keys = keys
	s.keysCache = &cachedKeys{keys: keys, loaded: s.now()}
	return keys
}

func loadTemplates() (map[string]*template.Template, error) {
	names := []string{
		"login", "register", "account", "error",
		"account_password", "account_sessions", "account_passkeys",
		"forgot", "reset", "message", "consent", "device", "account_api_tokens",
		"login_mfa", "account_mfa",
		"admin_dashboard", "admin_users", "admin_user", "admin_clients",
		"admin_client_new", "admin_client", "admin_audit",
	}
	pages := make(map[string]*template.Template, len(names))
	funcs := template.FuncMap{
		"add": func(a, b int) int { return a + b },
	}
	for _, name := range names {
		tmpl, err := template.New("layout").Funcs(funcs).
			ParseFS(templateFS, "templates/layout.html", "templates/"+name+".html")
		if err != nil {
			return nil, fmt.Errorf("server: parse template %s: %w", name, err)
		}
		pages[name] = tmpl
	}
	return pages, nil
}

func (s *Server) buildHandler() http.Handler {
	mux := http.NewServeMux()

	// Metadata and health.
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /readyz", s.handleReady)
	mux.HandleFunc("GET /metrics", s.handleMetrics)
	mux.HandleFunc("GET /.well-known/openid-configuration", s.handleDiscovery)
	mux.HandleFunc("GET /jwks.json", s.handleJWKS)

	// Browser authentication.
	mux.HandleFunc("GET /login", s.handleLoginPage)
	mux.HandleFunc("POST /login", s.handleLoginSubmit)
	mux.HandleFunc("GET /login/mfa", s.handleMFAPage)
	mux.HandleFunc("POST /login/mfa", s.handleMFASubmit)
	mux.HandleFunc("GET /register", s.handleRegisterPage)
	mux.HandleFunc("POST /register", s.handleRegisterSubmit)
	mux.HandleFunc("POST /logout", s.handleLogoutSubmit)

	// OIDC provider.
	mux.HandleFunc("GET /authorize", s.handleAuthorize)
	mux.HandleFunc("POST /authorize/consent", s.handleConsentSubmit)
	mux.HandleFunc("POST /token", s.handleToken)
	mux.HandleFunc("POST /device_authorization", s.handleDeviceAuthorization)
	mux.HandleFunc("GET /device", s.handleDevicePage)
	mux.HandleFunc("POST /device/decision", s.handleDeviceDecision)
	mux.HandleFunc("POST /introspect", s.handleIntrospect)
	mux.HandleFunc("GET /userinfo", s.handleUserinfo)
	mux.HandleFunc("POST /userinfo", s.handleUserinfo)
	mux.HandleFunc("GET /logout", s.handleRPInitiatedLogout)

	// Passkeys.
	mux.HandleFunc("POST /passkey/begin", s.handlePasskeyLoginBegin)
	mux.HandleFunc("POST /passkey/finish", s.handlePasskeyLoginFinish)
	mux.HandleFunc("GET /account/passkeys", s.handlePasskeyPage)
	mux.HandleFunc("POST /account/passkeys/begin", s.handlePasskeyRegisterBegin)
	mux.HandleFunc("POST /account/passkeys/finish", s.handlePasskeyRegisterFinish)
	mux.HandleFunc("POST /account/passkeys/delete", s.handlePasskeyDelete)
	mux.HandleFunc("POST /account/passkeys/rename", s.handlePasskeyRename)

	// Self-service account.
	mux.HandleFunc("GET /account", s.handleAccount)
	mux.HandleFunc("GET /account/password", s.handlePasswordPage)
	mux.HandleFunc("POST /account/password", s.handlePasswordSubmit)
	mux.HandleFunc("GET /account/sessions", s.handleSessionsPage)
	mux.HandleFunc("POST /account/sessions/revoke", s.handleSessionRevoke)
	mux.HandleFunc("POST /account/sessions/revoke-others", s.handleSessionRevokeOthers)
	mux.HandleFunc("POST /account/deactivate", s.handleDeactivate)
	mux.HandleFunc("POST /account/verify-email", s.handleVerifyEmailResend)
	mux.HandleFunc("GET /account/mfa", s.handleMFASettings)
	mux.HandleFunc("POST /account/mfa/begin", s.handleMFABegin)
	mux.HandleFunc("POST /account/mfa/confirm", s.handleMFAConfirm)
	mux.HandleFunc("POST /account/mfa/disable", s.handleMFADisable)
	mux.HandleFunc("GET /account/api-tokens", s.handleAPITokenPage)
	mux.HandleFunc("POST /account/api-tokens", s.handleAPITokenCreate)
	mux.HandleFunc("POST /account/api-tokens/revoke", s.handleAPITokenRevoke)

	// Password reset and address verification.
	mux.HandleFunc("GET /forgot-password", s.handleForgotPage)
	mux.HandleFunc("POST /forgot-password", s.handleForgotSubmit)
	mux.HandleFunc("GET /reset-password", s.handleResetPage)
	mux.HandleFunc("POST /reset-password", s.handleResetSubmit)
	mux.HandleFunc("GET /verify-email", s.handleVerifyEmail)

	// Admin console.
	mux.HandleFunc("GET /admin", s.handleAdminDashboard)
	mux.HandleFunc("GET /admin/users", s.handleAdminUsers)
	mux.HandleFunc("GET /admin/users/{id}", s.handleAdminUser)
	mux.HandleFunc("POST /admin/users/{id}/status", s.handleAdminUserStatus)
	mux.HandleFunc("POST /admin/users/{id}/delete", s.handleAdminUserDelete)
	mux.HandleFunc("POST /admin/users/{id}/reset", s.handleAdminUserReset)
	mux.HandleFunc("GET /admin/clients", s.handleAdminClients)
	mux.HandleFunc("GET /admin/clients/new", s.handleAdminClientNew)
	mux.HandleFunc("POST /admin/clients", s.handleAdminClientCreate)
	mux.HandleFunc("GET /admin/clients/{id}", s.handleAdminClient)
	mux.HandleFunc("POST /admin/clients/{id}/secret", s.handleAdminClientRotateSecret)
	mux.HandleFunc("POST /admin/clients/{id}/status", s.handleAdminClientStatus)
	mux.HandleFunc("GET /admin/audit", s.handleAdminAudit)

	// JSON API.
	mux.HandleFunc("GET /api/me", s.handleAPIme)
	mux.HandleFunc("GET /api/session", s.handleAPIme)

	mux.Handle("GET /static/", http.StripPrefix("/static/", cacheControl(http.FileServerFS(s.assets))))
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /", s.handleRoot)

	return s.recoverPanic(s.requestID(s.securityHeaders(s.accessLog(s.limitBody(s.loadSession(mux))))))
}

func cacheControl(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		next.ServeHTTP(w, r)
	})
}

// pageData is the template view model. Page-specific fields live in Data so
// templates stay decoupled from a single giant struct.
type pageData struct {
	Title     string
	Error     string
	Notice    string
	CSRFToken string
	SignedIn  bool
	Admin     bool
	Email     string
	User      accountUser
	Session   accountSession
	Scripts   bool
	ReturnTo  string
	Data      any
}

type accountUser struct {
	Email     string
	CreatedAt string
	Role      string
	Verified  bool
	Admin     bool
}

type accountSession struct {
	ID                string
	CreatedAt         string
	AbsoluteExpiresAt string
}

func (s *Server) baseData(r *http.Request, title string) pageData {
	d := pageData{Title: title}
	if state, ok := s.currentSession(r); ok {
		d.SignedIn = true
		d.Email = state.User.Email
		d.User = accountUser{
			Email:     state.User.Email,
			CreatedAt: formatUnix(state.User.CreatedAt),
			Role:      state.User.Role,
			Verified:  state.User.EmailVerified(),
			Admin:     state.User.IsAdmin(),
		}
		d.Admin = state.User.IsAdmin()
		d.Session = accountSession{
			ID:                state.Session.ID,
			CreatedAt:         formatUnix(state.Session.CreatedAt),
			AbsoluteExpiresAt: formatUnix(state.Session.AbsoluteExpiresAt),
		}
	}
	return d
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, page string, data pageData) {
	tmpl, ok := s.pages[page]
	if !ok {
		s.log.Error("unknown template", "page", page)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if data.CSRFToken == "" {
		data.CSRFToken = s.ensureCSRF(w, r)
	}
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, "layout", data); err != nil {
		s.log.Error("render template", "page", page, "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	if data.Scripts {
		// Only pages that need WebAuthn load a script; everything else keeps
		// the script-free CSP.
		h.Set("Content-Security-Policy",
			"default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; "+
				"form-action 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
	}
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) renderLogin(w http.ResponseWriter, r *http.Request, status int, msg, email, returnTo string) {
	d := s.baseData(r, "登录")
	d.Error = msg
	d.Email = email
	d.Scripts = true
	d.ReturnTo = returnTo
	s.render(w, r, status, "login", d)
}

func (s *Server) renderRegister(w http.ResponseWriter, r *http.Request, status int, msg, email string) {
	d := s.baseData(r, "注册账号")
	d.Error = msg
	d.Email = email
	s.render(w, r, status, "register", d)
}

func (s *Server) renderMessage(w http.ResponseWriter, r *http.Request, status int, title, notice, errMsg string) {
	d := s.baseData(r, title)
	d.Notice = notice
	d.Error = errMsg
	s.render(w, r, status, "message", d)
}

func (s *Server) renderError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeAPIError(w, status, codeForStatus(status), msg)
		return
	}
	d := s.baseData(r, "请求无法完成")
	d.Error = msg
	s.render(w, r, status, "error", d)
}

func formatUnix(sec int64) string {
	if sec == 0 {
		return "-"
	}
	return time.Unix(sec, 0).UTC().Format("2006-01-02 15:04 UTC")
}

func formatUnixLocal(sec int64) string {
	if sec == 0 {
		return "-"
	}
	return time.Unix(sec, 0).Format("2006-01-02 15:04")
}

// safeReturnTo only accepts local absolute paths: "//evil.example" and
// "https://evil.example" are rejected (open-redirect defence). Backslashes are
// also rejected because browsers normalize "/\evil.example" into a
// protocol-relative URL for another host.
func safeReturnTo(value string) string {
	if value == "" || !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") {
		return ""
	}
	if strings.ContainsRune(value, '\\') || strings.ContainsFunc(value, func(r rune) bool {
		return r < 0x20 || r == 0x7f
	}) {
		return ""
	}
	return value
}

// requireUser redirects anonymous visitors to the login page with a return
// path, and returns nil when the visitor is not signed in.
func (s *Server) requireUser(w http.ResponseWriter, r *http.Request) (*sessionState, bool) {
	state, ok := s.currentSession(r)
	if !ok {
		target := "/login"
		if r.Method == http.MethodGet {
			target += "?return_to=" + url.QueryEscape(r.URL.RequestURI())
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
		return nil, false
	}
	return state, true
}

// requireAdmin enforces the admin role; anonymous visitors are sent to login,
// signed-in non-admins get a 403 page.
func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) (*sessionState, bool) {
	state, ok := s.requireUser(w, r)
	if !ok {
		return nil, false
	}
	if !state.User.IsAdmin() {
		s.renderError(w, r, http.StatusForbidden, "需要管理员权限。")
		return nil, false
	}
	return state, true
}
