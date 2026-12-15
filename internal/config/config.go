// Package config loads authsvc settings from defaults, an optional JSON file
// and environment variables (env wins). No secret is ever hard-coded.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"authsvc/internal/auth"
)

// Environment names affect how strict validation is.
const (
	EnvDevelopment = "development"
	EnvProduction  = "production"
)

// Config is the complete runtime configuration.
type Config struct {
	Env        string
	Listen     string
	Issuer     string
	LogLevel   string
	TrustProxy bool

	DatabasePath     string
	SessionSecret    []byte
	KeyEncryptionKey []byte

	CookieSecure bool

	SessionIdleTTL     time.Duration
	SessionAbsoluteTTL time.Duration

	AccessTokenTTL     time.Duration
	RefreshTokenTTL    time.Duration
	AuthCodeTTL        time.Duration
	ResetTokenTTL      time.Duration
	VerifyTokenTTL     time.Duration
	DeviceCodeTTL      time.Duration
	DevicePollInterval time.Duration

	WebAuthnRPID    string
	WebAuthnRPName  string
	WebAuthnOrigins []string
	AdminEmails     []string

	MFAIssuer      string
	MetricsEnabled bool
	MetricsToken   string
	AuditRetention time.Duration

	Argon2 auth.Params

	LoginIPCapacity      int
	LoginAccountCapacity int
	RegisterIPCapacity   int
	TokenIPCapacity      int
	RateLimitWindow      time.Duration
	AccountLockThreshold int
	AccountLockDuration  time.Duration
	ShutdownTimeout      time.Duration
	SessionTouchInterval time.Duration
}

// fileConfig uses pointers so "absent" and "zero" stay distinguishable.
type fileConfig struct {
	Env                  *string  `json:"env"`
	Listen               *string  `json:"listen"`
	Issuer               *string  `json:"issuer"`
	LogLevel             *string  `json:"log_level"`
	TrustProxy           *bool    `json:"trust_proxy"`
	DatabasePath         *string  `json:"database_path"`
	SessionSecret        *string  `json:"session_secret"`
	KeyEncryptionKey     *string  `json:"key_encryption_key"`
	CookieSecure         *bool    `json:"cookie_secure"`
	SessionIdleTTL       *string  `json:"session_idle_ttl"`
	SessionAbsoluteTTL   *string  `json:"session_absolute_ttl"`
	AccessTokenTTL       *string  `json:"access_token_ttl"`
	RefreshTokenTTL      *string  `json:"refresh_token_ttl"`
	AuthCodeTTL          *string  `json:"auth_code_ttl"`
	ResetTokenTTL        *string  `json:"reset_token_ttl"`
	VerifyTokenTTL       *string  `json:"verify_token_ttl"`
	DeviceCodeTTL        *string  `json:"device_code_ttl"`
	DevicePollInterval   *string  `json:"device_poll_interval"`
	WebAuthnRPID         *string  `json:"webauthn_rpid"`
	WebAuthnRPName       *string  `json:"webauthn_rp_name"`
	WebAuthnOrigins      []string `json:"webauthn_origins"`
	AdminEmails          []string `json:"admin_emails"`
	MFAIssuer            *string  `json:"mfa_issuer"`
	MetricsEnabled       *bool    `json:"metrics_enabled"`
	MetricsToken         *string  `json:"metrics_token"`
	AuditRetention       *string  `json:"audit_retention"`
	Argon2MemoryKiB      *uint32  `json:"argon2_memory_kib"`
	Argon2Iterations     *uint32  `json:"argon2_iterations"`
	Argon2Parallelism    *uint8   `json:"argon2_parallelism"`
	LoginIPCapacity      *int     `json:"login_ip_capacity"`
	LoginAccountCapacity *int     `json:"login_account_capacity"`
	RegisterIPCapacity   *int     `json:"register_ip_capacity"`
	TokenIPCapacity      *int     `json:"token_ip_capacity"`
	RateLimitWindow      *string  `json:"rate_limit_window"`
	AccountLockThreshold *int     `json:"account_lock_threshold"`
	AccountLockDuration  *string  `json:"account_lock_duration"`
}

// Defaults returns a development-friendly baseline.
func Defaults() Config {
	return Config{
		Env:                  EnvDevelopment,
		Listen:               "127.0.0.1:8080",
		Issuer:               "http://127.0.0.1:8080",
		LogLevel:             "info",
		DatabasePath:         "./data/authsvc.db",
		CookieSecure:         false,
		SessionIdleTTL:       30 * time.Minute,
		SessionAbsoluteTTL:   12 * time.Hour,
		AccessTokenTTL:       1 * time.Hour,
		RefreshTokenTTL:      720 * time.Hour,
		AuthCodeTTL:          60 * time.Second,
		ResetTokenTTL:        30 * time.Minute,
		VerifyTokenTTL:       30 * time.Minute,
		DeviceCodeTTL:        10 * time.Minute,
		DevicePollInterval:   5 * time.Second,
		WebAuthnRPName:       "authsvc 统一登录",
		MFAIssuer:            "authsvc",
		MetricsEnabled:       true,
		AuditRetention:       90 * 24 * time.Hour,
		Argon2:               auth.DefaultParams,
		LoginIPCapacity:      20,
		LoginAccountCapacity: 10,
		RegisterIPCapacity:   5,
		TokenIPCapacity:      60,
		RateLimitWindow:      15 * time.Minute,
		AccountLockThreshold: 10,
		AccountLockDuration:  15 * time.Minute,
		ShutdownTimeout:      10 * time.Second,
		SessionTouchInterval: time.Minute,
	}
}

// Load reads defaults, then the JSON file at path (if non-empty), then env.
func Load(path string) (Config, error) {
	cfg := Defaults()
	if path != "" {
		if err := applyFile(&cfg, path); err != nil {
			return Config{}, err
		}
	}
	if err := applyEnv(&cfg); err != nil {
		return Config{}, err
	}
	if err := cfg.normalize(); err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func applyFile(cfg *Config, path string) error {
	// The path is an operator-supplied CLI flag or environment value, not
	// untrusted request input.
	raw, err := os.ReadFile(path) //nolint:gosec // G304: operator-controlled path
	if err != nil {
		return fmt.Errorf("config: read %s: %w", path, err)
	}
	var f fileConfig
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return fmt.Errorf("config: parse %s: %w", path, err)
	}
	if f.Env != nil {
		cfg.Env = *f.Env
	}
	if f.Listen != nil {
		cfg.Listen = *f.Listen
	}
	if f.Issuer != nil {
		cfg.Issuer = *f.Issuer
	}
	if f.LogLevel != nil {
		cfg.LogLevel = *f.LogLevel
	}
	if f.TrustProxy != nil {
		cfg.TrustProxy = *f.TrustProxy
	}
	if f.DatabasePath != nil {
		cfg.DatabasePath = *f.DatabasePath
	}
	if f.SessionSecret != nil {
		cfg.SessionSecret = []byte(*f.SessionSecret)
	}
	if f.KeyEncryptionKey != nil {
		cfg.KeyEncryptionKey = []byte(*f.KeyEncryptionKey)
	}
	if f.CookieSecure != nil {
		cfg.CookieSecure = *f.CookieSecure
	}
	if err := setDuration(f.SessionIdleTTL, &cfg.SessionIdleTTL, "session_idle_ttl"); err != nil {
		return err
	}
	if err := setDuration(f.SessionAbsoluteTTL, &cfg.SessionAbsoluteTTL, "session_absolute_ttl"); err != nil {
		return err
	}
	for _, item := range []struct {
		raw   *string
		dst   *time.Duration
		field string
	}{
		{f.AccessTokenTTL, &cfg.AccessTokenTTL, "access_token_ttl"},
		{f.RefreshTokenTTL, &cfg.RefreshTokenTTL, "refresh_token_ttl"},
		{f.AuthCodeTTL, &cfg.AuthCodeTTL, "auth_code_ttl"},
		{f.ResetTokenTTL, &cfg.ResetTokenTTL, "reset_token_ttl"},
		{f.VerifyTokenTTL, &cfg.VerifyTokenTTL, "verify_token_ttl"},
		{f.DeviceCodeTTL, &cfg.DeviceCodeTTL, "device_code_ttl"},
		{f.DevicePollInterval, &cfg.DevicePollInterval, "device_poll_interval"},
	} {
		if err := setDuration(item.raw, item.dst, item.field); err != nil {
			return err
		}
	}
	if f.WebAuthnRPID != nil {
		cfg.WebAuthnRPID = *f.WebAuthnRPID
	}
	if f.WebAuthnRPName != nil {
		cfg.WebAuthnRPName = *f.WebAuthnRPName
	}
	if f.WebAuthnOrigins != nil {
		cfg.WebAuthnOrigins = f.WebAuthnOrigins
	}
	if f.AdminEmails != nil {
		cfg.AdminEmails = f.AdminEmails
	}
	if f.MFAIssuer != nil {
		cfg.MFAIssuer = *f.MFAIssuer
	}
	if f.MetricsEnabled != nil {
		cfg.MetricsEnabled = *f.MetricsEnabled
	}
	if f.MetricsToken != nil {
		cfg.MetricsToken = *f.MetricsToken
	}
	if err := setDuration(f.AuditRetention, &cfg.AuditRetention, "audit_retention"); err != nil {
		return err
	}
	if err := setDuration(f.RateLimitWindow, &cfg.RateLimitWindow, "rate_limit_window"); err != nil {
		return err
	}
	if err := setDuration(f.AccountLockDuration, &cfg.AccountLockDuration, "account_lock_duration"); err != nil {
		return err
	}
	if f.Argon2MemoryKiB != nil {
		cfg.Argon2.Memory = *f.Argon2MemoryKiB
	}
	if f.Argon2Iterations != nil {
		cfg.Argon2.Iterations = *f.Argon2Iterations
	}
	if f.Argon2Parallelism != nil {
		cfg.Argon2.Parallelism = *f.Argon2Parallelism
	}
	if f.LoginIPCapacity != nil {
		cfg.LoginIPCapacity = *f.LoginIPCapacity
	}
	if f.LoginAccountCapacity != nil {
		cfg.LoginAccountCapacity = *f.LoginAccountCapacity
	}
	if f.RegisterIPCapacity != nil {
		cfg.RegisterIPCapacity = *f.RegisterIPCapacity
	}
	if f.TokenIPCapacity != nil {
		cfg.TokenIPCapacity = *f.TokenIPCapacity
	}
	if f.AccountLockThreshold != nil {
		cfg.AccountLockThreshold = *f.AccountLockThreshold
	}
	return nil
}

func applyEnv(cfg *Config) error {
	str := func(key string, dst *string) {
		if v, ok := os.LookupEnv(key); ok {
			*dst = v
		}
	}
	boolean := func(key string, dst *bool) {
		if v, ok := os.LookupEnv(key); ok {
			if parsed, err := strconv.ParseBool(v); err == nil {
				*dst = parsed
			}
		}
	}
	integer := func(key string, dst *int) error {
		v, ok := os.LookupEnv(key)
		if !ok {
			return nil
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("config: %s must be an integer: %w", key, err)
		}
		*dst = n
		return nil
	}
	duration := func(key string, dst *time.Duration) error {
		v, ok := os.LookupEnv(key)
		if !ok {
			return nil
		}
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("config: %s must be a duration (e.g. 30m): %w", key, err)
		}
		*dst = d
		return nil
	}

	str("AUTHSVC_ENV", &cfg.Env)
	str("AUTHSVC_LISTEN", &cfg.Listen)
	str("AUTHSVC_ISSUER", &cfg.Issuer)
	str("AUTHSVC_LOG_LEVEL", &cfg.LogLevel)
	str("AUTHSVC_DB", &cfg.DatabasePath)
	str("AUTHSVC_METRICS_TOKEN", &cfg.MetricsToken)
	boolean("AUTHSVC_COOKIE_SECURE", &cfg.CookieSecure)
	boolean("AUTHSVC_TRUST_PROXY", &cfg.TrustProxy)

	if v, ok := os.LookupEnv("AUTHSVC_SESSION_SECRET"); ok {
		cfg.SessionSecret = []byte(v)
	}
	if v, ok := os.LookupEnv("AUTHSVC_KEY_KEK"); ok {
		cfg.KeyEncryptionKey = []byte(v)
	}
	if v, ok := os.LookupEnv("AUTHSVC_WA_ORIGINS"); ok {
		cfg.WebAuthnOrigins = splitList(v)
	}
	if v, ok := os.LookupEnv("AUTHSVC_ADMIN_EMAILS"); ok {
		cfg.AdminEmails = splitList(v)
	}

	for _, item := range []struct {
		key string
		dst *time.Duration
	}{
		{"AUTHSVC_ACCESS_TOKEN_TTL", &cfg.AccessTokenTTL},
		{"AUTHSVC_REFRESH_TOKEN_TTL", &cfg.RefreshTokenTTL},
		{"AUTHSVC_AUTH_CODE_TTL", &cfg.AuthCodeTTL},
		{"AUTHSVC_RESET_TOKEN_TTL", &cfg.ResetTokenTTL},
		{"AUTHSVC_VERIFY_TOKEN_TTL", &cfg.VerifyTokenTTL},
		{"AUTHSVC_DEVICE_CODE_TTL", &cfg.DeviceCodeTTL},
		{"AUTHSVC_DEVICE_POLL_INTERVAL", &cfg.DevicePollInterval},
		{"AUTHSVC_AUDIT_RETENTION", &cfg.AuditRetention},
		{"AUTHSVC_SESSION_IDLE", &cfg.SessionIdleTTL},
		{"AUTHSVC_SESSION_ABSOLUTE", &cfg.SessionAbsoluteTTL},
		{"AUTHSVC_RATE_LIMIT_WINDOW", &cfg.RateLimitWindow},
		{"AUTHSVC_ACCOUNT_LOCK_DURATION", &cfg.AccountLockDuration},
	} {
		if err := duration(item.key, item.dst); err != nil {
			return err
		}
	}
	for _, item := range []struct {
		key string
		dst *int
	}{
		{"AUTHSVC_LOGIN_IP_LIMIT", &cfg.LoginIPCapacity},
		{"AUTHSVC_LOGIN_ACCOUNT_LIMIT", &cfg.LoginAccountCapacity},
		{"AUTHSVC_REGISTER_IP_LIMIT", &cfg.RegisterIPCapacity},
		{"AUTHSVC_TOKEN_IP_LIMIT", &cfg.TokenIPCapacity},
		{"AUTHSVC_ACCOUNT_LOCK_THRESHOLD", &cfg.AccountLockThreshold},
	} {
		if err := integer(item.key, item.dst); err != nil {
			return err
		}
	}
	if v, ok := os.LookupEnv("AUTHSVC_ARGON2_MEMORY"); ok {
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return fmt.Errorf("config: AUTHSVC_ARGON2_MEMORY must be an integer (KiB): %w", err)
		}
		cfg.Argon2.Memory = uint32(n)
	}
	if v, ok := os.LookupEnv("AUTHSVC_ARGON2_TIME"); ok {
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return fmt.Errorf("config: AUTHSVC_ARGON2_TIME must be an integer: %w", err)
		}
		cfg.Argon2.Iterations = uint32(n)
	}
	if v, ok := os.LookupEnv("AUTHSVC_ARGON2_PARALLELISM"); ok {
		n, err := strconv.ParseUint(v, 10, 8)
		if err != nil {
			return fmt.Errorf("config: AUTHSVC_ARGON2_PARALLELISM must be an integer: %w", err)
		}
		cfg.Argon2.Parallelism = uint8(n)
	}
	return nil
}

// Normalize derives issuer-dependent defaults (WebAuthn RP ID and origin).
// Load calls it automatically; tests that build a Config directly need it too.
func (c *Config) Normalize() error { return c.normalize() }

// normalize derives defaults that depend on the issuer (RP ID and origin).
func (c *Config) normalize() error {
	u, err := url.Parse(c.Issuer)
	if err != nil || u.Host == "" {
		return nil // Validate reports the issuer problem
	}
	if c.WebAuthnRPID == "" {
		c.WebAuthnRPID = u.Hostname()
	}
	if len(c.WebAuthnOrigins) == 0 {
		c.WebAuthnOrigins = []string{u.Scheme + "://" + u.Host}
	}
	for i, email := range c.AdminEmails {
		c.AdminEmails[i] = strings.ToLower(strings.TrimSpace(email))
	}
	return nil
}

// Validate enforces invariants that must hold before serving traffic.
func (c Config) Validate() error {
	if c.Env != EnvDevelopment && c.Env != EnvProduction {
		return fmt.Errorf("config: env must be %q or %q", EnvDevelopment, EnvProduction)
	}
	u, err := url.Parse(c.Issuer)
	if err != nil || !u.IsAbs() || u.Host == "" {
		return fmt.Errorf("config: issuer must be an absolute URL, got %q", c.Issuer)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("config: issuer scheme must be http or https")
	}
	if strings.HasSuffix(c.Issuer, "/") {
		return errors.New("config: issuer must not end with a slash (OIDC requires exact match)")
	}
	if c.SessionIdleTTL <= 0 || c.SessionAbsoluteTTL <= 0 {
		return errors.New("config: session TTLs must be positive")
	}
	if c.SessionIdleTTL > c.SessionAbsoluteTTL {
		return errors.New("config: session idle TTL must not exceed absolute TTL")
	}
	for _, item := range []struct {
		name string
		ttl  time.Duration
	}{
		{"access token", c.AccessTokenTTL},
		{"refresh token", c.RefreshTokenTTL},
		{"auth code", c.AuthCodeTTL},
		{"reset token", c.ResetTokenTTL},
		{"verify token", c.VerifyTokenTTL},
		{"device code", c.DeviceCodeTTL},
	} {
		if item.ttl <= 0 {
			return fmt.Errorf("config: %s TTL must be positive", item.name)
		}
	}
	if c.AuditRetention < 0 {
		return errors.New("config: audit retention must not be negative")
	}
	if c.DevicePollInterval < time.Second {
		return errors.New("config: device poll interval must be at least 1s")
	}
	if c.AccessTokenTTL >= c.RefreshTokenTTL {
		return errors.New("config: access token TTL must be shorter than refresh token TTL")
	}
	if strings.TrimSpace(c.WebAuthnRPID) == "" {
		return errors.New("config: webauthn RP ID is required")
	}
	issuerURL, _ := url.Parse(c.Issuer)
	if issuerURL != nil && issuerURL.Hostname() != "" {
		host := strings.ToLower(issuerURL.Hostname())
		rp := strings.ToLower(c.WebAuthnRPID)
		if host != rp && !strings.HasSuffix(host, "."+rp) {
			return fmt.Errorf("config: webauthn RP ID %q must equal or be a suffix of issuer host %q", c.WebAuthnRPID, host)
		}
	}
	if len(c.WebAuthnOrigins) == 0 {
		return errors.New("config: webauthn origins are required")
	}
	for _, origin := range c.WebAuthnOrigins {
		parsed, err := url.Parse(origin)
		if err != nil || !parsed.IsAbs() || parsed.Host == "" {
			return fmt.Errorf("config: invalid webauthn origin %q", origin)
		}
	}
	if c.Argon2.Memory < 8192 || c.Argon2.Iterations < 1 || c.Argon2.Parallelism < 1 {
		return errors.New("config: argon2 parameters are below the accepted floor (memory >= 8192 KiB)")
	}
	if len(c.SessionSecret) > 0 && len(c.SessionSecret) < 32 {
		return errors.New("config: session secret must be at least 32 bytes")
	}
	if len(c.KeyEncryptionKey) > 0 && len(c.KeyEncryptionKey) != 32 {
		return errors.New("config: key encryption key must be exactly 32 bytes")
	}
	if c.Env == EnvProduction {
		if u.Scheme != "https" {
			return errors.New("config: production issuer must use https")
		}
		if len(c.SessionSecret) < 32 {
			return errors.New("config: production requires AUTHSVC_SESSION_SECRET (>= 32 bytes)")
		}
		if len(c.KeyEncryptionKey) == 0 {
			return errors.New("config: production requires AUTHSVC_KEY_KEK (32 bytes) to encrypt signing keys")
		}
		if !c.CookieSecure {
			return errors.New("config: production requires cookie_secure=true")
		}
	}
	if c.TrustProxy && c.Env == EnvProduction && c.LoginIPCapacity < 1 {
		return errors.New("config: rate limiting must stay enabled behind a proxy")
	}
	return nil
}

// Warnings lists non-fatal conditions worth logging at startup.
func (c Config) Warnings() []string {
	var out []string
	if c.Env != EnvProduction {
		if len(c.SessionSecret) == 0 {
			out = append(out, "AUTHSVC_SESSION_SECRET not set: using a random per-process secret, sessions and CSRF tokens become invalid after restart")
		}
		if len(c.KeyEncryptionKey) == 0 {
			out = append(out, "AUTHSVC_KEY_KEK not set: JWT signing keys are stored unencrypted in SQLite (development only)")
		}
		if !c.CookieSecure {
			out = append(out, "cookie_secure=false: session cookies would travel over plain HTTP (development only)")
		}
	}
	if c.TrustProxy {
		out = append(out, "trust_proxy=true: X-Forwarded-For is trusted for rate limiting; only enable behind a proxy that overwrites the header")
	}
	if c.TokenIPCapacity <= 0 {
		out = append(out, "token_ip_capacity=0: /token and /introspect are not rate limited; set AUTHSVC_TOKEN_IP_LIMIT to throttle per-IP client traffic")
	}
	return out
}

func splitList(v string) []string {
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func setDuration(raw *string, dst *time.Duration, field string) error {
	if raw == nil {
		return nil
	}
	d, err := time.ParseDuration(*raw)
	if err != nil {
		return fmt.Errorf("config: %s must be a duration: %w", field, err)
	}
	*dst = d
	return nil
}
