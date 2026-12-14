package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var authsvcEnvKeys = []string{
	"AUTHSVC_ENV", "AUTHSVC_LISTEN", "AUTHSVC_ISSUER", "AUTHSVC_LOG_LEVEL",
	"AUTHSVC_DB", "AUTHSVC_SESSION_SECRET", "AUTHSVC_KEY_KEK", "AUTHSVC_COOKIE_SECURE",
	"AUTHSVC_TRUST_PROXY", "AUTHSVC_SESSION_IDLE", "AUTHSVC_SESSION_ABSOLUTE",
	"AUTHSVC_RATE_LIMIT_WINDOW", "AUTHSVC_ACCOUNT_LOCK_DURATION",
	"AUTHSVC_LOGIN_IP_LIMIT", "AUTHSVC_LOGIN_ACCOUNT_LIMIT", "AUTHSVC_REGISTER_IP_LIMIT",
	"AUTHSVC_ACCOUNT_LOCK_THRESHOLD", "AUTHSVC_ARGON2_MEMORY", "AUTHSVC_ARGON2_TIME",
	"AUTHSVC_ARGON2_PARALLELISM", "AUTHSVC_CONFIG_FILE",
}

// isolate removes all AUTHSVC_* variables for the duration of a test. These
// tests must not run in parallel because they mutate the process environment.
func isolate(t *testing.T) {
	t.Helper()
	for _, key := range authsvcEnvKeys {
		if value, ok := os.LookupEnv(key); ok {
			if err := os.Unsetenv(key); err != nil {
				t.Fatalf("unset %s: %v", key, err)
			}
			t.Cleanup(func() { _ = os.Setenv(key, value) })
		}
	}
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "authsvc.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func TestDefaultsAreValid(t *testing.T) {
	isolate(t)

	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Env != EnvDevelopment {
		t.Fatalf("env = %q, want development", cfg.Env)
	}
	if cfg.SessionIdleTTL != 30*time.Minute || cfg.SessionAbsoluteTTL != 12*time.Hour {
		t.Fatalf("unexpected session TTLs: %v / %v", cfg.SessionIdleTTL, cfg.SessionAbsoluteTTL)
	}
	if cfg.Argon2.Memory != 64*1024 {
		t.Fatalf("unexpected argon2 memory: %d", cfg.Argon2.Memory)
	}
	if len(cfg.SessionSecret) != 0 {
		t.Fatal("defaults must not contain a secret")
	}
}

func TestFileOverridesDefaultsAndEnvOverridesFile(t *testing.T) {
	isolate(t)

	path := writeConfig(t, `{"issuer":"https://from-file.example","listen":":9000","session_idle_ttl":"20m"}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Issuer != "https://from-file.example" {
		t.Fatalf("issuer = %q", cfg.Issuer)
	}
	if cfg.Listen != ":9000" {
		t.Fatalf("listen = %q", cfg.Listen)
	}
	if cfg.SessionIdleTTL != 20*time.Minute {
		t.Fatalf("idle TTL = %v", cfg.SessionIdleTTL)
	}

	t.Setenv("AUTHSVC_ISSUER", "https://from-env.example")
	t.Setenv("AUTHSVC_SESSION_IDLE", "45m")
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("Load with env: %v", err)
	}
	if cfg.Issuer != "https://from-env.example" {
		t.Fatalf("env should win, got issuer %q", cfg.Issuer)
	}
	if cfg.SessionIdleTTL != 45*time.Minute {
		t.Fatalf("env idle TTL not applied: %v", cfg.SessionIdleTTL)
	}
}

func TestUnknownFileFieldIsRejected(t *testing.T) {
	isolate(t)

	path := writeConfig(t, `{"issuer":"https://x.example","typo_field":true}`)
	if _, err := Load(path); err == nil {
		t.Fatal("want error for unknown config field")
	}
}

func TestProductionRequiresSecretsAndHTTPS(t *testing.T) {
	isolate(t)

	path := writeConfig(t, `{"env":"production","issuer":"https://id.example","cookie_secure":true}`)
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "AUTHSVC_SESSION_SECRET") {
		t.Fatalf("want missing session secret error, got %v", err)
	}

	t.Setenv("AUTHSVC_SESSION_SECRET", strings.Repeat("s", 32))
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "AUTHSVC_KEY_KEK") {
		t.Fatalf("want missing KEK error, got %v", err)
	}

	t.Setenv("AUTHSVC_KEY_KEK", strings.Repeat("k", 32))
	if _, err := Load(path); err != nil {
		t.Fatalf("production config should be valid: %v", err)
	}

	// http issuer must be refused in production even with secrets present.
	t.Setenv("AUTHSVC_ISSUER", "http://id.example")
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("want https enforcement error, got %v", err)
	}
}

func TestValidateRejectsBadValues(t *testing.T) {
	isolate(t)

	cases := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{name: "trailing slash", mutate: func(c *Config) { c.Issuer = "https://id.example/" }, want: "slash"},
		{name: "relative issuer", mutate: func(c *Config) { c.Issuer = "/auth" }, want: "absolute"},
		{name: "idle over absolute", mutate: func(c *Config) { c.SessionIdleTTL = 48 * time.Hour }, want: "idle"},
		{name: "short secret", mutate: func(c *Config) { c.SessionSecret = []byte("tooshort") }, want: "32 bytes"},
		{name: "kek length", mutate: func(c *Config) { c.KeyEncryptionKey = []byte("short") }, want: "32 bytes"},
		{name: "weak argon2", mutate: func(c *Config) { c.Argon2.Memory = 1024 }, want: "argon2"},
		{name: "unknown env", mutate: func(c *Config) { c.Env = "staging" }, want: "env"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Defaults()
			cfg.Issuer = "https://id.example"
			tc.mutate(&cfg)
			if err := cfg.Normalize(); err != nil {
				t.Fatalf("normalize: %v", err)
			}
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestInvalidEnvDuration(t *testing.T) {
	isolate(t)

	t.Setenv("AUTHSVC_SESSION_IDLE", "thirty-minutes")
	if _, err := Load(""); err == nil {
		t.Fatal("want error for unparsable duration")
	}
}

func TestMissingConfigFile(t *testing.T) {
	isolate(t)

	if _, err := Load(filepath.Join(t.TempDir(), "absent.json")); err == nil {
		t.Fatal("want error for missing config file")
	}
}

func TestWarningsAndListEnvironment(t *testing.T) {
	isolate(t)

	t.Setenv("AUTHSVC_ADMIN_EMAILS", " Admin@Example.com , ops@example.com ")
	t.Setenv("AUTHSVC_WA_ORIGINS", "http://127.0.0.1:8080, https://id.example")
	t.Setenv("AUTHSVC_TRUST_PROXY", "true")
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.AdminEmails) != 2 || cfg.AdminEmails[0] != "admin@example.com" {
		t.Fatalf("admin emails = %v", cfg.AdminEmails)
	}
	if len(cfg.WebAuthnOrigins) != 2 {
		t.Fatalf("origins = %v", cfg.WebAuthnOrigins)
	}
	warnings := strings.Join(cfg.Warnings(), "|")
	if !strings.Contains(warnings, "trust_proxy") {
		t.Fatalf("trust proxy warning missing: %s", warnings)
	}
	if !strings.Contains(warnings, "AUTHSVC_SESSION_SECRET not set") {
		t.Fatalf("secret warning missing: %s", warnings)
	}
}

func TestWebAuthnConfigValidation(t *testing.T) {
	isolate(t)

	cfg := Defaults()
	cfg.Issuer = "https://id.example"
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if cfg.WebAuthnRPID != "id.example" {
		t.Fatalf("derived RP ID = %q", cfg.WebAuthnRPID)
	}
	if len(cfg.WebAuthnOrigins) != 1 || cfg.WebAuthnOrigins[0] != "https://id.example" {
		t.Fatalf("derived origins = %v", cfg.WebAuthnOrigins)
	}

	bad := cfg
	bad.WebAuthnRPID = "other.example"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "suffix") {
		t.Fatalf("want RP ID mismatch error, got %v", err)
	}

	sub := cfg
	sub.WebAuthnRPID = "id.example"
	sub.Issuer = "https://auth.id.example"
	if err := sub.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	sub.WebAuthnOrigins = []string{"https://auth.id.example"}
	if err := sub.Validate(); err != nil {
		t.Fatalf("subdomain RP ID should be allowed: %v", err)
	}

	broken := cfg
	broken.WebAuthnOrigins = []string{"not-a-url"}
	if err := broken.Validate(); err == nil || !strings.Contains(err.Error(), "origin") {
		t.Fatalf("want origin error, got %v", err)
	}
}
