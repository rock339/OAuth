package server

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"authsvc/internal/config"
	"authsvc/internal/store"
	"authsvc/internal/totp"
)

var (
	totpSecretPattern = regexp.MustCompile(`<p class="ds-code">([A-Z2-7]{32})</p>`)
	recoveryPattern   = regexp.MustCompile(`<li class="ds-code-inline">([0-9A-Z]{4}-[0-9A-Z]{4})</li>`)
)

func TestLoginFailsClosedWhenMFAStorageIsUnavailable(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	user := env.createUser(t, "mfa-db-error@example.com", "flannel-orbit-71", "")
	if err := env.st.UpsertMFASecret(context.Background(), user.ID, "JBSWY3DPEHPK3PXP", env.clock.Now()); err != nil {
		t.Fatalf("upsert mfa secret: %v", err)
	}
	if err := env.st.EnableMFA(context.Background(), user.ID, env.clock.Now()); err != nil {
		t.Fatalf("enable mfa: %v", err)
	}
	if _, err := env.st.DB().ExecContext(context.Background(), "DROP TABLE mfa_totp"); err != nil {
		t.Fatalf("drop mfa table: %v", err)
	}

	res := env.login(t, "mfa-db-error@example.com", "flannel-orbit-71")
	wantStatus(t, res, http.StatusInternalServerError, "login with broken MFA storage")
	wantStatus(t, env.get(t, "/api/me"), http.StatusUnauthorized, "session must not be created")
}

func TestMFAEnrollmentAndLogin(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	env.createUser(t, "mfa@example.com", "flannel-orbit-71", "")
	wantStatus(t, env.login(t, "mfa@example.com", "flannel-orbit-71"), http.StatusSeeOther, "login")

	page := env.get(t, "/account/mfa")
	wantStatus(t, page, http.StatusOK, "mfa settings")
	if !strings.Contains(page.body, "开始绑定认证器") {
		t.Fatalf("unexpected settings page: %.300s", page.body)
	}

	begin := env.post(t, "/account/mfa/begin", url.Values{"csrf_token": {csrfToken(t, page.body)}})
	wantStatus(t, begin, http.StatusSeeOther, "begin enrollment")
	pending := env.get(t, "/account/mfa")
	secretMatch := totpSecretPattern.FindStringSubmatch(pending.body)
	if len(secretMatch) != 2 {
		t.Fatalf("secret missing: %.400s", pending.body)
	}
	secret := secretMatch[1]

	code, err := totp.Code(secret, env.clock.Now(), totp.Digits)
	if err != nil {
		t.Fatalf("totp code: %v", err)
	}
	confirmed := env.post(t, "/account/mfa/confirm", url.Values{
		"csrf_token": {csrfToken(t, pending.body)}, "code": {code},
	})
	wantStatus(t, confirmed, http.StatusOK, "confirm enrollment")
	if !strings.Contains(confirmed.body, "只显示一次") {
		t.Fatalf("recovery warning missing: %.300s", confirmed.body)
	}
	codes := recoveryPattern.FindAllStringSubmatch(confirmed.body, -1)
	if len(codes) != 10 {
		t.Fatalf("recovery codes = %d", len(codes))
	}
	recoveryCode := codes[0][1]

	// Password login now requires the second factor.
	csrf := env.csrfFrom(t, "/account")
	wantStatus(t, env.post(t, "/logout", url.Values{"csrf_token": {csrf}}), http.StatusSeeOther, "logout")
	first := env.login(t, "mfa@example.com", "flannel-orbit-71")
	wantStatus(t, first, http.StatusSeeOther, "password login")
	if !strings.HasPrefix(first.header.Get("Location"), "/login/mfa") {
		t.Fatalf("location = %q", first.header.Get("Location"))
	}
	wantStatus(t, env.get(t, "/api/me"), http.StatusUnauthorized, "session must wait for MFA")

	form := env.get(t, "/login/mfa")
	wantStatus(t, form, http.StatusOK, "mfa form")
	csrf = csrfToken(t, form.body)
	wrong := env.post(t, "/login/mfa", url.Values{"csrf_token": {csrf}, "code": {"000000"}})
	wantStatus(t, wrong, http.StatusUnauthorized, "wrong code")

	// The confirmation consumed the current step, so advance one period.
	env.clock.Advance(30 * time.Second)
	code, err = totp.Code(secret, env.clock.Now(), totp.Digits)
	if err != nil {
		t.Fatalf("totp code: %v", err)
	}
	ok := env.post(t, "/login/mfa", url.Values{"csrf_token": {csrf}, "code": {code}})
	wantStatus(t, ok, http.StatusSeeOther, "mfa login")
	wantStatus(t, env.get(t, "/api/me"), http.StatusOK, "session after MFA")

	// Recovery code works once.
	csrf = env.csrfFrom(t, "/account")
	env.post(t, "/logout", url.Values{"csrf_token": {csrf}})
	wantStatus(t, env.login(t, "mfa@example.com", "flannel-orbit-71"), http.StatusSeeOther, "password login 2")
	form = env.get(t, "/login/mfa")
	recovered := env.post(t, "/login/mfa", url.Values{
		"csrf_token": {csrfToken(t, form.body)}, "code": {recoveryCode},
	})
	wantStatus(t, recovered, http.StatusSeeOther, "recovery login")
	wantStatus(t, env.get(t, "/api/me"), http.StatusOK, "session after recovery")

	// The same recovery code cannot be reused.
	csrf = env.csrfFrom(t, "/account")
	env.post(t, "/logout", url.Values{"csrf_token": {csrf}})
	env.login(t, "mfa@example.com", "flannel-orbit-71")
	form = env.get(t, "/login/mfa")
	reuse := env.post(t, "/login/mfa", url.Values{
		"csrf_token": {csrfToken(t, form.body)}, "code": {recoveryCode},
	})
	wantStatus(t, reuse, http.StatusUnauthorized, "recovery reuse")

	if n, err := env.st.CountAudit(t.Context(), store.EventMFAVerified); err != nil || n != 2 {
		t.Fatalf("verified audit = %d err=%v", n, err)
	}
	if n, err := env.st.CountAudit(t.Context(), store.EventMFAFailed); err != nil || n != 2 {
		t.Fatalf("failed audit = %d err=%v", n, err)
	}
}

func TestMFADisableRequiresPassword(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	user := env.createUser(t, "disable-mfa@example.com", "flannel-orbit-71", "")
	wantStatus(t, env.login(t, "disable-mfa@example.com", "flannel-orbit-71"), http.StatusSeeOther, "login")

	secret, err := totp.GenerateSecret()
	if err != nil {
		t.Fatalf("secret: %v", err)
	}
	if err := env.st.UpsertMFASecret(t.Context(), user.ID, secret, env.clock.Now()); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if err := env.st.EnableMFA(t.Context(), user.ID, env.clock.Now()); err != nil {
		t.Fatalf("enable: %v", err)
	}

	csrf := env.csrfFrom(t, "/account/mfa")
	wrong := env.post(t, "/account/mfa/disable", url.Values{
		"csrf_token": {csrf}, "password": {"wrong-password"},
	})
	wantStatus(t, wrong, http.StatusUnauthorized, "wrong password")

	csrf = env.csrfFrom(t, "/account/mfa")
	ok := env.post(t, "/account/mfa/disable", url.Values{
		"csrf_token": {csrf}, "password": {"flannel-orbit-71"},
	})
	wantStatus(t, ok, http.StatusOK, "disable")
	if _, err := env.st.MFASecretByUser(t.Context(), user.ID); err == nil {
		t.Fatal("MFA record should be removed")
	}

	// Password login no longer asks for a code.
	csrf = env.csrfFrom(t, "/account")
	env.post(t, "/logout", url.Values{"csrf_token": {csrf}})
	login := env.login(t, "disable-mfa@example.com", "flannel-orbit-71")
	wantStatus(t, login, http.StatusSeeOther, "login after disable")
	if login.header.Get("Location") != "/account" {
		t.Fatalf("location = %q", login.header.Get("Location"))
	}
}

func TestMFARebindRequiresPassword(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	user := env.createUser(t, "rebind-mfa@example.com", "flannel-orbit-71", "")
	wantStatus(t, env.login(t, "rebind-mfa@example.com", "flannel-orbit-71"), http.StatusSeeOther, "login")

	secret, err := totp.GenerateSecret()
	if err != nil {
		t.Fatalf("secret: %v", err)
	}
	if err := env.st.UpsertMFASecret(t.Context(), user.ID, secret, env.clock.Now()); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if err := env.st.EnableMFA(t.Context(), user.ID, env.clock.Now()); err != nil {
		t.Fatalf("enable: %v", err)
	}

	csrf := env.csrfFrom(t, "/account/mfa")
	missing := env.post(t, "/account/mfa/begin", url.Values{"csrf_token": {csrf}})
	wantStatus(t, missing, http.StatusUnauthorized, "rebind without password")

	csrf = env.csrfFrom(t, "/account/mfa")
	wrong := env.post(t, "/account/mfa/begin", url.Values{
		"csrf_token": {csrf}, "password": {"wrong-password"},
	})
	wantStatus(t, wrong, http.StatusUnauthorized, "rebind with wrong password")
	if current, err := env.st.MFASecretByUser(t.Context(), user.ID); err != nil || !current.Enabled() || current.Secret != secret {
		t.Fatalf("secret changed without password: %+v err=%v", current, err)
	}

	csrf = env.csrfFrom(t, "/account/mfa")
	ok := env.post(t, "/account/mfa/begin", url.Values{
		"csrf_token": {csrf}, "password": {"flannel-orbit-71"},
	})
	wantStatus(t, ok, http.StatusSeeOther, "rebind with password")
	if current, err := env.st.MFASecretByUser(t.Context(), user.ID); err != nil || current.Enabled() || current.Secret == secret {
		t.Fatalf("expected new pending secret: enabled=%v err=%v", current.Enabled(), err)
	}
}

func TestMFAExpiredChallenge(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	user := env.createUser(t, "expired-mfa@example.com", "flannel-orbit-71", "")
	secret, _ := totp.GenerateSecret()
	if err := env.st.UpsertMFASecret(t.Context(), user.ID, secret, env.clock.Now()); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if err := env.st.EnableMFA(t.Context(), user.ID, env.clock.Now()); err != nil {
		t.Fatalf("enable: %v", err)
	}
	wantStatus(t, env.login(t, "expired-mfa@example.com", "flannel-orbit-71"), http.StatusSeeOther, "login")
	env.clock.Advance(6 * time.Minute)
	res := env.get(t, "/login/mfa")
	if res.status != http.StatusBadRequest && res.status != http.StatusSeeOther {
		t.Fatalf("expired challenge status = %d", res.status)
	}
}

func TestReadyAndMetrics(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)

	ready := env.get(t, "/readyz")
	wantStatus(t, ready, http.StatusOK, "readyz")
	if !strings.Contains(ready.body, "signing_key") {
		t.Fatalf("ready body = %s", ready.body)
	}

	env.createUser(t, "metrics@example.com", "flannel-orbit-71", "")
	env.login(t, "metrics@example.com", "wrong-password-1")

	metrics := env.get(t, "/metrics")
	wantStatus(t, metrics, http.StatusOK, "metrics")
	if !strings.Contains(metrics.header.Get("Content-Type"), "text/plain") {
		t.Fatalf("content type = %q", metrics.header.Get("Content-Type"))
	}
	if !strings.Contains(metrics.body, `auth_login_total{result="invalid"}`) {
		t.Fatalf("login counter missing: %.400s", metrics.body)
	}
	if !strings.Contains(metrics.body, "auth_login_total") {
		t.Fatalf("metrics body = %.400s", metrics.body)
	}
}

func TestMetricsCanBeDisabled(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, func(c *config.Config) { c.MetricsEnabled = false })
	wantStatus(t, env.get(t, "/metrics"), http.StatusNotFound, "disabled metrics")
}

// TestMetricsRequiresTokenWhenConfigured proves /metrics honours an optional
// bearer token so it can be exposed without leaking counters (A3).
func TestMetricsRequiresTokenWhenConfigured(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, func(c *config.Config) { c.MetricsToken = "prom-secret" })

	wantStatus(t, env.get(t, "/metrics"), http.StatusUnauthorized, "metrics without token")
	wantStatus(t, env.request(t, http.MethodGet, "/metrics", nil,
		map[string]string{"Authorization": "Bearer wrong"}), http.StatusUnauthorized, "wrong token")
	res := env.request(t, http.MethodGet, "/metrics", nil,
		map[string]string{"Authorization": "Bearer prom-secret"})
	wantStatus(t, res, http.StatusOK, "metrics with token")
}
