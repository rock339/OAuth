package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"authsvc/internal/auth"
	"authsvc/internal/store"
)

func TestEmailVerificationFlow(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	wantStatus(t, env.register(t, "verify@example.com", "flannel-orbit-71"), http.StatusSeeOther, "register")

	token := env.mail.tokenFromLast(t)
	if token == "" {
		t.Fatal("no verification token")
	}
	res := env.get(t, "/verify-email?token="+url.QueryEscape(token))
	wantStatus(t, res, http.StatusOK, "verify email")
	user, err := env.st.UserByEmail(context.Background(), "verify@example.com")
	if err != nil || !user.EmailVerified() {
		t.Fatalf("email not verified: %+v err=%v", user, err)
	}
	// Tokens are single use.
	wantStatus(t, env.get(t, "/verify-email?token="+url.QueryEscape(token)), http.StatusBadRequest, "reused token")
}

func TestPasswordChangeRevokesOtherSessions(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	env.createUser(t, "change@example.com", "flannel-orbit-71", "")
	wantStatus(t, env.login(t, "change@example.com", "flannel-orbit-71"), http.StatusSeeOther, "login")

	second := newClient(t, env.ts)
	wantStatus(t, env.clientLogin(t, second, "change@example.com", "flannel-orbit-71"), http.StatusSeeOther, "second login")

	csrf := env.csrfFrom(t, "/account/password")
	res := env.post(t, "/account/password", url.Values{
		"csrf_token":           {csrf},
		"current_password":     {"flannel-orbit-71"},
		"new_password":         {"new-flannel-orbit-72"},
		"new_password_confirm": {"new-flannel-orbit-72"},
	})
	wantStatus(t, res, http.StatusSeeOther, "change password")

	// The browser that changed the password stays signed in.
	wantStatus(t, env.get(t, "/api/me"), http.StatusOK, "current session")
	// The other browser was revoked.
	other := env.requestWithClient(t, second, http.MethodGet, "/api/me", nil, nil)
	wantStatus(t, other, http.StatusUnauthorized, "other session")

	// Old password no longer works, new one does (fresh browsers).
	oldClient := newClient(t, env.ts)
	wantStatus(t, env.clientLogin(t, oldClient, "change@example.com", "flannel-orbit-71"), http.StatusUnauthorized, "old password")
	newClientJar := newClient(t, env.ts)
	wantStatus(t, env.clientLogin(t, newClientJar, "change@example.com", "new-flannel-orbit-72"), http.StatusSeeOther, "new password")
}

func TestPasswordChangeRevokesAPITokens(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	user := env.createUser(t, "change-api@example.com", "flannel-orbit-71", "")
	wantStatus(t, env.login(t, "change-api@example.com", "flannel-orbit-71"), http.StatusSeeOther, "login")

	raw := "asv_" + strings.Repeat("ab", 32)
	if _, err := env.st.CreateAPIToken(t.Context(), store.APIToken{
		UserID:    user.ID,
		Name:      "deploy",
		Prefix:    raw[:12],
		TokenHash: auth.HashToken(raw),
		Scopes:    "profile email",
		ExpiresAt: env.clock.Now().Add(time.Hour).Unix(),
	}, env.clock.Now()); err != nil {
		t.Fatalf("create api token: %v", err)
	}
	authHeader := map[string]string{"Authorization": "Bearer " + raw}
	wantStatus(t, env.request(t, http.MethodGet, "/userinfo", nil, authHeader),
		http.StatusOK, "api token before change")

	csrf := env.csrfFrom(t, "/account/password")
	res := env.post(t, "/account/password", url.Values{
		"csrf_token":           {csrf},
		"current_password":     {"flannel-orbit-71"},
		"new_password":         {"new-flannel-orbit-72"},
		"new_password_confirm": {"new-flannel-orbit-72"},
	})
	wantStatus(t, res, http.StatusSeeOther, "change password")
	wantStatus(t, env.request(t, http.MethodGet, "/userinfo", nil, authHeader),
		http.StatusUnauthorized, "api token after change")
}

func TestPasswordResetFlow(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	env.createUser(t, "reset@example.com", "flannel-orbit-71", "")
	wantStatus(t, env.login(t, "reset@example.com", "flannel-orbit-71"), http.StatusSeeOther, "login")

	// Unknown addresses get the same answer (no enumeration).
	csrf := env.csrfFrom(t, "/forgot-password")
	unknown := env.post(t, "/forgot-password", url.Values{
		"csrf_token": {csrf}, "email": {"ghost@example.com"},
	})
	wantStatus(t, unknown, http.StatusOK, "unknown address")
	if !strings.Contains(unknown.body, "如果该邮箱已注册") {
		t.Fatalf("unexpected body: %s", unknown.body)
	}

	csrf = env.csrfFrom(t, "/forgot-password")
	wantStatus(t, env.post(t, "/forgot-password", url.Values{
		"csrf_token": {csrf}, "email": {"reset@example.com"},
	}), http.StatusOK, "forgot")
	token := env.mail.tokenFromLast(t)
	if token == "" {
		t.Fatal("no reset token")
	}

	page := env.get(t, "/reset-password?token="+url.QueryEscape(token))
	wantStatus(t, page, http.StatusOK, "reset page")
	resetCSRF := csrfToken(t, page.body)
	wantStatus(t, env.post(t, "/reset-password", url.Values{
		"csrf_token":       {resetCSRF},
		"token":            {token},
		"password":         {"reset-flannel-73"},
		"password_confirm": {"reset-flannel-73"},
	}), http.StatusOK, "reset submit")

	// Password reset revokes the existing session.
	wantStatus(t, env.get(t, "/api/me"), http.StatusUnauthorized, "session after reset")
	newJar := newClient(t, env.ts)
	wantStatus(t, env.clientLogin(t, newJar, "reset@example.com", "reset-flannel-73"), http.StatusSeeOther, "login with new password")
	oldJar := newClient(t, env.ts)
	wantStatus(t, env.clientLogin(t, oldJar, "reset@example.com", "flannel-orbit-71"), http.StatusUnauthorized, "old password")

	// Reusing the reset token fails.
	wantStatus(t, env.post(t, "/reset-password", url.Values{
		"csrf_token":       {csrfToken(t, env.get(t, "/reset-password?token="+url.QueryEscape(token)).body)},
		"token":            {token},
		"password":         {"another-flannel-74"},
		"password_confirm": {"another-flannel-74"},
	}), http.StatusBadRequest, "reused reset token")
}

func TestPasswordResetRejectsEmailDerivedPasswordsWithoutBurningToken(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	const email = "reset-policy@example.com"
	env.createUser(t, email, "flannel-orbit-71", "")

	forgotCSRF := env.csrfFrom(t, "/forgot-password")
	wantStatus(t, env.post(t, "/forgot-password", url.Values{
		"csrf_token": {forgotCSRF}, "email": {email},
	}), http.StatusOK, "forgot")
	token := env.mail.tokenFromLast(t)
	if token == "" {
		t.Fatal("no reset token")
	}
	page := env.get(t, "/reset-password?token="+url.QueryEscape(token))
	resetCSRF := csrfToken(t, page.body)

	for _, weak := range []string{email, "reset-policy"} {
		res := env.post(t, "/reset-password", url.Values{
			"csrf_token":       {resetCSRF},
			"token":            {token},
			"password":         {weak},
			"password_confirm": {weak},
		})
		wantStatus(t, res, http.StatusBadRequest, "email-derived password")
		if !strings.Contains(res.body, "密码不能与邮箱") {
			t.Fatalf("expected email policy error for %q: %.300s", weak, res.body)
		}
	}

	valid := "reset-flannel-76"
	wantStatus(t, env.post(t, "/reset-password", url.Values{
		"csrf_token":       {resetCSRF},
		"token":            {token},
		"password":         {valid},
		"password_confirm": {valid},
	}), http.StatusOK, "reset after rejected passwords")
	fresh := newClient(t, env.ts)
	wantStatus(t, env.clientLogin(t, fresh, email, valid), http.StatusSeeOther, "login with reset password")
}

func TestSessionRevokeOthers(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	env.createUser(t, "sessions@example.com", "flannel-orbit-71", "")
	wantStatus(t, env.login(t, "sessions@example.com", "flannel-orbit-71"), http.StatusSeeOther, "login")
	second := newClient(t, env.ts)
	wantStatus(t, env.clientLogin(t, second, "sessions@example.com", "flannel-orbit-71"), http.StatusSeeOther, "second login")

	page := env.get(t, "/account/sessions")
	wantStatus(t, page, http.StatusOK, "session list")
	if strings.Count(page.body, "<tr>") < 3 {
		t.Fatalf("expected at least two session rows, body=%.400s", page.body)
	}
	res := env.post(t, "/account/sessions/revoke-others", url.Values{
		"csrf_token": {csrfToken(t, page.body)},
	})
	wantStatus(t, res, http.StatusSeeOther, "revoke others")
	wantStatus(t, env.get(t, "/api/me"), http.StatusOK, "current session kept")
	wantStatus(t, env.requestWithClient(t, second, http.MethodGet, "/api/me", nil, nil), http.StatusUnauthorized, "other session revoked")
}

func TestDeactivateAccount(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	env.createUser(t, "deactivate@example.com", "flannel-orbit-71", "")
	wantStatus(t, env.login(t, "deactivate@example.com", "flannel-orbit-71"), http.StatusSeeOther, "login")

	csrf := env.csrfFrom(t, "/account")
	wantStatus(t, env.post(t, "/account/deactivate", url.Values{
		"csrf_token": {csrf}, "password": {"wrong-password-1"},
	}), http.StatusUnauthorized, "wrong password")
	wantStatus(t, env.get(t, "/api/me"), http.StatusOK, "still signed in")

	csrf = env.csrfFrom(t, "/account")
	wantStatus(t, env.post(t, "/account/deactivate", url.Values{
		"csrf_token": {csrf}, "password": {"flannel-orbit-71"},
	}), http.StatusOK, "deactivate")

	user, err := env.st.UserByEmail(context.Background(), "deactivate@example.com")
	if err != nil || user.Status != store.UserStatusDisabled {
		t.Fatalf("user not disabled: %+v err=%v", user, err)
	}
	wantStatus(t, env.get(t, "/api/me"), http.StatusUnauthorized, "session after deactivate")
	wantStatus(t, env.login(t, "deactivate@example.com", "flannel-orbit-71"), http.StatusUnauthorized, "disabled login")
}

func TestVerifyEmailResendRequiresSession(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	wantStatus(t, env.post(t, "/account/verify-email", nil), http.StatusSeeOther, "anonymous resend")
}
