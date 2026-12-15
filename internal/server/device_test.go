package server

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"authsvc/internal/config"
	"authsvc/internal/oidc"
	"authsvc/internal/store"
)

const deviceClientSecret = "device-client-secret-for-tests"

func deviceEnv(t *testing.T) (*testEnv, store.Client) {
	t.Helper()
	env := newTestEnv(t, nil)
	client := env.createClient(t, store.Client{
		ClientID:      "rp_cli",
		Name:          "autopeer CLI",
		Type:          store.ClientTypeConfidential,
		AllowedScopes: []string{"openid", "profile", "email", "offline_access"},
	}, deviceClientSecret)
	env.createUser(t, "device@example.com", "flannel-orbit-71", "")
	wantStatus(t, env.login(t, "device@example.com", "flannel-orbit-71"), http.StatusSeeOther, "login")
	return env, client
}

func (e *testEnv) startDevice(t *testing.T, clientID, secret, scope string) deviceAuthorizationResponse {
	t.Helper()
	res := e.request(t, http.MethodPost, "/device_authorization", url.Values{"scope": {scope}},
		basicAuth(clientID, secret))
	wantStatus(t, res, http.StatusOK, "device_authorization")
	if cc := res.header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("device authorization Cache-Control = %q", cc)
	}
	return mustJSON[deviceAuthorizationResponse](t, res.body)
}

func (e *testEnv) pollDevice(t *testing.T, clientID, secret, deviceCode string) result {
	t.Helper()
	return e.request(t, http.MethodPost, "/token", url.Values{
		"grant_type":  {deviceGrantType},
		"device_code": {deviceCode},
		"client_id":   {clientID},
	}, basicAuth(clientID, secret))
}

func (e *testEnv) decideDevice(t *testing.T, code, action string) result {
	t.Helper()
	page := e.get(t, "/device?user_code="+url.QueryEscape(code))
	wantStatus(t, page, http.StatusOK, "device confirmation page")
	form := url.Values{
		"csrf_token": {csrfToken(t, page.body)},
		"user_code":  {code},
		"action":     {action},
	}
	return e.post(t, "/device/decision", form)
}

var userCodePattern = regexp.MustCompile(`^[0-9A-Z]{4}-[0-9A-Z]{4}$`)

func TestDeviceAuthorizationFlow(t *testing.T) {
	t.Parallel()
	env, client := deviceEnv(t)

	start := env.startDevice(t, client.ClientID, deviceClientSecret, "openid profile email offline_access")
	if !userCodePattern.MatchString(start.UserCode) {
		t.Fatalf("user_code format = %q", start.UserCode)
	}
	if start.Interval != 5 || start.ExpiresIn != 600 {
		t.Fatalf("unexpected interval/expires: %+v", start)
	}
	if !strings.Contains(start.VerificationURIComplete, "user_code=") {
		t.Fatalf("verification_uri_complete = %q", start.VerificationURIComplete)
	}

	// First poll: pending and records the poll time.
	pending := env.pollDevice(t, client.ClientID, deviceClientSecret, start.DeviceCode)
	wantStatus(t, pending, http.StatusBadRequest, "first poll")
	if !strings.Contains(pending.body, "authorization_pending") {
		t.Fatalf("body = %s", pending.body)
	}
	// Immediate second poll: slow_down.
	slow := env.pollDevice(t, client.ClientID, deviceClientSecret, start.DeviceCode)
	wantStatus(t, slow, http.StatusBadRequest, "immediate second poll")
	if !strings.Contains(slow.body, "slow_down") {
		t.Fatalf("body = %s", slow.body)
	}

	// Approve with the signed-in browser (code typed without the hyphen).
	decision := env.decideDevice(t, strings.ReplaceAll(strings.ToLower(start.UserCode), "-", ""), "allow")
	wantStatus(t, decision, http.StatusOK, "approve")
	if !strings.Contains(decision.body, "设备授权成功") {
		t.Fatalf("body = %.300s", decision.body)
	}

	// slow_down increased the interval to 10s.
	env.clock.Advance(11 * time.Second)
	granted := env.pollDevice(t, client.ClientID, deviceClientSecret, start.DeviceCode)
	wantStatus(t, granted, http.StatusOK, "poll after approval")
	tokens := mustJSON[tokenResponse](t, granted.body)
	if tokens.AccessToken == "" || tokens.IDToken == "" || tokens.RefreshToken == "" {
		t.Fatalf("incomplete device token response: %+v", tokens)
	}
	claims, err := env.srv.currentKeys(t.Context()).VerifyJWT(tokens.IDToken)
	if err != nil {
		t.Fatalf("verify device id token: %v", err)
	}
	if sub, _ := oidc.ClaimString(claims, "sub"); sub == "" {
		t.Fatal("device id token missing sub")
	}
	if _, ok := oidc.ClaimString(claims, "nonce"); ok {
		t.Fatal("device flow must not include a nonce claim")
	}
	info := env.request(t, http.MethodGet, "/userinfo", nil,
		map[string]string{"Authorization": "Bearer " + tokens.AccessToken})
	wantStatus(t, info, http.StatusOK, "userinfo with device token")

	// The device code is single use.
	replay := env.pollDevice(t, client.ClientID, deviceClientSecret, start.DeviceCode)
	wantStatus(t, replay, http.StatusBadRequest, "device code replay")
	if !strings.Contains(replay.body, "invalid_grant") {
		t.Fatalf("body = %s", replay.body)
	}
}

func TestDeviceAuthorizationDenied(t *testing.T) {
	t.Parallel()
	env, client := deviceEnv(t)
	start := env.startDevice(t, client.ClientID, deviceClientSecret, "openid")

	decision := env.decideDevice(t, start.UserCode, "deny")
	wantStatus(t, decision, http.StatusOK, "deny")
	env.clock.Advance(6 * time.Second)
	res := env.pollDevice(t, client.ClientID, deviceClientSecret, start.DeviceCode)
	wantStatus(t, res, http.StatusBadRequest, "poll denied")
	if !strings.Contains(res.body, "access_denied") {
		t.Fatalf("body = %s", res.body)
	}
}

func TestDeviceAuthorizationExpired(t *testing.T) {
	t.Parallel()
	env, client := deviceEnv(t)
	start := env.startDevice(t, client.ClientID, deviceClientSecret, "openid")
	env.clock.Advance(11 * time.Minute)
	res := env.pollDevice(t, client.ClientID, deviceClientSecret, start.DeviceCode)
	wantStatus(t, res, http.StatusBadRequest, "expired device code")
	if !strings.Contains(res.body, "expired_token") {
		t.Fatalf("body = %s", res.body)
	}
}

func TestDeviceAuthorizationClientErrors(t *testing.T) {
	t.Parallel()
	env, client := deviceEnv(t)

	badSecret := env.request(t, http.MethodPost, "/device_authorization",
		url.Values{"scope": {"openid"}}, basicAuth(client.ClientID, "wrong"))
	wantStatus(t, badSecret, http.StatusUnauthorized, "bad client secret")

	unknown := env.request(t, http.MethodPost, "/device_authorization",
		url.Values{"scope": {"openid"}}, basicAuth("rp_missing", "x"))
	wantStatus(t, unknown, http.StatusUnauthorized, "unknown client")

	noOpenID := env.request(t, http.MethodPost, "/device_authorization",
		url.Values{"scope": {"email"}}, basicAuth(client.ClientID, deviceClientSecret))
	wantStatus(t, noOpenID, http.StatusBadRequest, "scope without openid")

	notAllowed := env.request(t, http.MethodPost, "/device_authorization",
		url.Values{"scope": {"openid admin"}}, basicAuth(client.ClientID, deviceClientSecret))
	wantStatus(t, notAllowed, http.StatusBadRequest, "scope outside registration")

	unknownCode := env.pollDevice(t, client.ClientID, deviceClientSecret, "not-a-code")
	wantStatus(t, unknownCode, http.StatusBadRequest, "unknown device code")
}

func TestDeviceAuthorizationRateLimited(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, func(c *config.Config) { c.TokenIPCapacity = 1 })
	client := env.createClient(t, store.Client{
		ClientID:      "rp_cli",
		Name:          "autopeer CLI",
		Type:          store.ClientTypeConfidential,
		AllowedScopes: []string{"openid"},
	}, deviceClientSecret)

	form := url.Values{"scope": {"openid"}}
	first := env.request(t, http.MethodPost, "/device_authorization", form,
		basicAuth(client.ClientID, deviceClientSecret))
	wantStatus(t, first, http.StatusOK, "first device authorization")
	second := env.request(t, http.MethodPost, "/device_authorization", form,
		basicAuth(client.ClientID, deviceClientSecret))
	wantStatus(t, second, http.StatusTooManyRequests, "second device authorization")
	if !strings.Contains(second.body, "slow_down") {
		t.Fatalf("body = %s", second.body)
	}
}

func TestDevicePageRequiresLogin(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	anon := newClient(t, env.ts)
	res := env.requestWithClient(t, anon, http.MethodGet, "/device", nil, nil)
	wantStatus(t, res, http.StatusSeeOther, "anonymous device page")
	if !strings.HasPrefix(res.header.Get("Location"), "/login?return_to=") {
		t.Fatalf("location = %q", res.header.Get("Location"))
	}
}

func TestDevicePageInvalidCode(t *testing.T) {
	t.Parallel()
	env, _ := deviceEnv(t)
	res := env.get(t, "/device?user_code=ZZZZZZZZ")
	wantStatus(t, res, http.StatusBadRequest, "invalid user code page")
	if !strings.Contains(res.body, "无效") {
		t.Fatalf("body = %.300s", res.body)
	}
	res = env.get(t, "/device?user_code=short")
	wantStatus(t, res, http.StatusOK, "malformed user code page")
}
