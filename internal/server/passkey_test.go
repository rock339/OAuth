package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"authsvc/internal/store"
)

// softAuthenticator is a software WebAuthn authenticator used in tests. It
// performs the same client-side steps as a browser: build clientDataJSON,
// authenticatorData and either an attestation object (registration) or an
// ECDSA assertion, all with P-256.
type softAuthenticator struct {
	key        *ecdsa.PrivateKey
	credential []byte
	userHandle []byte
	rpID       string
	origin     string
	signCount  uint32
	// forcedCount overrides the counter for the next assertion (anomaly tests).
	forcedCount *uint32
}

func newSoftAuthenticator(t *testing.T, rpID, origin string) *softAuthenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	credID := make([]byte, 16)
	if _, err := rand.Read(credID); err != nil {
		t.Fatalf("credential id: %v", err)
	}
	return &softAuthenticator{key: key, credential: credID, rpID: rpID, origin: origin}
}

type creationOptions struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		User      struct {
			ID string `json:"id"`
		} `json:"user"`
	} `json:"publicKey"`
}

type requestOptions struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
	} `json:"publicKey"`
}

func b64url(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }

// authenticatorData builds the binary authenticator data structure.
func (a *softAuthenticator) authenticatorData(attested bool) []byte {
	var buf bytes.Buffer
	hash := sha256.Sum256([]byte(a.rpID))
	buf.Write(hash[:])
	flags := byte(0x01) // user present
	if attested {
		flags |= 0x40 // attested credential data included
	}
	buf.WriteByte(flags)
	if err := binary.Write(&buf, binary.BigEndian, a.signCount); err != nil {
		panic(err)
	}
	if attested {
		buf.Write(make([]byte, 16)) // AAGUID
		// Test credential ids are 16 bytes, far below the uint16 limit.
		if err := binary.Write(&buf, binary.BigEndian, uint16(len(a.credential))); err != nil { //nolint:gosec // G115: bounded test id
			panic(err)
		}
		buf.Write(a.credential)
		x := make([]byte, 32)
		y := make([]byte, 32)
		a.key.X.FillBytes(x)
		a.key.Y.FillBytes(y)
		cose, err := cbor.Marshal(map[int]any{
			1:  2,  // kty: EC2
			3:  -7, // alg: ES256
			-1: 1,  // crv: P-256
			-2: x,  // x
			-3: y,  // y
		})
		if err != nil {
			panic(err)
		}
		buf.Write(cose)
	}
	return buf.Bytes()
}

// registrationResponse consumes /account/passkeys/begin output.
func (a *softAuthenticator) registrationResponse(t *testing.T, body string) map[string]any {
	t.Helper()
	var opts creationOptions
	if err := json.Unmarshal([]byte(body), &opts); err != nil {
		t.Fatalf("decode creation options: %v", err)
	}
	handle, err := base64.RawURLEncoding.DecodeString(opts.PublicKey.User.ID)
	if err != nil {
		t.Fatalf("decode user handle: %v", err)
	}
	a.userHandle = handle

	clientData, err := json.Marshal(map[string]any{
		"type":        "webauthn.create",
		"challenge":   opts.PublicKey.Challenge,
		"origin":      a.origin,
		"crossOrigin": false,
	})
	if err != nil {
		t.Fatalf("marshal client data: %v", err)
	}
	attestation, err := cbor.Marshal(map[string]any{
		"fmt":      "none",
		"attStmt":  map[string]any{},
		"authData": a.authenticatorData(true),
	})
	if err != nil {
		t.Fatalf("marshal attestation: %v", err)
	}
	return map[string]any{
		"id":    b64url(a.credential),
		"rawId": b64url(a.credential),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64url(clientData),
			"attestationObject": b64url(attestation),
		},
		"clientExtensionResults": map[string]any{},
	}
}

// assertionResponse consumes /passkey/begin output. A non-empty override
// challenge simulates a tampered client.
func (a *softAuthenticator) assertionResponse(t *testing.T, body, challengeOverride string) map[string]any {
	t.Helper()
	var opts requestOptions
	if err := json.Unmarshal([]byte(body), &opts); err != nil {
		t.Fatalf("decode request options: %v", err)
	}
	challenge := opts.PublicKey.Challenge
	if challengeOverride != "" {
		challenge = challengeOverride
	}
	clientData, err := json.Marshal(map[string]any{
		"type":        "webauthn.get",
		"challenge":   challenge,
		"origin":      a.origin,
		"crossOrigin": false,
	})
	if err != nil {
		t.Fatalf("marshal client data: %v", err)
	}
	if a.forcedCount != nil {
		a.signCount = *a.forcedCount
		a.forcedCount = nil
	} else {
		a.signCount++
	}
	authData := a.authenticatorData(false)
	clientHash := sha256.Sum256(clientData)
	signed := append(append([]byte{}, authData...), clientHash[:]...)
	digest := sha256.Sum256(signed)
	signature, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		t.Fatalf("sign assertion: %v", err)
	}
	return map[string]any{
		"id":    b64url(a.credential),
		"rawId": b64url(a.credential),
		"type":  "public-key",
		"response": map[string]any{
			"authenticatorData": b64url(authData),
			"clientDataJSON":    b64url(clientData),
			"signature":         b64url(signature),
			"userHandle":        b64url(a.userHandle),
		},
		"clientExtensionResults": map[string]any{},
	}
}

func (e *testEnv) registerPasskey(t *testing.T, auth *softAuthenticator) {
	t.Helper()
	csrf := e.csrfFrom(t, "/account/passkeys")
	begin := e.request(t, http.MethodPost, "/account/passkeys/begin", nil,
		map[string]string{"X-CSRF-Token": csrf})
	wantStatus(t, begin, http.StatusOK, "passkey begin")
	res := e.requestJSON(t, "/account/passkeys/finish", auth.registrationResponse(t, begin.body),
		map[string]string{"X-CSRF-Token": csrf})
	wantStatus(t, res, http.StatusOK, "passkey finish")
}

func TestPasskeyRegistrationAndLogin(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	user := env.createUser(t, "passkey@example.com", "flannel-orbit-71", "")
	wantStatus(t, env.login(t, "passkey@example.com", "flannel-orbit-71"), http.StatusSeeOther, "password login")

	auth := newSoftAuthenticator(t, "authsvc.test", "http://authsvc.test")
	env.registerPasskey(t, auth)

	creds, err := env.st.ListWebAuthnCredentials(context.Background(), user.ID)
	if err != nil || len(creds) != 1 {
		t.Fatalf("credentials = %d, err=%v", len(creds), err)
	}
	if len(creds[0].PublicKey) == 0 || creds[0].SignCount != 0 {
		t.Fatalf("unexpected stored credential: %+v", creds[0])
	}

	// Log out, then sign in with the passkey only.
	csrf := env.csrfFrom(t, "/account")
	wantStatus(t, env.post(t, "/logout", map[string][]string{"csrf_token": {csrf}}), http.StatusSeeOther, "logout")
	wantStatus(t, env.get(t, "/api/me"), http.StatusUnauthorized, "logged out")

	loginCSRF := env.csrfFrom(t, "/login")
	begin := env.requestJSON(t, "/passkey/begin", map[string]string{"email": "passkey@example.com"},
		map[string]string{"X-CSRF-Token": loginCSRF})
	wantStatus(t, begin, http.StatusOK, "passkey login begin")
	finish := env.requestJSON(t, "/passkey/finish", auth.assertionResponse(t, begin.body, ""),
		map[string]string{"X-CSRF-Token": loginCSRF})
	wantStatus(t, finish, http.StatusOK, "passkey login finish")
	if !strings.Contains(finish.body, `"redirect":"/account"`) {
		t.Fatalf("unexpected finish body: %s", finish.body)
	}
	wantStatus(t, env.get(t, "/api/me"), http.StatusOK, "session after passkey login")

	creds, err = env.st.ListWebAuthnCredentials(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("list credentials: %v", err)
	}
	if creds[0].SignCount != 1 || creds[0].LastUsedAt == 0 {
		t.Fatalf("sign counter not updated: %+v", creds[0])
	}
}

func TestPasskeyDiscoverableLogin(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	env.createUser(t, "discover@example.com", "flannel-orbit-71", "")
	wantStatus(t, env.login(t, "discover@example.com", "flannel-orbit-71"), http.StatusSeeOther, "login")
	auth := newSoftAuthenticator(t, "authsvc.test", "http://authsvc.test")
	env.registerPasskey(t, auth)

	csrf := env.csrfFrom(t, "/account")
	env.post(t, "/logout", map[string][]string{"csrf_token": {csrf}})

	loginCSRF := env.csrfFrom(t, "/login")
	begin := env.requestJSON(t, "/passkey/begin", map[string]string{}, map[string]string{"X-CSRF-Token": loginCSRF})
	wantStatus(t, begin, http.StatusOK, "discoverable begin")
	finish := env.requestJSON(t, "/passkey/finish", auth.assertionResponse(t, begin.body, ""),
		map[string]string{"X-CSRF-Token": loginCSRF})
	wantStatus(t, finish, http.StatusOK, "discoverable finish")
	wantStatus(t, env.get(t, "/api/me"), http.StatusOK, "session after discoverable login")
}

func TestPasskeyRejectsTamperedChallenge(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	env.createUser(t, "tamper@example.com", "flannel-orbit-71", "")
	wantStatus(t, env.login(t, "tamper@example.com", "flannel-orbit-71"), http.StatusSeeOther, "login")
	auth := newSoftAuthenticator(t, "authsvc.test", "http://authsvc.test")
	env.registerPasskey(t, auth)

	csrf := env.csrfFrom(t, "/account")
	env.post(t, "/logout", map[string][]string{"csrf_token": {csrf}})
	loginCSRF := env.csrfFrom(t, "/login")
	begin := env.requestJSON(t, "/passkey/begin", map[string]string{"email": "tamper@example.com"},
		map[string]string{"X-CSRF-Token": loginCSRF})
	wantStatus(t, begin, http.StatusOK, "begin")

	tampered := auth.assertionResponse(t, begin.body, b64url([]byte("another-challenge-value-32-bytes")))
	res := env.requestJSON(t, "/passkey/finish", tampered, map[string]string{"X-CSRF-Token": loginCSRF})
	wantStatus(t, res, http.StatusUnauthorized, "tampered challenge")
	wantStatus(t, env.get(t, "/api/me"), http.StatusUnauthorized, "no session after failed passkey login")
}

func TestPasskeyAssertionReplayRejected(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	env.createUser(t, "replay@example.com", "flannel-orbit-71", "")
	wantStatus(t, env.login(t, "replay@example.com", "flannel-orbit-71"), http.StatusSeeOther, "login")
	auth := newSoftAuthenticator(t, "authsvc.test", "http://authsvc.test")
	env.registerPasskey(t, auth)

	csrf := env.csrfFrom(t, "/account")
	env.post(t, "/logout", map[string][]string{"csrf_token": {csrf}})
	loginCSRF := env.csrfFrom(t, "/login")
	begin := env.requestJSON(t, "/passkey/begin", map[string]string{"email": "replay@example.com"},
		map[string]string{"X-CSRF-Token": loginCSRF})
	assertion := auth.assertionResponse(t, begin.body, "")
	wantStatus(t, env.requestJSON(t, "/passkey/finish", assertion,
		map[string]string{"X-CSRF-Token": loginCSRF}), http.StatusOK, "first assertion")
	// The challenge was consumed, so the same assertion cannot be replayed.
	// A successful login rotated the CSRF cookie, so fetch the fresh token.
	freshCSRF := env.csrfFrom(t, "/account")
	replay := env.requestJSON(t, "/passkey/finish", assertion, map[string]string{"X-CSRF-Token": freshCSRF})
	wantStatus(t, replay, http.StatusBadRequest, "replayed assertion")
}

func TestPasskeyDeleteAndRename(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	user := env.createUser(t, "manage@example.com", "flannel-orbit-71", "")
	wantStatus(t, env.login(t, "manage@example.com", "flannel-orbit-71"), http.StatusSeeOther, "login")
	auth := newSoftAuthenticator(t, "authsvc.test", "http://authsvc.test")
	env.registerPasskey(t, auth)

	creds, err := env.st.ListWebAuthnCredentials(context.Background(), user.ID)
	if err != nil || len(creds) != 1 {
		t.Fatalf("credentials = %d err=%v", len(creds), err)
	}
	id := b64url(creds[0].ID)

	csrf := env.csrfFrom(t, "/account/passkeys")
	renamed := env.post(t, "/account/passkeys/rename", map[string][]string{
		"csrf_token": {csrf}, "credential_id": {id}, "name": {"MacBook Touch ID"},
	})
	wantStatus(t, renamed, http.StatusSeeOther, "rename")
	creds, err = env.st.ListWebAuthnCredentials(context.Background(), user.ID)
	if err != nil || creds[0].Name != "MacBook Touch ID" {
		t.Fatalf("rename not applied: %+v err=%v", creds, err)
	}

	deleted := env.post(t, "/account/passkeys/delete", map[string][]string{
		"csrf_token": {csrf}, "credential_id": {id},
	})
	wantStatus(t, deleted, http.StatusSeeOther, "delete")
	creds, err = env.st.ListWebAuthnCredentials(context.Background(), user.ID)
	if err != nil || len(creds) != 0 {
		t.Fatalf("credential not deleted: %v err=%v", creds, err)
	}
}

func TestPasskeyLoginRequiresCSRF(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	res := env.requestJSON(t, "/passkey/begin", map[string]string{"email": "x@example.com"}, nil)
	wantStatus(t, res, http.StatusForbidden, "passkey begin without csrf")
}

func TestPasskeyLoginUnknownAccount(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	csrf := env.csrfFrom(t, "/login")
	res := env.requestJSON(t, "/passkey/begin", map[string]string{"email": "ghost@example.com"},
		map[string]string{"X-CSRF-Token": csrf})
	wantStatus(t, res, http.StatusBadRequest, "unknown account passkey")
	if !strings.Contains(res.body, "无法使用通行密钥") && !strings.Contains(res.body, "尚未注册") {
		t.Fatalf("unexpected body: %s", res.body)
	}
}

func TestPasskeySignCountAnomalyIsAudited(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	env.createUser(t, "anomaly@example.com", "flannel-orbit-71", "")
	wantStatus(t, env.login(t, "anomaly@example.com", "flannel-orbit-71"), http.StatusSeeOther, "login")
	auth := newSoftAuthenticator(t, "authsvc.test", "http://authsvc.test")
	env.registerPasskey(t, auth)

	// First passkey login stores sign_count=1.
	csrf := env.csrfFrom(t, "/account")
	env.post(t, "/logout", map[string][]string{"csrf_token": {csrf}})
	loginCSRF := env.csrfFrom(t, "/login")
	begin := env.requestJSON(t, "/passkey/begin", map[string]string{"email": "anomaly@example.com"},
		map[string]string{"X-CSRF-Token": loginCSRF})
	wantStatus(t, env.requestJSON(t, "/passkey/finish", auth.assertionResponse(t, begin.body, ""),
		map[string]string{"X-CSRF-Token": loginCSRF}), http.StatusOK, "first passkey login")

	// A counter that does not increase triggers the clone warning.
	csrf = env.csrfFrom(t, "/account")
	env.post(t, "/logout", map[string][]string{"csrf_token": {csrf}})
	loginCSRF = env.csrfFrom(t, "/login")
	begin = env.requestJSON(t, "/passkey/begin", map[string]string{"email": "anomaly@example.com"},
		map[string]string{"X-CSRF-Token": loginCSRF})
	zero := uint32(0)
	auth.forcedCount = &zero
	wantStatus(t, env.requestJSON(t, "/passkey/finish", auth.assertionResponse(t, begin.body, ""),
		map[string]string{"X-CSRF-Token": loginCSRF}), http.StatusOK, "anomalous counter login")

	n, err := env.st.CountAudit(t.Context(), store.EventPasskeyAnomaly)
	if err != nil || n != 1 {
		t.Fatalf("anomaly audit n=%d err=%v", n, err)
	}
}
