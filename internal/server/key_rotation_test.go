package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"authsvc/internal/oidc"
)

type jwksView struct {
	Keys []struct {
		Kid string `json:"kid"`
		Alg string `json:"alg"`
	} `json:"keys"`
}

func TestSigningKeyRotationKeepsOverlap(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	ctx := context.Background()

	oldKID := env.srv.ActiveKID()
	oldToken, err := env.srv.currentKeys(ctx).SignJWT(map[string]any{
		"iss": "http://authsvc.test", "sub": "u_before_rotation",
	})
	if err != nil {
		t.Fatalf("sign before rotation: %v", err)
	}

	newKID, err := oidc.Rotate(ctx, env.st, nil, env.clock.Now())
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if newKID == oldKID {
		t.Fatal("rotation did not create a new key")
	}
	env.srv.reloadKeys(ctx)
	if got := env.srv.ActiveKID(); got != newKID {
		t.Fatalf("active kid = %q, want %q", got, newKID)
	}

	// Both keys are published during the overlap.
	res := env.get(t, "/jwks.json")
	wantStatus(t, res, 200, "jwks")
	doc := mustJSON[jwksView](t, res.body)
	if len(doc.Keys) != 2 {
		t.Fatalf("jwks keys = %d, want 2", len(doc.Keys))
	}
	kids := map[string]bool{}
	for _, key := range doc.Keys {
		kids[key.Kid] = true
	}
	if !kids[oldKID] || !kids[newKID] {
		t.Fatalf("jwks kids = %v", kids)
	}

	// Tokens signed before rotation still verify.
	if _, err := env.srv.currentKeys(ctx).VerifyJWT(oldToken); err != nil {
		t.Fatalf("old token rejected during overlap: %v", err)
	}
	// New signatures use the new kid.
	fresh, err := env.srv.currentKeys(ctx).SignJWT(map[string]any{"sub": "u_after"})
	if err != nil {
		t.Fatalf("sign after rotation: %v", err)
	}
	header := decodeJWTHeader(t, fresh)
	if header["kid"] != newKID {
		t.Fatalf("new token kid = %v, want %s", header["kid"], newKID)
	}

	// After retirement the old key disappears and old tokens stop verifying.
	if err := oidc.Retire(ctx, env.st, oldKID, env.clock.Now()); err != nil {
		t.Fatalf("retire: %v", err)
	}
	env.srv.reloadKeys(ctx)
	after := env.get(t, "/jwks.json")
	doc = mustJSON[jwksView](t, after.body)
	if len(doc.Keys) != 1 || doc.Keys[0].Kid != newKID {
		t.Fatalf("jwks after retire = %+v", doc.Keys)
	}
	if _, err := env.srv.currentKeys(ctx).VerifyJWT(oldToken); err == nil {
		t.Fatal("old token must fail after retirement")
	}
	if _, err := env.srv.currentKeys(ctx).VerifyJWT(fresh); err != nil {
		t.Fatalf("new token rejected: %v", err)
	}
}

func TestDoubleRotationOrdersKeys(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	ctx := context.Background()
	first, err := oidc.Rotate(ctx, env.st, nil, env.clock.Now())
	if err != nil {
		t.Fatalf("first rotate: %v", err)
	}
	second, err := oidc.Rotate(ctx, env.st, nil, env.clock.Now())
	if err != nil {
		t.Fatalf("second rotate: %v", err)
	}
	if first == second {
		t.Fatal("rotation produced duplicate kid")
	}
	env.srv.reloadKeys(ctx)
	if got := env.srv.ActiveKID(); got != second {
		t.Fatalf("active = %q, want newest %q", got, second)
	}
	keys, err := env.st.ListAllSigningKeys(ctx)
	if err != nil || len(keys) != 3 {
		t.Fatalf("keys = %d err=%v", len(keys), err)
	}
}

func decodeJWTHeader(t *testing.T, raw string) map[string]any {
	t.Helper()
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		t.Fatalf("malformed jwt")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode header: %v", err)
	}
	var header map[string]any
	if err := json.Unmarshal(payload, &header); err != nil {
		t.Fatalf("unmarshal header: %v", err)
	}
	return header
}
