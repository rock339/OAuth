package oidc

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"authsvc/internal/store"
)

func newStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "oidc.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

type jwksDoc struct {
	Keys []struct {
		Kty string `json:"kty"`
		Use string `json:"use"`
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		N   string `json:"n"`
		E   string `json:"e"`
		D   string `json:"d"`
	} `json:"keys"`
}

func TestEnsureGeneratesAndReusesKey(t *testing.T) {
	t.Parallel()
	st := newStore(t)
	now := time.Unix(1_800_000_000, 0)

	first, err := Ensure(context.Background(), st, nil, now)
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	if first.ActiveKID() == "" {
		t.Fatal("active kid must not be empty")
	}

	var doc jwksDoc
	if err := json.Unmarshal(first.JWKS(), &doc); err != nil {
		t.Fatalf("jwks is not valid json: %v", err)
	}
	if len(doc.Keys) != 1 {
		t.Fatalf("want 1 key, got %d", len(doc.Keys))
	}
	key := doc.Keys[0]
	if key.Kty != "RSA" || key.Use != "sig" || key.Alg != SigningAlg {
		t.Fatalf("unexpected jwk metadata: %+v", key)
	}
	if key.Kid != first.ActiveKID() || key.N == "" || key.E == "" {
		t.Fatalf("incomplete jwk: %+v", key)
	}
	if key.D != "" {
		t.Fatal("JWKS must never expose the private exponent")
	}

	second, err := Ensure(context.Background(), st, nil, now)
	if err != nil {
		t.Fatalf("second Ensure: %v", err)
	}
	if second.ActiveKID() != first.ActiveKID() {
		t.Fatalf("kid changed across restarts: %q -> %q", first.ActiveKID(), second.ActiveKID())
	}
}

func TestEnsureEncryptsPrivateKeyWithKEK(t *testing.T) {
	t.Parallel()
	st := newStore(t)
	now := time.Unix(1_800_000_000, 0)
	kek := []byte("dev-only-kek-change-me-32-bytes!")

	ks, err := Ensure(context.Background(), st, kek, now)
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	keys, err := st.ListSigningKeys(context.Background())
	if err != nil {
		t.Fatalf("ListSigningKeys: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("want 1 key, got %d", len(keys))
	}
	if !strings.HasPrefix(keys[0].PrivatePEM, keyEncPrefix) {
		t.Fatal("private key should be wrapped when a KEK is configured")
	}
	if strings.Contains(keys[0].PrivatePEM, "PRIVATE KEY") {
		t.Fatal("wrapped key must not contain PEM armour in clear")
	}

	again, err := Ensure(context.Background(), st, kek, now)
	if err != nil {
		t.Fatalf("Ensure with same KEK: %v", err)
	}
	if again.ActiveKID() != ks.ActiveKID() {
		t.Fatal("kid must stay stable")
	}

	if _, err := Ensure(context.Background(), st, []byte("ffffffffffffffffffffffffffffffff"), now); err == nil {
		t.Fatal("a wrong KEK must fail loudly instead of generating a new key")
	}
}

func TestEnsureRejectsPlaintextKeyWhenKEKRequired(t *testing.T) {
	t.Parallel()
	st := newStore(t)
	now := time.Unix(1_800_000_000, 0)

	if _, err := Ensure(context.Background(), st, nil, now); err != nil {
		t.Fatalf("Ensure without KEK: %v", err)
	}
	_, err := Ensure(context.Background(), st, []byte("dev-only-kek-change-me-32-bytes!"), now)
	if err == nil {
		t.Fatal("an encrypted-storage expectation must reject a plaintext key")
	}
}
