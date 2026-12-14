package oidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"authsvc/internal/store"
)

func testKeySet(t *testing.T) *KeySet {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "jwt.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ks, err := Ensure(context.Background(), st, nil, time.Unix(1_800_000_000, 0))
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	return ks
}

func TestSignAndVerifyJWT(t *testing.T) {
	t.Parallel()
	ks := testKeySet(t)

	raw, err := ks.SignJWT(map[string]any{
		"iss": "https://id.example", "sub": "u_1", "aud": "rp_test", "exp": 1_900_000_000,
	})
	if err != nil {
		t.Fatalf("SignJWT: %v", err)
	}
	if strings.Count(raw, ".") != 2 {
		t.Fatalf("not a compact JWS: %s", raw)
	}
	claims, err := ks.VerifyJWT(raw)
	if err != nil {
		t.Fatalf("VerifyJWT: %v", err)
	}
	if sub, ok := ClaimString(claims, "sub"); !ok || sub != "u_1" {
		t.Fatalf("sub = %q", sub)
	}
	if exp, ok := ClaimEpoch(claims, "exp"); !ok || exp != 1_900_000_000 {
		t.Fatalf("exp = %d ok=%v", exp, ok)
	}
	if aud := ClaimAudience(claims); len(aud) != 1 || aud[0] != "rp_test" {
		t.Fatalf("aud = %v", aud)
	}
}

func TestVerifyJWTRejectsTampering(t *testing.T) {
	t.Parallel()
	ks := testKeySet(t)

	raw, err := ks.SignJWT(map[string]any{"sub": "u_1"})
	if err != nil {
		t.Fatalf("SignJWT: %v", err)
	}
	parts := strings.Split(raw, ".")

	// Tampered payload keeps the old signature.
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	claims["sub"] = "attacker"
	changed, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString(changed) + "." + parts[2]
	if _, err := ks.VerifyJWT(tampered); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("tampered payload accepted: %v", err)
	}

	// alg=none must be rejected before signature checks.
	noneHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	none := noneHeader + "." + parts[1] + "."
	if _, err := ks.VerifyJWT(none); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("alg=none accepted: %v", err)
	}

	// Unknown kid.
	unknownHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT","kid":"missing"}`))
	if _, err := ks.VerifyJWT(unknownHeader + "." + parts[1] + "." + parts[2]); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("unknown kid accepted: %v", err)
	}

	for _, bad := range []string{"", "a.b", "a.b.c.d", "!!!.???.###"} {
		if _, err := ks.VerifyJWT(bad); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("malformed token %q accepted: %v", bad, err)
		}
	}
}

func TestClaimHelpers(t *testing.T) {
	t.Parallel()
	claims := map[string]any{
		"str":     "value",
		"num":     float64(42),
		"json":    json.Number("7"),
		"aud":     "single",
		"audMany": []any{"a", "b", 3},
		"bool":    true,
	}
	if v, ok := ClaimString(claims, "str"); !ok || v != "value" {
		t.Fatalf("ClaimString = %q %v", v, ok)
	}
	if _, ok := ClaimString(claims, "num"); ok {
		t.Fatal("non-string claim must not parse as string")
	}
	if v, ok := ClaimEpoch(claims, "num"); !ok || v != 42 {
		t.Fatalf("ClaimEpoch float = %d %v", v, ok)
	}
	if v, ok := ClaimEpoch(claims, "json"); !ok || v != 7 {
		t.Fatalf("ClaimEpoch number = %d %v", v, ok)
	}
	if _, ok := ClaimEpoch(claims, "str"); ok {
		t.Fatal("string claim must not parse as epoch")
	}
	if aud := ClaimAudience(claims); len(aud) != 1 || aud[0] != "single" {
		t.Fatalf("string audience = %v", aud)
	}
	claims["aud"] = claims["audMany"]
	if aud := ClaimAudience(claims); len(aud) != 2 {
		t.Fatalf("array audience = %v", aud)
	}
	claims["aud"] = true
	if aud := ClaimAudience(claims); aud != nil {
		t.Fatalf("invalid audience = %v", aud)
	}
}

func TestSignJWTWithoutKeyFails(t *testing.T) {
	t.Parallel()
	var ks KeySet
	if _, err := ks.SignJWT(map[string]any{"sub": "x"}); err == nil {
		t.Fatal("signing without a key must fail")
	}
	if _, err := ks.VerifyJWT("a.b.c"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("verify on empty keyset: %v", err)
	}
}
