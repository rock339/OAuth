package auth

import (
	"bytes"
	"testing"
)

func TestNewToken(t *testing.T) {
	t.Parallel()

	token, err := NewToken(TokenBytes)
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}
	if len(token) < 40 {
		t.Fatalf("token looks too short: %d chars", len(token))
	}
	other, err := NewToken(TokenBytes)
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}
	if token == other {
		t.Fatal("two tokens are identical")
	}
}

func TestNewTokenRejectsBadSize(t *testing.T) {
	t.Parallel()

	if _, err := NewToken(0); err == nil {
		t.Fatal("want error for zero-length token")
	}
	if _, err := NewToken(-1); err == nil {
		t.Fatal("want error for negative token size")
	}
}

func TestHashToken(t *testing.T) {
	t.Parallel()

	a := HashToken("token-a")
	b := HashToken("token-a")
	c := HashToken("token-b")
	if !bytes.Equal(a, b) {
		t.Fatal("HashToken must be deterministic")
	}
	if bytes.Equal(a, c) {
		t.Fatal("different tokens must hash differently")
	}
	if len(a) != 32 {
		t.Fatalf("want sha-256 output (32 bytes), got %d", len(a))
	}
	if bytes.Contains(a, []byte("token-a")) {
		t.Fatal("hash must not embed the token")
	}
}
