package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
)

// TokenBytes is the entropy of session and CSRF tokens (256 bit).
const TokenBytes = 32

// NewToken returns a URL-safe random token with n bytes of entropy.
func NewToken(n int) (string, error) {
	if n <= 0 {
		return "", fmt.Errorf("auth: invalid token size %d", n)
	}
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("auth: read random bytes: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// HashToken maps a bearer token to the value stored in the database. Only the
// hash is persisted, so a database leak does not yield usable session cookies.
func HashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}
