// Package totp implements RFC 6238 time-based one-time passwords compatible
// with standard authenticator apps (HMAC-SHA1, 30 second steps).
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // G505: RFC 6238 TOTP requires HMAC-SHA1 for authenticator compatibility
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Period is the time step in seconds mandated by RFC 6238's common profile.
const Period = 30

// Digits is the code length accepted from authenticator apps.
const Digits = 6

var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateSecret returns a 160-bit secret encoded as base32 (no padding).
func GenerateSecret() (string, error) {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("totp: read random secret: %w", err)
	}
	return encoding.EncodeToString(buf), nil
}

// Step returns the counter value for a point in time.
func Step(at time.Time) int64 { return at.Unix() / Period }

// Code computes the digits-wide code for a step.
func Code(secret string, at time.Time, digits int) (string, error) {
	key, err := decodeSecret(secret)
	if err != nil {
		return "", err
	}
	return codeForStep(key, Step(at), digits)
}

// Validate checks code against the secret allowing skew steps on either side.
// It returns the matched step so callers can reject replays.
func Validate(secret, code string, at time.Time, skew int) (int64, bool) {
	key, err := decodeSecret(secret)
	if err != nil || len(code) != Digits {
		return 0, false
	}
	for offset := -skew; offset <= skew; offset++ {
		step := Step(at) + int64(offset)
		expected, err := codeForStep(key, step, Digits)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(expected), []byte(code)) == 1 {
			return step, true
		}
	}
	return 0, false
}

// ProvisioningURI builds the otpauth:// URI understood by authenticator apps.
func ProvisioningURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{
		"secret":    {secret},
		"issuer":    {issuer},
		"algorithm": {"SHA1"},
		"digits":    {fmt.Sprint(Digits)},
		"period":    {fmt.Sprint(Period)},
	}
	return "otpauth://totp/" + label + "?" + q.Encode()
}

func decodeSecret(secret string) ([]byte, error) {
	normalized := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	key, err := encoding.DecodeString(normalized)
	if err != nil || len(key) == 0 {
		return nil, fmt.Errorf("totp: invalid secret")
	}
	return key, nil
}

func codeForStep(key []byte, step int64, digits int) (string, error) {
	if digits < 6 || digits > 10 {
		return "", fmt.Errorf("totp: unsupported digit count %d", digits)
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(step)) //nolint:gosec // G115: step is a non-negative time counter
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, value%mod), nil
}
