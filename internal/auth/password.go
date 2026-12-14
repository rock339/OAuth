// Package auth provides credential primitives: Argon2id password hashing and
// opaque token generation.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Params mirrors the Argon2id cost parameters encoded in a PHC string.
type Params struct {
	Memory      uint32 // KiB
	Iterations  uint32
	Parallelism uint8
	SaltLength  uint32
	KeyLength   uint32
}

// DefaultParams follows the OWASP Password Storage Cheat Sheet guidance for
// Argon2id (m=64 MiB, t=3, p=2). At ~19 MiB/t=2 the sheet accepts a lower
// memory profile, but 64 MiB is affordable for a small team service and gives
// a higher offline cracking cost per guess.
var DefaultParams = Params{
	Memory:      64 * 1024,
	Iterations:  3,
	Parallelism: 2,
	SaltLength:  16,
	KeyLength:   32,
}

// TestParams keeps unit tests fast. It must never be used outside tests.
var TestParams = Params{
	Memory:      8 * 1024,
	Iterations:  1,
	Parallelism: 1,
	SaltLength:  16,
	KeyLength:   32,
}

const argon2Version = argon2.Version

// ErrInvalidHash reports a PHC string that cannot be parsed.
var ErrInvalidHash = errors.New("auth: invalid password hash")

// Hash derives a PHC-formatted Argon2id hash: a random salt is generated per
// call, so hashing the same password twice yields different outputs.
func Hash(password string, p Params) (string, error) {
	if p.Memory == 0 || p.Iterations == 0 || p.Parallelism == 0 || p.SaltLength == 0 || p.KeyLength == 0 {
		return "", errors.New("auth: incomplete argon2 parameters")
	}
	salt := make([]byte, p.SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("auth: read salt: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, p.Iterations, p.Memory, p.Parallelism, p.KeyLength)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2Version, p.Memory, p.Iterations, p.Parallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

// Verify checks password against a PHC-encoded hash and reports whether the
// hash should be regenerated because its parameters are weaker than want.
// A non-nil error means the stored hash is unusable (corrupt data), not that
// the password was wrong.
func Verify(password, encoded string, want Params) (ok bool, needsRehash bool, err error) {
	p, salt, key, err := decode(encoded)
	if err != nil {
		return false, false, err
	}
	// len(key) is bounded by the PHC decoder below (<= 1024 bytes), far below
	// the uint32 limit Argon2 takes.
	got := argon2.IDKey([]byte(password), salt, p.Iterations, p.Memory, p.Parallelism, uint32(len(key))) //nolint:gosec // G115: key length comes from a bounded PHC field
	if subtle.ConstantTimeCompare(got, key) != 1 {
		return false, false, nil
	}
	return true, p.weakerThan(want), nil
}

// DummyHash returns a hash of a random password under p. Login uses it to keep
// the response time of "unknown account" indistinguishable from "wrong
// password" (user enumeration via timing).
func DummyHash(p Params) (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("auth: read dummy secret: %w", err)
	}
	return Hash(base64.RawStdEncoding.EncodeToString(buf), p)
}

func (p Params) weakerThan(want Params) bool {
	if want.Memory == 0 {
		return false
	}
	return p.Memory < want.Memory || p.Iterations < want.Iterations || p.Parallelism < want.Parallelism
}

func decode(encoded string) (Params, []byte, []byte, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return Params{}, nil, nil, ErrInvalidHash
	}
	version, err := strconv.Atoi(strings.TrimPrefix(parts[2], "v="))
	if err != nil || version != argon2Version {
		return Params{}, nil, nil, ErrInvalidHash
	}
	var p Params
	for _, field := range strings.Split(parts[3], ",") {
		k, v, found := strings.Cut(field, "=")
		if !found {
			return Params{}, nil, nil, ErrInvalidHash
		}
		n, convErr := strconv.ParseUint(v, 10, 32)
		if convErr != nil {
			return Params{}, nil, nil, ErrInvalidHash
		}
		switch k {
		case "m":
			p.Memory = uint32(n)
		case "t":
			p.Iterations = uint32(n)
		case "p":
			if n > 255 {
				return Params{}, nil, nil, ErrInvalidHash
			}
			p.Parallelism = uint8(n)
		default:
			return Params{}, nil, nil, ErrInvalidHash
		}
	}
	if p.Memory == 0 || p.Iterations == 0 || p.Parallelism == 0 {
		return Params{}, nil, nil, ErrInvalidHash
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return Params{}, nil, nil, ErrInvalidHash
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(key) == 0 || len(key) > 1024 {
		return Params{}, nil, nil, ErrInvalidHash
	}
	p.SaltLength = uint32(len(salt)) //nolint:gosec // G115: salt is decoded base64, bounded by input size
	p.KeyLength = uint32(len(key))   //nolint:gosec // G115: checked above (<= 1024)
	return p, salt, key, nil
}
