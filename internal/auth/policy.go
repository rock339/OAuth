package auth

import (
	"errors"
	"strings"
	"unicode/utf8"
)

// Password policy bounds. 10 characters is the NIST SP 800-63B minimum
// (memorized-secret floor); 128 bytes bounds Argon2id work per request so a
// 1 MiB password cannot be used as a CPU/RAM amplifier.
const (
	MinPasswordRunes = 10
	MaxPasswordBytes = 128
)

var (
	// ErrPasswordTooShort means fewer than MinPasswordRunes characters.
	ErrPasswordTooShort = errors.New("auth: password is too short")
	// ErrPasswordTooLong means more than MaxPasswordBytes bytes.
	ErrPasswordTooLong = errors.New("auth: password is too long")
	// ErrPasswordTooCommon means the password is on the small deny list.
	ErrPasswordTooCommon = errors.New("auth: password is too common")
	// ErrPasswordMatchesEmail means the password repeats the account address.
	ErrPasswordMatchesEmail = errors.New("auth: password equals the email address")
)

// weakPasswords is a deliberately small seed list (top-offline-cracking
// candidates and team-specific guesses). A production deployment should grow
// this from a breach corpus; the list is not a strength meter.
var weakPasswords = map[string]struct{}{
	"password": {}, "password1": {}, "password123": {}, "passw0rd": {},
	"123456789": {}, "1234567890": {}, "123456789a": {}, "111111111": {},
	"000000000": {}, "qwertyuiop": {}, "qwerty123": {}, "1q2w3e4r5t": {},
	"1qaz2wsx3edc": {}, "zxcvbnm123": {}, "abc123456": {}, "iloveyou1": {},
	"admin12345": {}, "admin123456": {}, "changeme123": {}, "letmein123": {},
	"welcome123": {}, "secret123": {}, "test123456": {}, "pass123456": {},
	"woaini1314": {}, "qq123456789": {}, "root123456": {}, "hello123456": {},
	"p@ssw0rd": {}, "duebook123": {}, "sdwan12345": {},
}

// ValidatePassword enforces the registration policy. It intentionally checks
// only length and a deny list: composition rules (upper/digit/symbol) reduce
// entropy in practice and are not applied.
func ValidatePassword(password, email string) error {
	bytes := len(password)
	runes := utf8.RuneCountInString(password)
	if runes < MinPasswordRunes {
		return ErrPasswordTooShort
	}
	if bytes > MaxPasswordBytes {
		return ErrPasswordTooLong
	}
	lower := strings.ToLower(password)
	if _, weak := weakPasswords[lower]; weak {
		return ErrPasswordTooCommon
	}
	if email != "" {
		mail := strings.ToLower(strings.TrimSpace(email))
		if lower == mail {
			return ErrPasswordMatchesEmail
		}
		if local, _, found := strings.Cut(mail, "@"); found && local != "" && lower == local {
			return ErrPasswordMatchesEmail
		}
	}
	return nil
}
