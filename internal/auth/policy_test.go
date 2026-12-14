package auth

import (
	"errors"
	"strings"
	"testing"
)

func TestValidatePassword(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		password string
		email    string
		want     error
	}{
		{name: "valid", password: "flannel-orbit-71", email: "a@example.com"},
		{name: "valid unicode", password: "蓝色鲸鱼在游泳回家啦", email: "a@example.com"},
		{name: "too short", password: "abc123", email: "a@example.com", want: ErrPasswordTooShort},
		{name: "boundary 9 runes", password: "abcdefghi", email: "a@example.com", want: ErrPasswordTooShort},
		{name: "boundary 10 runes", password: "abcdefghij", email: "a@example.com"},
		{name: "too long", password: strings.Repeat("a", 129), email: "a@example.com", want: ErrPasswordTooLong},
		{name: "common", password: "password123", email: "a@example.com", want: ErrPasswordTooCommon},
		{name: "common uppercase", password: "Password123", email: "a@example.com", want: ErrPasswordTooCommon},
		{name: "equals email", password: "alice@example.com", email: "alice@example.com", want: ErrPasswordMatchesEmail},
		{name: "equals local part", password: "alice", email: "alice@example.com", want: ErrPasswordTooShort},
		{name: "equals local part long", password: "alice-in-wonderland", email: "alice-in-wonderland@example.com", want: ErrPasswordMatchesEmail},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := ValidatePassword(tc.password, tc.email)
			if !errors.Is(err, tc.want) {
				t.Fatalf("ValidatePassword(%q) = %v, want %v", tc.password, err, tc.want)
			}
		})
	}
}
