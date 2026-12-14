package totp

import (
	"encoding/base32"
	"strings"
	"testing"
	"time"
)

// RFC 6238 Appendix B test vectors (SHA-1, 8 digits).
func TestRFC6238Vectors(t *testing.T) {
	t.Parallel()
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).
		EncodeToString([]byte("12345678901234567890"))
	cases := []struct {
		unix int64
		want string
	}{
		{59, "94287082"},
		{1111111109, "07081804"},
		{1111111111, "14050471"},
		{1234567890, "89005924"},
		{2000000000, "69279037"},
	}
	for _, tc := range cases {
		got, err := Code(secret, time.Unix(tc.unix, 0), 8)
		if err != nil {
			t.Fatalf("Code(%d): %v", tc.unix, err)
		}
		if got != tc.want {
			t.Fatalf("Code(%d) = %s, want %s", tc.unix, got, tc.want)
		}
	}
}

func TestValidateWindowsAndSkew(t *testing.T) {
	t.Parallel()
	secret, err := GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret: %v", err)
	}
	now := time.Unix(1_800_000_000, 0)
	code, err := Code(secret, now, Digits)
	if err != nil {
		t.Fatalf("Code: %v", err)
	}
	step, ok := Validate(secret, code, now, 1)
	if !ok || step != Step(now) {
		t.Fatalf("Validate current = %d %v", step, ok)
	}
	// One step of clock skew is accepted.
	if _, ok := Validate(secret, code, now.Add(30*time.Second), 1); !ok {
		t.Fatal("previous step should be accepted with skew=1")
	}
	if _, ok := Validate(secret, code, now.Add(2*time.Minute), 1); ok {
		t.Fatal("code from two minutes ago must be rejected")
	}
	if _, ok := Validate(secret, "000000", now, 1); ok && code != "000000" {
		t.Fatal("wrong code accepted")
	}
	if _, ok := Validate("not-base32!!", code, now, 1); ok {
		t.Fatal("invalid secret accepted")
	}
}

func TestProvisioningURI(t *testing.T) {
	t.Parallel()
	uri := ProvisioningURI("authsvc", "alice@example.com", "JBSWY3DPEHPK3PXP")
	for _, want := range []string{"otpauth://totp/", "secret=JBSWY3DPEHPK3PXP", "issuer=authsvc", "digits=6", "period=30"} {
		if !strings.Contains(uri, want) {
			t.Fatalf("URI missing %q: %s", want, uri)
		}
	}
}

func TestDecodeSecretIsCaseInsensitive(t *testing.T) {
	t.Parallel()
	secret, err := GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret: %v", err)
	}
	code, err := Code(secret, time.Unix(1_800_000_000, 0), Digits)
	if err != nil {
		t.Fatalf("Code: %v", err)
	}
	if _, ok := Validate(strings.ToLower(secret), code, time.Unix(1_800_000_000, 0), 0); !ok {
		t.Fatal("lower-case secret should validate")
	}
}
