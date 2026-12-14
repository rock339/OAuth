package auth

import (
	"errors"
	"strings"
	"testing"
)

func TestHashAndVerify(t *testing.T) {
	t.Parallel()

	hash, err := Hash("correct horse battery staple", TestParams)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=8192,t=1,p=1$") {
		t.Fatalf("unexpected PHC encoding: %q", hash)
	}

	ok, needsRehash, err := Verify("correct horse battery staple", hash, TestParams)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !ok {
		t.Fatal("Verify rejected the correct password")
	}
	if needsRehash {
		t.Fatal("hash should not need rehashing with identical parameters")
	}

	ok, _, err = Verify("wrong password", hash, TestParams)
	if err != nil {
		t.Fatalf("Verify wrong password: %v", err)
	}
	if ok {
		t.Fatal("Verify accepted a wrong password")
	}
}

func TestHashUsesUniqueSalt(t *testing.T) {
	t.Parallel()

	first, err := Hash("same-password-value", TestParams)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	second, err := Hash("same-password-value", TestParams)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if first == second {
		t.Fatal("two hashes of the same password are identical; salt is not random")
	}
}

func TestVerifyDetectsWeakerParameters(t *testing.T) {
	t.Parallel()

	hash, err := Hash("parameter upgrading", TestParams)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	ok, needsRehash, err := Verify("parameter upgrading", hash, DefaultParams)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !ok {
		t.Fatal("password should still verify")
	}
	if !needsRehash {
		t.Fatal("a hash below the configured cost must request a rehash")
	}
}

func TestVerifyRejectsMalformedHash(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"empty":           "",
		"bcrypt":          "$2y$12$abcdefghijklmnopqrstuv",
		"missing fields":  "$argon2id$v=19$m=8192,t=1,p=1$c2FsdA",
		"bad version":     "$argon2id$v=18$m=8192,t=1,p=1$c2FsdA$a2V5",
		"bad parameters":  "$argon2id$v=19$m=x,t=1,p=1$c2FsdA$a2V5",
		"bad salt base64": "$argon2id$v=19$m=8192,t=1,p=1$!!!$a2V5",
	}
	for name, encoded := range cases {
		t.Run(name, func(t *testing.T) {
			_, _, err := Verify("whatever", encoded, TestParams)
			if !errors.Is(err, ErrInvalidHash) {
				t.Fatalf("want ErrInvalidHash, got %v", err)
			}
		})
	}
}

func TestDummyHashIsUsable(t *testing.T) {
	t.Parallel()

	dummy, err := DummyHash(TestParams)
	if err != nil {
		t.Fatalf("DummyHash: %v", err)
	}
	if ok, _, err := Verify("anything", dummy, TestParams); err != nil || ok {
		t.Fatalf("dummy hash must parse but never match: ok=%v err=%v", ok, err)
	}
}

func BenchmarkHashDefaultParams(b *testing.B) {
	for i := 0; i < b.N; i++ {
		if _, err := Hash("benchmark-password-value", DefaultParams); err != nil {
			b.Fatalf("Hash: %v", err)
		}
	}
}

func BenchmarkVerifyDefaultParams(b *testing.B) {
	hash, err := Hash("benchmark-password-value", DefaultParams)
	if err != nil {
		b.Fatalf("Hash: %v", err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if ok, _, err := Verify("benchmark-password-value", hash, DefaultParams); err != nil || !ok {
			b.Fatalf("Verify: ok=%v err=%v", ok, err)
		}
	}
}
