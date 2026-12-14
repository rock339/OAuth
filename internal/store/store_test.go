package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(context.Background(), filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return st
}

var testNow = time.Unix(1_800_000_000, 0).UTC()

func TestCreateUserAndLookup(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()

	user, err := st.CreateUser(ctx, User{
		Email:        "  Alice@Example.COM ",
		PasswordHash: "$argon2id$fake",
	}, testNow)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if user.EmailNormalized != "alice@example.com" {
		t.Fatalf("normalized email = %q", user.EmailNormalized)
	}
	if user.ID == "" {
		t.Fatal("user id must be generated")
	}

	got, err := st.UserByEmail(ctx, "ALICE@example.com")
	if err != nil {
		t.Fatalf("UserByEmail: %v", err)
	}
	if got.ID != user.ID {
		t.Fatalf("id mismatch: %q vs %q", got.ID, user.ID)
	}
	if got.Status != UserStatusActive {
		t.Fatalf("status = %q", got.Status)
	}

	if _, err := st.UserByEmail(ctx, "bob@example.com"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestCreateUserDuplicateEmail(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()

	if _, err := st.CreateUser(ctx, User{Email: "dup@example.com", PasswordHash: "x"}, testNow); err != nil {
		t.Fatalf("first insert: %v", err)
	}
	_, err := st.CreateUser(ctx, User{Email: "DUP@example.com", PasswordHash: "y"}, testNow)
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("want ErrConflict, got %v", err)
	}
}

func TestRecordLoginFailureLocksAccount(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()

	user, err := st.CreateUser(ctx, User{Email: "lock@example.com", PasswordHash: "x"}, testNow)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	count, err := st.RecordLoginFailure(ctx, user.ID, testNow, 2, 15*time.Minute)
	if err != nil {
		t.Fatalf("RecordLoginFailure: %v", err)
	}
	if count != 1 {
		t.Fatalf("count = %d, want 1", count)
	}
	reloaded, err := st.UserByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("UserByID: %v", err)
	}
	if reloaded.Locked(testNow) {
		t.Fatal("account must not be locked after one failure")
	}

	if _, err := st.RecordLoginFailure(ctx, user.ID, testNow, 2, 15*time.Minute); err != nil {
		t.Fatalf("second RecordLoginFailure: %v", err)
	}
	reloaded, err = st.UserByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("UserByID: %v", err)
	}
	if !reloaded.Locked(testNow) {
		t.Fatal("account should be locked at the threshold")
	}
	if reloaded.Locked(testNow.Add(16 * time.Minute)) {
		t.Fatal("lock should expire")
	}

	if err := st.RecordLoginSuccess(ctx, user.ID, testNow); err != nil {
		t.Fatalf("RecordLoginSuccess: %v", err)
	}
	reloaded, err = st.UserByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("UserByID: %v", err)
	}
	if reloaded.FailedLoginCount != 0 || reloaded.LockedUntil != 0 {
		t.Fatal("successful login must clear the counter and lock")
	}
}

func TestSessionsLifecycle(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()

	user, err := st.CreateUser(ctx, User{Email: "sess@example.com", PasswordHash: "x"}, testNow)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	hash := []byte("dev-only-session-secret-change-me")
	sess, err := st.CreateSession(ctx, Session{
		UserID:            user.ID,
		CreatedAt:         testNow.Unix(),
		LastSeenAt:        testNow.Unix(),
		IdleExpiresAt:     testNow.Add(30 * time.Minute).Unix(),
		AbsoluteExpiresAt: testNow.Add(12 * time.Hour).Unix(),
		IP:                "127.0.0.1",
		UserAgent:         "go-test",
	}, hash)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if sess.ID == "" {
		t.Fatal("session id must be generated")
	}

	got, err := st.SessionByTokenHash(ctx, hash)
	if err != nil {
		t.Fatalf("SessionByTokenHash: %v", err)
	}
	if got.UserID != user.ID || got.Expired(testNow) {
		t.Fatalf("unexpected session: %+v", got)
	}
	if !got.Expired(testNow.Add(31 * time.Minute)) {
		t.Fatal("idle expiry not enforced")
	}
	if !got.Expired(testNow.Add(13 * time.Hour)) {
		t.Fatal("absolute expiry not enforced")
	}

	if err := st.TouchSession(ctx, got.ID, testNow.Add(time.Minute), testNow.Add(31*time.Minute)); err != nil {
		t.Fatalf("TouchSession: %v", err)
	}
	got, err = st.SessionByID(ctx, got.ID)
	if err != nil {
		t.Fatalf("SessionByID: %v", err)
	}
	if got.IdleExpiresAt != testNow.Add(31*time.Minute).Unix() {
		t.Fatalf("idle expiry not extended: %d", got.IdleExpiresAt)
	}

	if err := st.RevokeSession(ctx, got.ID, testNow); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	got, err = st.SessionByID(ctx, got.ID)
	if err != nil {
		t.Fatalf("SessionByID after revoke: %v", err)
	}
	if !got.Expired(testNow) {
		t.Fatal("revoked session must be unusable")
	}
	if err := st.RevokeSession(ctx, got.ID, testNow); !errors.Is(err, ErrNotFound) {
		t.Fatalf("double revoke should report ErrNotFound, got %v", err)
	}
}

func TestRevokeAllForUserAndPurge(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()

	user, err := st.CreateUser(ctx, User{Email: "multi@example.com", PasswordHash: "x"}, testNow)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	for i := 0; i < 3; i++ {
		hash := []byte{byte(i), 1, 2, 3}
		if _, err := st.CreateSession(ctx, Session{
			UserID:            user.ID,
			CreatedAt:         testNow.Unix(),
			LastSeenAt:        testNow.Unix(),
			IdleExpiresAt:     testNow.Add(time.Hour).Unix(),
			AbsoluteExpiresAt: testNow.Add(2 * time.Hour).Unix(),
		}, hash); err != nil {
			t.Fatalf("CreateSession %d: %v", i, err)
		}
	}
	revoked, err := st.RevokeAllForUser(ctx, user.ID, testNow)
	if err != nil {
		t.Fatalf("RevokeAllForUser: %v", err)
	}
	if revoked != 3 {
		t.Fatalf("revoked = %d, want 3", revoked)
	}

	deleted, err := st.DeleteExpiredSessions(ctx, testNow.Add(48*time.Hour))
	if err != nil {
		t.Fatalf("DeleteExpiredSessions: %v", err)
	}
	if deleted != 3 {
		t.Fatalf("deleted = %d, want 3", deleted)
	}
}

func TestAuditAppendAndCount(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()

	if err := st.AppendAudit(ctx, AuditEvent{
		Event: EventLoginFailure, Outcome: OutcomeFailure,
		Email: "audit@example.com", IP: "10.0.0.1", Detail: "wrong password",
	}); err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}
	if err := st.AppendAudit(ctx, AuditEvent{Event: EventLoginFailure, Outcome: OutcomeFailure}); err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}
	n, err := st.CountAudit(ctx, EventLoginFailure)
	if err != nil {
		t.Fatalf("CountAudit: %v", err)
	}
	if n != 2 {
		t.Fatalf("count = %d, want 2", n)
	}
	if err := st.AppendAudit(ctx, AuditEvent{}); err == nil {
		t.Fatal("audit rows without an event name must be rejected")
	}
}

func TestSigningKeys(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()

	if _, err := st.ActiveSigningKey(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound on empty store, got %v", err)
	}
	key := SigningKey{KID: "kid-1", Alg: "RS256", PublicJWK: `{"kty":"RSA"}`, PrivatePEM: "pem"}
	if err := st.InsertSigningKey(ctx, key, testNow); err != nil {
		t.Fatalf("InsertSigningKey: %v", err)
	}
	if err := st.InsertSigningKey(ctx, key, testNow); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate kid should conflict, got %v", err)
	}
	active, err := st.ActiveSigningKey(ctx)
	if err != nil {
		t.Fatalf("ActiveSigningKey: %v", err)
	}
	if active.KID != "kid-1" || active.CreatedAt != testNow.Unix() {
		t.Fatalf("unexpected key: %+v", active)
	}
	all, err := st.ListSigningKeys(ctx)
	if err != nil {
		t.Fatalf("ListSigningKeys: %v", err)
	}
	if len(all) != 1 {
		t.Fatalf("len = %d, want 1", len(all))
	}
}
