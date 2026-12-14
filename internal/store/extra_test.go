package store

import (
	"context"
	"testing"
	"time"
)

func TestSessionListingAndCounts(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()
	user, err := st.CreateUser(ctx, User{Email: "list-sessions@example.com", PasswordHash: "x"}, testNow)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	for i := 0; i < 2; i++ {
		if _, err := st.CreateSession(ctx, Session{
			UserID: user.ID, CreatedAt: testNow.Unix() + int64(i), LastSeenAt: testNow.Unix(),
			IdleExpiresAt:     testNow.Add(time.Hour).Unix(),
			AbsoluteExpiresAt: testNow.Add(2 * time.Hour).Unix(),
			IP:                "127.0.0.1", UserAgent: "test",
		}, []byte{byte(i + 1), 9, 9}); err != nil {
			t.Fatalf("CreateSession: %v", err)
		}
	}
	sessions, err := st.ListSessionsForUser(ctx, user.ID)
	if err != nil || len(sessions) != 2 {
		t.Fatalf("sessions = %d err=%v", len(sessions), err)
	}
	if n, err := st.CountActiveSessions(ctx, testNow); err != nil || n != 2 {
		t.Fatalf("active = %d err=%v", n, err)
	}
	if n, err := st.CountActiveSessions(ctx, testNow.Add(3*time.Hour)); err != nil || n != 0 {
		t.Fatalf("expired active = %d err=%v", n, err)
	}
}

func TestAccessTokenRevocation(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()
	user, err := st.CreateUser(ctx, User{Email: "access@example.com", PasswordHash: "x"}, testNow)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	token := AccessToken{
		TokenHash: []byte("access-hash"), UserID: user.ID, ClientID: "rp", Scope: "openid",
		CreatedAt: testNow.Unix(), ExpiresAt: testNow.Add(time.Hour).Unix(),
	}
	if err := st.CreateAccessToken(ctx, token); err != nil {
		t.Fatalf("CreateAccessToken: %v", err)
	}
	loaded, err := st.AccessTokenByHash(ctx, token.TokenHash)
	if err != nil || !loaded.Valid(testNow) {
		t.Fatalf("AccessTokenByHash: %+v err=%v", loaded, err)
	}
	if loaded.Valid(testNow.Add(2 * time.Hour)) {
		t.Fatal("expired access token must be invalid")
	}
	revoked, err := st.RevokeAccessTokensForUser(ctx, user.ID, testNow)
	if err != nil || revoked != 1 {
		t.Fatalf("revoke access = %d err=%v", revoked, err)
	}
	loaded, err = st.AccessTokenByHash(ctx, token.TokenHash)
	if err != nil || loaded.Valid(testNow) {
		t.Fatalf("token should be revoked: %+v err=%v", loaded, err)
	}
	if _, err := st.AccessTokenByHash(ctx, []byte("missing")); err != ErrNotFound {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestRefreshTokenUserRevocationAndCount(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()
	user, err := st.CreateUser(ctx, User{Email: "refresh-count@example.com", PasswordHash: "x"}, testNow)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	for i := 0; i < 2; i++ {
		if err := st.CreateRefreshToken(ctx, RefreshToken{
			TokenHash: []byte{byte(i), 7}, FamilyID: "fam", UserID: user.ID, ClientID: "rp",
			Scope: "openid", CreatedAt: testNow.Unix(), ExpiresAt: testNow.Add(time.Hour).Unix(),
		}); err != nil {
			t.Fatalf("CreateRefreshToken: %v", err)
		}
	}
	if n, err := st.CountActiveRefreshTokens(ctx, user.ID, testNow); err != nil || n != 2 {
		t.Fatalf("count = %d err=%v", n, err)
	}
	revoked, err := st.RevokeRefreshTokensForUser(ctx, user.ID, testNow)
	if err != nil || revoked != 2 {
		t.Fatalf("revoked = %d err=%v", revoked, err)
	}
	if n, err := st.CountActiveRefreshTokens(ctx, user.ID, testNow); err != nil || n != 0 {
		t.Fatalf("count after revoke = %d err=%v", n, err)
	}
	if _, err := st.RefreshTokenByHash(ctx, []byte("missing")); err != ErrNotFound {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestEmailTokenInvalidateAndPurge(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()
	user, err := st.CreateUser(ctx, User{Email: "purge@example.com", PasswordHash: "x"}, testNow)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	token := EmailToken{TokenHash: []byte("purge-token"), UserID: user.ID, Purpose: EmailPurposeVerify,
		CreatedAt: testNow.Unix(), ExpiresAt: testNow.Add(time.Hour).Unix()}
	if err := st.CreateEmailToken(ctx, token, testNow); err != nil {
		t.Fatalf("CreateEmailToken: %v", err)
	}
	if err := st.InvalidateEmailTokens(ctx, user.ID, EmailPurposeVerify, testNow); err != nil {
		t.Fatalf("InvalidateEmailTokens: %v", err)
	}
	if _, err := st.ConsumeEmailToken(ctx, token.TokenHash, EmailPurposeVerify, testNow); err != ErrAlreadyUsed {
		t.Fatalf("invalidated token: %v", err)
	}
	if n, err := st.DeleteExpiredEmailTokens(ctx, testNow.Add(2*time.Hour)); err != nil || n != 1 {
		t.Fatalf("purged = %d err=%v", n, err)
	}
}

func TestPurgeExpiredTokens(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()
	user, err := st.CreateUser(ctx, User{Email: "purge-tokens@example.com", PasswordHash: "x"}, testNow)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := st.CreateAccessToken(ctx, AccessToken{
		TokenHash: []byte("expired-access"), UserID: user.ID, ClientID: "rp",
		CreatedAt: testNow.Add(-2 * time.Hour).Unix(), ExpiresAt: testNow.Add(-time.Hour).Unix(),
	}); err != nil {
		t.Fatalf("CreateAccessToken: %v", err)
	}
	if err := st.CreateRefreshToken(ctx, RefreshToken{
		TokenHash: []byte("expired-refresh"), FamilyID: "fam", UserID: user.ID, ClientID: "rp",
		CreatedAt: testNow.Add(-48 * time.Hour).Unix(), ExpiresAt: testNow.Add(-time.Hour).Unix(),
	}); err != nil {
		t.Fatalf("CreateRefreshToken: %v", err)
	}
	if n, err := st.DeleteExpiredAccessTokens(ctx, testNow); err != nil || n != 1 {
		t.Fatalf("access purge = %d err=%v", n, err)
	}
	if n, err := st.DeleteExpiredRefreshTokens(ctx, testNow); err != nil || n != 1 {
		t.Fatalf("refresh purge = %d err=%v", n, err)
	}
	if n, err := st.DeleteExpiredAccessTokens(ctx, testNow); err != nil || n != 0 {
		t.Fatalf("second access purge = %d err=%v", n, err)
	}
}

func TestMarkEmailVerifiedIdempotent(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()
	user, err := st.CreateUser(ctx, User{Email: "verify-once@example.com", PasswordHash: "x"}, testNow)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := st.MarkEmailVerified(ctx, user.ID, testNow); err != nil {
		t.Fatalf("MarkEmailVerified: %v", err)
	}
	if err := st.MarkEmailVerified(ctx, user.ID, testNow.Add(time.Minute)); err != nil {
		t.Fatalf("second MarkEmailVerified: %v", err)
	}
	loaded, err := st.UserByID(ctx, user.ID)
	if err != nil || !loaded.EmailVerified() {
		t.Fatalf("not verified: %+v err=%v", loaded, err)
	}
	if loaded.EmailVerifiedAt != testNow.Unix() {
		t.Fatalf("timestamp moved: %d", loaded.EmailVerifiedAt)
	}
	if err := st.MarkEmailVerified(ctx, "missing", testNow); err != ErrNotFound {
		t.Fatalf("unknown user: %v", err)
	}
}

func TestUpdatePasswordHash(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()
	user, err := st.CreateUser(ctx, User{Email: "hash@example.com", PasswordHash: "old"}, testNow)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := st.UpdatePasswordHash(ctx, user.ID, "new", testNow.Add(time.Minute)); err != nil {
		t.Fatalf("UpdatePasswordHash: %v", err)
	}
	loaded, err := st.UserByID(ctx, user.ID)
	if err != nil || loaded.PasswordHash != "new" {
		t.Fatalf("hash not updated: %+v err=%v", loaded, err)
	}
	if err := st.UpdatePasswordHash(ctx, "missing", "x", testNow); err != ErrNotFound {
		t.Fatalf("unknown user: %v", err)
	}
}

func TestRevokeSessionAndAllForUser(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()
	user, err := st.CreateUser(ctx, User{Email: "revoke-store@example.com", PasswordHash: "x"}, testNow)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	sess, err := st.CreateSession(ctx, Session{
		UserID: user.ID, CreatedAt: testNow.Unix(), LastSeenAt: testNow.Unix(),
		IdleExpiresAt: testNow.Add(time.Hour).Unix(), AbsoluteExpiresAt: testNow.Add(2 * time.Hour).Unix(),
	}, []byte("revoke-hash"))
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if err := st.RevokeSession(ctx, sess.ID, testNow); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	if err := st.RevokeSession(ctx, sess.ID, testNow); err != ErrNotFound {
		t.Fatalf("double revoke: %v", err)
	}
	if _, err := st.RevokeAllForUser(ctx, user.ID, testNow); err != nil {
		t.Fatalf("RevokeAllForUser: %v", err)
	}
	if _, err := st.RevokeAllForUser(ctx, user.ID, testNow); err != nil {
		t.Fatalf("second RevokeAllForUser: %v", err)
	}
}
