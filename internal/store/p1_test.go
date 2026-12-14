package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestClientHelpers(t *testing.T) {
	t.Parallel()
	client := Client{
		Type:                   ClientTypeConfidential,
		RedirectURIs:           []string{"https://a.example/cb"},
		PostLogoutRedirectURIs: []string{"https://a.example/"},
		AllowedScopes:          []string{"openid", "email"},
	}
	if !client.AllowsRedirect("https://a.example/cb") {
		t.Fatal("registered redirect should match")
	}
	if client.AllowsRedirect("https://a.example/cb/extra") {
		t.Fatal("redirect matching must be exact")
	}
	if !client.AllowsPostLogoutRedirect("https://a.example/") {
		t.Fatal("logout redirect should match")
	}
	if client.AllowsScope("openid profile") {
		t.Fatal("unregistered scope must be rejected")
	}
	if !client.AllowsScope("openid email") {
		t.Fatal("registered scopes should pass")
	}
	if !client.Enabled() || client.IsPublic() {
		t.Fatal("unexpected client flags")
	}
}

func TestClientCRUD(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()

	base := Client{
		ClientID: "rp_test", Name: "test", Type: ClientTypeConfidential,
		RedirectURIs: []string{"https://x.example/cb"}, AllowedScopes: []string{"openid"},
	}
	if err := st.CreateClient(ctx, base, testNow); err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	if err := st.CreateClient(ctx, base, testNow); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate client: %v", err)
	}
	client, err := st.ClientByID(ctx, "rp_test")
	if err != nil {
		t.Fatalf("ClientByID: %v", err)
	}
	if len(client.RedirectURIs) != 1 || client.RedirectURIs[0] != "https://x.example/cb" {
		t.Fatalf("redirect uris = %v", client.RedirectURIs)
	}
	if err := st.UpdateClientSecret(ctx, "rp_test", []byte("hash")); err != nil {
		t.Fatalf("UpdateClientSecret: %v", err)
	}
	if err := st.SetClientDisabled(ctx, "rp_test", true, testNow); err != nil {
		t.Fatalf("SetClientDisabled: %v", err)
	}
	client, err = st.ClientByID(ctx, "rp_test")
	if err != nil || client.Enabled() {
		t.Fatalf("client should be disabled: %+v err=%v", client, err)
	}
	if _, err := st.ClientByID(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
	if n, err := st.CountClients(ctx); err != nil || n != 1 {
		t.Fatalf("CountClients = %d err=%v", n, err)
	}
}

func TestAuthCodeSingleUse(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()
	user, err := st.CreateUser(ctx, User{Email: "code@example.com", PasswordHash: "x"}, testNow)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := st.CreateClient(ctx, Client{ClientID: "rp", Name: "rp", Type: ClientTypePublic,
		RedirectURIs: []string{"https://rp/cb"}, AllowedScopes: []string{"openid"}}, testNow); err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	code := AuthCode{
		CodeHash: []byte("code-hash"), ClientID: "rp", UserID: user.ID,
		RedirectURI: "https://rp/cb", Scope: "openid", Nonce: "n",
		CodeChallenge: "challenge", CodeChallengeMethod: "S256",
		CreatedAt: testNow.Unix(), ExpiresAt: testNow.Add(time.Minute).Unix(),
	}
	if err := st.CreateAuthCode(ctx, code); err != nil {
		t.Fatalf("CreateAuthCode: %v", err)
	}
	consumed, err := st.ConsumeAuthCode(ctx, code.CodeHash, testNow)
	if err != nil {
		t.Fatalf("ConsumeAuthCode: %v", err)
	}
	if consumed.UserID != user.ID || consumed.UsedAt == 0 {
		t.Fatalf("unexpected code: %+v", consumed)
	}
	if _, err := st.ConsumeAuthCode(ctx, code.CodeHash, testNow); !errors.Is(err, ErrAlreadyUsed) {
		t.Fatalf("second consume: %v", err)
	}
	if _, err := st.ConsumeAuthCode(ctx, []byte("unknown"), testNow); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown code: %v", err)
	}
	deleted, err := st.DeleteExpiredAuthCodes(ctx, testNow.Add(time.Hour))
	if err != nil || deleted != 1 {
		t.Fatalf("delete expired = %d err=%v", deleted, err)
	}
}

func TestRefreshRotationAndReuse(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()
	user, err := st.CreateUser(ctx, User{Email: "refresh@example.com", PasswordHash: "x"}, testNow)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	first := RefreshToken{
		TokenHash: []byte("first"), FamilyID: "fam-1", UserID: user.ID, ClientID: "rp",
		Scope: "openid offline_access", AuthTime: testNow.Unix(),
		CreatedAt: testNow.Unix(), ExpiresAt: testNow.Add(24 * time.Hour).Unix(),
	}
	if err := st.CreateRefreshToken(ctx, first); err != nil {
		t.Fatalf("CreateRefreshToken: %v", err)
	}
	next := RefreshToken{
		TokenHash: []byte("second"), FamilyID: first.FamilyID, UserID: user.ID, ClientID: "rp",
		Scope: first.Scope, AuthTime: first.AuthTime,
		CreatedAt: testNow.Unix(), ExpiresAt: testNow.Add(24 * time.Hour).Unix(),
	}
	if err := st.RotateRefreshToken(ctx, first.TokenHash, next, testNow); err != nil {
		t.Fatalf("RotateRefreshToken: %v", err)
	}
	loaded, err := st.RefreshTokenByHash(ctx, first.TokenHash)
	if err != nil || loaded.RotatedAt == 0 {
		t.Fatalf("old token not marked rotated: %+v err=%v", loaded, err)
	}
	if err := st.RotateRefreshToken(ctx, first.TokenHash, next, testNow); !errors.Is(err, ErrAlreadyUsed) {
		t.Fatalf("reuse should be ErrAlreadyUsed, got %v", err)
	}
	revoked, err := st.RevokeRefreshFamily(ctx, first.FamilyID, testNow)
	if err != nil || revoked != 2 {
		t.Fatalf("revoke family = %d err=%v", revoked, err)
	}
	second, err := st.RefreshTokenByHash(ctx, next.TokenHash)
	if err != nil || second.RevokedAt == 0 {
		t.Fatalf("family token not revoked: %+v err=%v", second, err)
	}

	// Expired tokens cannot rotate.
	expired := RefreshToken{
		TokenHash: []byte("expired"), FamilyID: "fam-2", UserID: user.ID, ClientID: "rp",
		Scope: "openid", CreatedAt: testNow.Unix(), ExpiresAt: testNow.Add(-time.Hour).Unix(),
	}
	if err := st.CreateRefreshToken(ctx, expired); err != nil {
		t.Fatalf("CreateRefreshToken expired: %v", err)
	}
	if err := st.RotateRefreshToken(ctx, expired.TokenHash, next, testNow); !errors.Is(err, ErrRefreshExpired) {
		t.Fatalf("expired rotation: %v", err)
	}
}

func TestConsentUpsert(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()
	user, err := st.CreateUser(ctx, User{Email: "consent@example.com", PasswordHash: "x"}, testNow)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := st.CreateClient(ctx, Client{ClientID: "rp", Name: "rp", Type: ClientTypePublic,
		RedirectURIs: []string{"https://rp/cb"}, AllowedScopes: []string{"openid", "email"}}, testNow); err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	if _, err := st.ConsentScope(ctx, user.ID, "rp"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected no consent, got %v", err)
	}
	if err := st.UpsertConsent(ctx, user.ID, "rp", "openid email", testNow); err != nil {
		t.Fatalf("UpsertConsent: %v", err)
	}
	if err := st.UpsertConsent(ctx, user.ID, "rp", "openid", testNow.Add(time.Minute)); err != nil {
		t.Fatalf("second UpsertConsent: %v", err)
	}
	scope, err := st.ConsentScope(ctx, user.ID, "rp")
	if err != nil || scope != "openid" {
		t.Fatalf("consent scope = %q err=%v", scope, err)
	}
}

func TestWebAuthnStore(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()
	user, err := st.CreateUser(ctx, User{Email: "wa@example.com", PasswordHash: "x"}, testNow)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	cred := WebAuthnCredential{
		ID: []byte("cred-1"), UserID: user.ID, PublicKey: []byte("cose"),
		AAGUID: []byte("aaguid"), SignCount: 0, Transports: []string{"internal"},
		Flags: 0x41, Name: "laptop", BackupEligible: true,
	}
	if err := st.CreateWebAuthnCredential(ctx, cred, testNow); err != nil {
		t.Fatalf("CreateWebAuthnCredential: %v", err)
	}
	if err := st.CreateWebAuthnCredential(ctx, cred, testNow); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate credential: %v", err)
	}
	loaded, err := st.WebAuthnCredentialByID(ctx, cred.ID)
	if err != nil {
		t.Fatalf("WebAuthnCredentialByID: %v", err)
	}
	if loaded.UserID != user.ID || !loaded.BackupEligible || len(loaded.Transports) != 1 {
		t.Fatalf("unexpected credential: %+v", loaded)
	}
	if err := st.UpdateWebAuthnUsage(ctx, cred.ID, 5, 0x45, testNow.Add(time.Minute)); err != nil {
		t.Fatalf("UpdateWebAuthnUsage: %v", err)
	}
	loaded, err = st.WebAuthnCredentialByID(ctx, cred.ID)
	if err != nil || loaded.SignCount != 5 || loaded.LastUsedAt == 0 {
		t.Fatalf("usage not stored: %+v err=%v", loaded, err)
	}
	if err := st.RenameWebAuthnCredential(ctx, user.ID, cred.ID, "phone"); err != nil {
		t.Fatalf("RenameWebAuthnCredential: %v", err)
	}
	list, err := st.ListWebAuthnCredentials(ctx, user.ID)
	if err != nil || len(list) != 1 || list[0].Name != "phone" {
		t.Fatalf("list = %+v err=%v", list, err)
	}
	if err := st.DeleteWebAuthnCredential(ctx, "other-user", cred.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-user delete should fail, got %v", err)
	}
	if err := st.DeleteWebAuthnCredential(ctx, user.ID, cred.ID); err != nil {
		t.Fatalf("DeleteWebAuthnCredential: %v", err)
	}
	if n, err := st.CountWebAuthnCredentials(ctx, user.ID); err != nil || n != 0 {
		t.Fatalf("count = %d err=%v", n, err)
	}
}

func TestWebAuthnChallengesAreSingleUse(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()
	challenge := WebAuthnChallenge{ID: "chal-1", Kind: WebAuthnKindLogin, SessionData: `{"challenge":"x"}`}
	if err := st.CreateWebAuthnChallenge(ctx, challenge, testNow); err != nil {
		t.Fatalf("CreateWebAuthnChallenge: %v", err)
	}
	got, err := st.TakeWebAuthnChallenge(ctx, "chal-1", testNow)
	if err != nil || got.Kind != WebAuthnKindLogin {
		t.Fatalf("TakeWebAuthnChallenge: %+v err=%v", got, err)
	}
	if _, err := st.TakeWebAuthnChallenge(ctx, "chal-1", testNow); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second take should be ErrNotFound, got %v", err)
	}
	expired := WebAuthnChallenge{ID: "chal-2", Kind: WebAuthnKindRegister, SessionData: "{}",
		CreatedAt: testNow.Add(-time.Hour).Unix(), ExpiresAt: testNow.Add(-time.Minute).Unix()}
	if err := st.CreateWebAuthnChallenge(ctx, expired, testNow.Add(-time.Hour)); err != nil {
		t.Fatalf("create expired challenge: %v", err)
	}
	// CreateWebAuthnChallenge overrides expiry to now+5m, so force an old row.
	if _, err := st.db.ExecContext(ctx, `UPDATE webauthn_challenges SET expires_at = ? WHERE id = ?`,
		testNow.Add(-time.Minute).Unix(), "chal-2"); err != nil {
		t.Fatalf("age challenge: %v", err)
	}
	if _, err := st.TakeWebAuthnChallenge(ctx, "chal-2", testNow); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired challenge should be rejected, got %v", err)
	}
	if n, err := st.DeleteExpiredWebAuthnChallenges(ctx, testNow); err != nil || n != 1 {
		t.Fatalf("purge = %d err=%v", n, err)
	}
}

func TestEmailTokens(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()
	user, err := st.CreateUser(ctx, User{Email: "mail@example.com", PasswordHash: "x"}, testNow)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	token := EmailToken{TokenHash: []byte("mail-token"), UserID: user.ID, Purpose: EmailPurposeReset,
		CreatedAt: testNow.Unix(), ExpiresAt: testNow.Add(time.Hour).Unix()}
	if err := st.CreateEmailToken(ctx, token, testNow); err != nil {
		t.Fatalf("CreateEmailToken: %v", err)
	}
	if _, err := st.ConsumeEmailToken(ctx, token.TokenHash, EmailPurposeVerify, testNow); !errors.Is(err, ErrNotFound) {
		t.Fatalf("wrong purpose should be ErrNotFound, got %v", err)
	}
	if _, err := st.ConsumeEmailToken(ctx, token.TokenHash, EmailPurposeReset, testNow); err != nil {
		t.Fatalf("ConsumeEmailToken: %v", err)
	}
	if _, err := st.ConsumeEmailToken(ctx, token.TokenHash, EmailPurposeReset, testNow); !errors.Is(err, ErrAlreadyUsed) {
		t.Fatalf("second consume: %v", err)
	}

	// Creating a new token invalidates the previous outstanding one.
	newer := EmailToken{TokenHash: []byte("mail-token-2"), UserID: user.ID, Purpose: EmailPurposeReset,
		CreatedAt: testNow.Unix(), ExpiresAt: testNow.Add(time.Hour).Unix()}
	if err := st.CreateEmailToken(ctx, newer, testNow.Add(time.Minute)); err != nil {
		t.Fatalf("CreateEmailToken newer: %v", err)
	}
	if _, err := st.ConsumeEmailToken(ctx, newer.TokenHash, EmailPurposeReset, testNow.Add(time.Minute)); err != nil {
		t.Fatalf("newest token should work: %v", err)
	}
}

func TestUserRolesListingAndDelete(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()
	alice, err := st.CreateUser(ctx, User{Email: "alice@example.com", PasswordHash: "x"}, testNow)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	bob, err := st.CreateUser(ctx, User{Email: "bob@example.com", PasswordHash: "x"}, testNow.Add(time.Second))
	if err != nil {
		t.Fatalf("CreateUser bob: %v", err)
	}
	if alice.Role != RoleUser {
		t.Fatalf("default role = %q", alice.Role)
	}
	if err := st.SetRole(ctx, alice.ID, RoleAdmin, testNow); err != nil {
		t.Fatalf("SetRole: %v", err)
	}
	alice, err = st.UserByID(ctx, alice.ID)
	if err != nil || !alice.IsAdmin() {
		t.Fatalf("role not applied: %+v err=%v", alice, err)
	}
	if err := st.SetRole(ctx, alice.ID, "superuser", testNow); err == nil {
		t.Fatal("invalid role must be rejected")
	}
	if err := st.SetStatus(ctx, bob.ID, UserStatusDisabled, testNow); err != nil {
		t.Fatalf("SetStatus: %v", err)
	}
	if err := st.SetStatus(ctx, bob.ID, "paused", testNow); err == nil {
		t.Fatal("invalid status must be rejected")
	}

	users, total, err := st.ListUsers(ctx, UserFilter{Query: "alice"})
	if err != nil || total != 1 || len(users) != 1 {
		t.Fatalf("ListUsers = %d/%d err=%v", len(users), total, err)
	}
	if _, total, err = st.ListUsers(ctx, UserFilter{}); err != nil || total != 2 {
		t.Fatalf("total users = %d err=%v", total, err)
	}
	if n, err := st.CountUsers(ctx); err != nil || n != 2 {
		t.Fatalf("CountUsers = %d err=%v", n, err)
	}

	// Deleting a user cascades sessions.
	if _, err := st.CreateSession(ctx, Session{UserID: bob.ID, CreatedAt: testNow.Unix(),
		LastSeenAt: testNow.Unix(), IdleExpiresAt: testNow.Add(time.Hour).Unix(),
		AbsoluteExpiresAt: testNow.Add(2 * time.Hour).Unix()}, []byte("bob-session")); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if err := st.DeleteUser(ctx, bob.ID); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	if _, err := st.UserByID(ctx, bob.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted user still present: %v", err)
	}
	if _, err := st.SessionByTokenHash(ctx, []byte("bob-session")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("session not cascaded: %v", err)
	}
}

func TestAuditListFilter(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if err := st.AppendAudit(ctx, AuditEvent{Event: EventLoginFailure, Outcome: OutcomeFailure,
			Email: "filter@example.com", Detail: "wrong password"}); err != nil {
			t.Fatalf("AppendAudit: %v", err)
		}
	}
	if err := st.AppendAudit(ctx, AuditEvent{Event: EventLoginSuccess, Outcome: OutcomeSuccess,
		Email: "filter@example.com"}); err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}
	rows, total, err := st.ListAudit(ctx, AuditFilter{Event: EventLoginFailure})
	if err != nil || total != 3 || len(rows) != 3 {
		t.Fatalf("filtered audit = %d/%d err=%v", len(rows), total, err)
	}
	if rows[0].Event != EventLoginFailure || rows[0].Email != "filter@example.com" {
		t.Fatalf("unexpected row: %+v", rows[0])
	}
}

// TestMigrationFromV1 verifies that a P0 database gains users.role on open.
func TestMigrationFromV1(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "v1.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatalf("open raw db: %v", err)
	}
	v1 := `
CREATE TABLE schema_meta (version INTEGER NOT NULL);
INSERT INTO schema_meta (version) VALUES (1);
CREATE TABLE users (
    id TEXT PRIMARY KEY, email TEXT NOT NULL, email_normalized TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL DEFAULT '', password_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active', email_verified_at INTEGER,
    failed_login_count INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0,
    password_changed_at INTEGER NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
INSERT INTO users (id, email, email_normalized, password_hash, password_changed_at, created_at, updated_at)
VALUES ('u_old', 'old@example.com', 'old@example.com', 'x', 1, 1, 1);
`
	if _, err := db.ExecContext(context.Background(), v1); err != nil {
		t.Fatalf("build v1 schema: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close raw db: %v", err)
	}

	st, err := Open(context.Background(), path)
	if err != nil {
		t.Fatalf("Open migrated db: %v", err)
	}
	defer func() { _ = st.Close() }()

	user, err := st.UserByEmail(context.Background(), "old@example.com")
	if err != nil {
		t.Fatalf("UserByEmail after migration: %v", err)
	}
	if user.Role != RoleUser {
		t.Fatalf("role after migration = %q", user.Role)
	}
}
