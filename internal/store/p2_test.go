package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestDeviceCodeStore(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()
	if err := st.CreateClient(ctx, Client{ClientID: "rp_device", Name: "cli", Type: ClientTypePublic,
		RedirectURIs: []string{}, AllowedScopes: []string{"openid"}}, testNow); err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	code := DeviceCode{
		DeviceHash: []byte("device-hash"), UserCode: "ABCD2345", ClientID: "rp_device",
		Scope: "openid", Interval: 5, ExpiresAt: testNow.Add(10 * time.Minute).Unix(),
	}
	if err := st.CreateDeviceCode(ctx, code, testNow); err != nil {
		t.Fatalf("CreateDeviceCode: %v", err)
	}
	if err := st.CreateDeviceCode(ctx, code, testNow); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate user code: %v", err)
	}
	loaded, err := st.DeviceCodeByDeviceHash(ctx, code.DeviceHash)
	if err != nil || loaded.Status != DeviceStatusPending {
		t.Fatalf("by hash: %+v err=%v", loaded, err)
	}
	if _, err := st.DeviceCodeByUserCode(ctx, "ABCD2345"); err != nil {
		t.Fatalf("by user code: %v", err)
	}
	if _, err := st.DeviceCodeByUserCode(ctx, "NOPE"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown code: %v", err)
	}

	// Approving twice fails: the code is no longer pending.
	if _, err := st.ApproveDeviceCode(ctx, "ABCD2345", "u_1", testNow); err != nil {
		t.Fatalf("approve: %v", err)
	}
	if _, err := st.ApproveDeviceCode(ctx, "ABCD2345", "u_1", testNow); !errors.Is(err, ErrNotFound) {
		t.Fatalf("double approve: %v", err)
	}
	if err := st.RecordDevicePoll(ctx, code.DeviceHash, testNow, 10); err != nil {
		t.Fatalf("record poll: %v", err)
	}
	consumed, err := st.ConsumeApprovedDeviceCode(ctx, code.DeviceHash)
	if err != nil || consumed.UserID != "u_1" || consumed.Status != DeviceStatusConsumed {
		t.Fatalf("consume: %+v err=%v", consumed, err)
	}
	if _, err := st.ConsumeApprovedDeviceCode(ctx, code.DeviceHash); !errors.Is(err, ErrAlreadyUsed) {
		t.Fatalf("second consume: %v", err)
	}

	// A separate pending code can be denied.
	second := DeviceCode{DeviceHash: []byte("device-2"), UserCode: "WXYZ2345", ClientID: "rp_device",
		Scope: "openid", ExpiresAt: testNow.Add(time.Minute).Unix()}
	if err := st.CreateDeviceCode(ctx, second, testNow); err != nil {
		t.Fatalf("second device code: %v", err)
	}
	if err := st.DenyDeviceCode(ctx, "WXYZ2345", testNow); err != nil {
		t.Fatalf("deny: %v", err)
	}
	if err := st.DenyDeviceCode(ctx, "WXYZ2345", testNow); !errors.Is(err, ErrNotFound) {
		t.Fatalf("double deny: %v", err)
	}
	if n, err := st.DeleteExpiredDeviceCodes(ctx, testNow.Add(11*time.Minute)); err != nil || n != 2 {
		t.Fatalf("purge = %d err=%v", n, err)
	}
}

func TestAPITokenStore(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()
	user, err := st.CreateUser(ctx, User{Email: "api-store@example.com", PasswordHash: "x"}, testNow)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	token, err := st.CreateAPIToken(ctx, APIToken{
		UserID: user.ID, Name: "cli", Prefix: "asv_abc", TokenHash: []byte("api-hash"),
		Scopes: "profile email", ExpiresAt: testNow.Add(24 * time.Hour).Unix(),
	}, testNow)
	if err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}
	if token.ID == "" || token.CreatedAt == 0 {
		t.Fatalf("incomplete token: %+v", token)
	}
	loaded, err := st.APITokenByHash(ctx, []byte("api-hash"))
	if err != nil || !loaded.Valid(testNow) {
		t.Fatalf("by hash: %+v err=%v", loaded, err)
	}
	if loaded.Valid(testNow.Add(48 * time.Hour)) {
		t.Fatal("expired token must be invalid")
	}
	tokens, err := st.ListAPITokens(ctx, user.ID)
	if err != nil || len(tokens) != 1 {
		t.Fatalf("list = %d err=%v", len(tokens), err)
	}
	if n, err := st.CountActiveAPITokens(ctx, user.ID, testNow); err != nil || n != 1 {
		t.Fatalf("count = %d err=%v", n, err)
	}
	if err := st.TouchAPIToken(ctx, token.ID, testNow.Add(time.Minute)); err != nil {
		t.Fatalf("touch: %v", err)
	}
	if err := st.RevokeAPIToken(ctx, "other", token.ID, testNow); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-user revoke: %v", err)
	}
	if err := st.RevokeAPIToken(ctx, user.ID, token.ID, testNow); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	loaded, err = st.APITokenByHash(ctx, []byte("api-hash"))
	if err != nil || loaded.Valid(testNow) {
		t.Fatalf("revoked token still valid: %+v err=%v", loaded, err)
	}
	if n, err := st.DeleteExpiredAPITokens(ctx, testNow.Add(48*time.Hour)); err != nil || n != 1 {
		t.Fatalf("purge = %d err=%v", n, err)
	}
	if _, err := st.APITokenByHash(ctx, []byte("missing")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing token: %v", err)
	}
}

func TestRetireSigningKey(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()
	if err := st.InsertSigningKey(ctx, SigningKey{KID: "kid-a", Alg: "RS256", PublicJWK: "{}", PrivatePEM: "pem"}, testNow); err != nil {
		t.Fatalf("insert: %v", err)
	}
	if err := st.RetireSigningKey(ctx, "kid-a", testNow); err != nil {
		t.Fatalf("retire: %v", err)
	}
	if err := st.RetireSigningKey(ctx, "kid-a", testNow); !errors.Is(err, ErrNotFound) {
		t.Fatalf("double retire: %v", err)
	}
	if _, err := st.ActiveSigningKey(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("retired key still active: %v", err)
	}
	all, err := st.ListAllSigningKeys(ctx)
	if err != nil || len(all) != 1 || all[0].RetiredAt == 0 {
		t.Fatalf("list all = %+v err=%v", all, err)
	}
}
