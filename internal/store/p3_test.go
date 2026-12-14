package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestMFAStore(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()
	user, err := st.CreateUser(ctx, User{Email: "mfa-store@example.com", PasswordHash: "x"}, testNow)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if _, err := st.MFASecretByUser(ctx, user.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected no secret, got %v", err)
	}
	if err := st.UpsertMFASecret(ctx, user.ID, "JBSWY3DPEHPK3PXP", testNow); err != nil {
		t.Fatalf("UpsertMFASecret: %v", err)
	}
	secret, err := st.MFASecretByUser(ctx, user.ID)
	if err != nil || secret.Enabled() || secret.Secret != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("pending secret = %+v err=%v", secret, err)
	}
	if err := st.EnableMFA(ctx, user.ID, testNow); err != nil {
		t.Fatalf("EnableMFA: %v", err)
	}
	secret, err = st.MFASecretByUser(ctx, user.ID)
	if err != nil || !secret.Enabled() {
		t.Fatalf("enabled = %+v err=%v", secret, err)
	}

	// Steps must increase strictly.
	if ok, err := st.AcceptMFAStep(ctx, user.ID, 100); err != nil || !ok {
		t.Fatalf("first step = %v err=%v", ok, err)
	}
	if ok, err := st.AcceptMFAStep(ctx, user.ID, 100); err != nil || ok {
		t.Fatalf("replayed step accepted: %v err=%v", ok, err)
	}
	if ok, err := st.AcceptMFAStep(ctx, user.ID, 99); err != nil || ok {
		t.Fatalf("older step accepted: %v err=%v", ok, err)
	}
	if ok, err := st.AcceptMFAStep(ctx, user.ID, 101); err != nil || !ok {
		t.Fatalf("newer step rejected: %v err=%v", ok, err)
	}

	hashes := [][]byte{[]byte("hash-1"), []byte("hash-2")}
	if err := st.ReplaceRecoveryCodes(ctx, user.ID, hashes); err != nil {
		t.Fatalf("ReplaceRecoveryCodes: %v", err)
	}
	if n, err := st.CountUnusedRecoveryCodes(ctx, user.ID); err != nil || n != 2 {
		t.Fatalf("count = %d err=%v", n, err)
	}
	if err := st.ConsumeRecoveryCode(ctx, user.ID, []byte("hash-1"), testNow); err != nil {
		t.Fatalf("consume: %v", err)
	}
	if err := st.ConsumeRecoveryCode(ctx, user.ID, []byte("hash-1"), testNow); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second consume: %v", err)
	}
	if n, err := st.CountUnusedRecoveryCodes(ctx, user.ID); err != nil || n != 1 {
		t.Fatalf("count after consume = %d err=%v", n, err)
	}
	if err := st.ConsumeRecoveryCode(ctx, user.ID, []byte("missing"), testNow); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown code: %v", err)
	}

	if err := st.DisableMFA(ctx, user.ID); err != nil {
		t.Fatalf("DisableMFA: %v", err)
	}
	if _, err := st.MFASecretByUser(ctx, user.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("secret not removed: %v", err)
	}
	if n, err := st.CountUnusedRecoveryCodes(ctx, user.ID); err != nil || n != 0 {
		t.Fatalf("recovery codes not removed: %d err=%v", n, err)
	}
}

func TestMFAChallenges(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()
	user, err := st.CreateUser(ctx, User{Email: "mfa-challenge@example.com", PasswordHash: "x"}, testNow)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := st.CreateMFAChallenge(ctx, "challenge-1", user.ID, testNow, 5*time.Minute); err != nil {
		t.Fatalf("CreateMFAChallenge: %v", err)
	}
	userID, err := st.MFAChallengeUser(ctx, "challenge-1", testNow)
	if err != nil || userID != user.ID {
		t.Fatalf("challenge = %q err=%v", userID, err)
	}
	if _, err := st.MFAChallengeUser(ctx, "challenge-1", testNow.Add(6*time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired challenge accepted: %v", err)
	}
	if _, err := st.MFAChallengeUser(ctx, "missing", testNow); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown challenge: %v", err)
	}
	if err := st.DeleteMFAChallenge(ctx, "challenge-1"); err != nil {
		t.Fatalf("DeleteMFAChallenge: %v", err)
	}
	if _, err := st.MFAChallengeUser(ctx, "challenge-1", testNow); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted challenge still valid: %v", err)
	}
	if err := st.CreateMFAChallenge(ctx, "challenge-2", user.ID, testNow.Add(-time.Hour), time.Minute); err != nil {
		t.Fatalf("create expired: %v", err)
	}
	if n, err := st.DeleteExpiredMFAChallenges(ctx, testNow); err != nil || n != 1 {
		t.Fatalf("purge = %d err=%v", n, err)
	}
}

func TestAuditRetentionAndBackup(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	ctx := context.Background()
	if _, err := st.CreateUser(ctx, User{Email: "retention@example.com", PasswordHash: "x"}, testNow); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	old := AuditEvent{At: testNow.Add(-100 * 24 * time.Hour), Event: EventLoginFailure, Outcome: OutcomeFailure}
	fresh := AuditEvent{At: testNow, Event: EventLoginSuccess, Outcome: OutcomeSuccess}
	if err := st.AppendAudit(ctx, old); err != nil {
		t.Fatalf("append old: %v", err)
	}
	if err := st.AppendAudit(ctx, fresh); err != nil {
		t.Fatalf("append fresh: %v", err)
	}
	removed, err := st.DeleteAuditBefore(ctx, testNow.Add(-90*24*time.Hour))
	if err != nil || removed != 1 {
		t.Fatalf("removed = %d err=%v", removed, err)
	}
	if n, err := st.CountAudit(ctx, EventLoginSuccess); err != nil || n != 1 {
		t.Fatalf("fresh audit = %d err=%v", n, err)
	}

	dest := filepath.Join(t.TempDir(), "backup.db")
	if err := st.Backup(ctx, dest); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	restored, err := Open(ctx, dest)
	if err != nil {
		t.Fatalf("Open backup: %v", err)
	}
	defer func() { _ = restored.Close() }()
	if n, err := restored.CountUsers(ctx); err != nil || n != 1 {
		t.Fatalf("backup users = %d err=%v", n, err)
	}
	if err := st.Backup(ctx, ""); err == nil {
		t.Fatal("empty backup path must fail")
	}
	if err := st.Backup(ctx, dest); err == nil {
		t.Fatal("existing backup destination must fail")
	}
}
