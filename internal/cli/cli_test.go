package cli

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"authsvc/internal/config"
	"authsvc/internal/oidc"
	"authsvc/internal/store"
)

var cliNow = time.Unix(1_800_000_000, 0).UTC()

func newRunner(t *testing.T) (*Runner, *store.Store, *bytes.Buffer) {
	t.Helper()
	cfg := config.Defaults()
	cfg.Issuer = "http://authsvc.test"
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("normalize: %v", err)
	}
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "cli.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := oidc.Ensure(context.Background(), st, nil, cliNow); err != nil {
		t.Fatalf("ensure keys: %v", err)
	}
	out := &bytes.Buffer{}
	runner := &Runner{
		Store:  st,
		Config: cfg,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Out:    out,
		Now:    func() time.Time { return cliNow },
	}
	return runner, st, out
}

func TestUserCommands(t *testing.T) {
	t.Parallel()
	runner, st, out := newRunner(t)
	ctx := context.Background()
	user, err := st.CreateUser(ctx, store.User{Email: "cli@example.com", PasswordHash: "x"}, cliNow)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if _, err := st.CreateSession(ctx, store.Session{
		UserID: user.ID, CreatedAt: cliNow.Unix(), LastSeenAt: cliNow.Unix(),
		IdleExpiresAt: cliNow.Add(time.Hour).Unix(), AbsoluteExpiresAt: cliNow.Add(2 * time.Hour).Unix(),
	}, []byte("cli-session")); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	if err := runner.Run(ctx, []string{"user", "disable", "cli@example.com"}); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if !strings.Contains(out.String(), "已停用") {
		t.Fatalf("output = %s", out.String())
	}
	loaded, err := st.UserByID(ctx, user.ID)
	if err != nil || loaded.Status != store.UserStatusDisabled {
		t.Fatalf("user not disabled: %+v err=%v", loaded, err)
	}
	if _, err := st.SessionByTokenHash(ctx, []byte("cli-session")); err != nil {
		t.Fatalf("session should still exist (revoked, not deleted): %v", err)
	}
	sess, err := st.SessionByTokenHash(ctx, []byte("cli-session"))
	if err != nil || sess.RevokedAt == 0 {
		t.Fatalf("session not revoked: %+v err=%v", sess, err)
	}

	if err := runner.Run(ctx, []string{"user", "enable", "cli@example.com"}); err != nil {
		t.Fatalf("enable: %v", err)
	}
	loaded, err = st.UserByID(ctx, user.ID)
	if err != nil || loaded.Status != store.UserStatusActive {
		t.Fatalf("user not enabled: %+v err=%v", loaded, err)
	}

	if err := runner.Run(ctx, []string{"user", "revoke-sessions", "cli@example.com"}); err != nil {
		t.Fatalf("revoke-sessions: %v", err)
	}
	if err := runner.Run(ctx, []string{"user", "promote", "cli@example.com"}); err != nil {
		t.Fatalf("promote: %v", err)
	}
	loaded, err = st.UserByID(ctx, user.ID)
	if err != nil || !loaded.IsAdmin() {
		t.Fatalf("user not promoted: %+v err=%v", loaded, err)
	}

	if err := runner.Run(ctx, []string{"user", "disable", "ghost@example.com"}); err == nil {
		t.Fatal("unknown account must fail")
	}
	if err := runner.Run(ctx, []string{"user", "explode", "cli@example.com"}); err == nil {
		t.Fatal("unknown subcommand must fail")
	}
	if n, err := st.CountAudit(ctx, store.EventAdminUserStatus); err != nil || n < 3 {
		t.Fatalf("audit rows = %d err=%v", n, err)
	}
}

func TestKeyCommands(t *testing.T) {
	t.Parallel()
	runner, st, out := newRunner(t)
	ctx := context.Background()

	keys, err := st.ListAllSigningKeys(ctx)
	if err != nil || len(keys) != 1 {
		t.Fatalf("initial keys = %d err=%v", len(keys), err)
	}
	oldKID := keys[0].KID

	if err := runner.Run(ctx, []string{"key", "rotate"}); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if !strings.Contains(out.String(), "已生成新签名密钥") {
		t.Fatalf("output = %s", out.String())
	}
	keys, err = st.ListAllSigningKeys(ctx)
	if err != nil || len(keys) != 2 {
		t.Fatalf("keys after rotate = %d err=%v", len(keys), err)
	}

	out.Reset()
	if err := runner.Run(ctx, []string{"key", "list"}); err != nil {
		t.Fatalf("list: %v", err)
	}
	listing := out.String()
	if !strings.Contains(listing, "active") || !strings.Contains(listing, "published") || !strings.Contains(listing, oldKID) {
		t.Fatalf("listing = %s", listing)
	}

	if err := runner.Run(ctx, []string{"key", "retire", oldKID}); err != nil {
		t.Fatalf("retire: %v", err)
	}
	keys, err = st.ListAllSigningKeys(ctx)
	if err != nil || len(keys) != 2 {
		t.Fatalf("retired key still listed: %d err=%v", len(keys), err)
	}
	published := 0
	for _, key := range keys {
		if key.RetiredAt == 0 {
			published++
		}
	}
	if published != 1 {
		t.Fatalf("published keys = %d", published)
	}

	if err := runner.Run(ctx, []string{"key", "retire", oldKID}); err == nil {
		t.Fatal("retiring an already retired key must fail")
	}
	remaining := ""
	for _, key := range keys {
		if key.RetiredAt == 0 {
			remaining = key.KID
		}
	}
	if err := runner.Run(ctx, []string{"key", "retire", remaining}); err == nil {
		t.Fatal("retiring the last key must fail")
	}
	if n, err := st.CountAudit(ctx, store.EventKeyRotated); err != nil || n != 1 {
		t.Fatalf("rotate audit = %d err=%v", n, err)
	}
	if n, err := st.CountAudit(ctx, store.EventKeyRetired); err != nil || n != 1 {
		t.Fatalf("retire audit = %d err=%v", n, err)
	}
}

func TestDispatch(t *testing.T) {
	t.Parallel()
	runner, _, out := newRunner(t)
	ctx := context.Background()

	if err := runner.Run(ctx, nil); err == nil {
		t.Fatal("empty args must fail")
	}
	if err := runner.Run(ctx, []string{"help"}); err != nil {
		t.Fatalf("help: %v", err)
	}
	if !strings.Contains(out.String(), "user disable") {
		t.Fatalf("usage output = %s", out.String())
	}
	if err := runner.Run(ctx, []string{"nope"}); err == nil {
		t.Fatal("unknown command must fail")
	}
	if err := runner.Run(ctx, []string{"key", "retire"}); err == nil {
		t.Fatal("retire without kid must fail")
	}
	if err := runner.Run(ctx, []string{"user", "disable"}); err == nil {
		t.Fatal("disable without email must fail")
	}
}

func TestResetMFACommand(t *testing.T) {
	t.Parallel()
	runner, st, out := newRunner(t)
	ctx := context.Background()
	user, err := st.CreateUser(ctx, store.User{Email: "mfa-cli@example.com", PasswordHash: "x"}, cliNow)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := st.UpsertMFASecret(ctx, user.ID, "JBSWY3DPEHPK3PXP", cliNow); err != nil {
		t.Fatalf("UpsertMFASecret: %v", err)
	}
	if err := st.EnableMFA(ctx, user.ID, cliNow); err != nil {
		t.Fatalf("EnableMFA: %v", err)
	}
	if err := runner.Run(ctx, []string{"user", "reset-mfa", "mfa-cli@example.com"}); err != nil {
		t.Fatalf("reset-mfa: %v", err)
	}
	if !strings.Contains(out.String(), "已重置") {
		t.Fatalf("output = %s", out.String())
	}
	if _, err := st.MFASecretByUser(ctx, user.ID); err == nil {
		t.Fatal("MFA should be removed")
	}
	if n, err := st.CountAudit(ctx, store.EventMFAReset); err != nil || n != 1 {
		t.Fatalf("audit = %d err=%v", n, err)
	}
}

func TestClientCommands(t *testing.T) {
	t.Parallel()
	runner, st, out := newRunner(t)
	ctx := context.Background()

	if err := runner.Run(ctx, []string{"client", "create",
		"-name", "demo", "-type", "confidential",
		"-redirect", "https://demo.example/cb",
		"-logout", "https://demo.example/",
		"-scopes", "openid,email"}); err != nil {
		t.Fatalf("client create: %v", err)
	}
	output := out.String()
	if !strings.Contains(output, "client_id: rp_") || !strings.Contains(output, "client_secret: ") {
		t.Fatalf("create output = %s", output)
	}
	clients, err := st.ListClients(ctx)
	if err != nil || len(clients) != 1 {
		t.Fatalf("clients = %d err=%v", len(clients), err)
	}
	client := clients[0]
	before := append([]byte{}, client.SecretHash...)

	out.Reset()
	if err := runner.Run(ctx, []string{"client", "list"}); err != nil {
		t.Fatalf("list: %v", err)
	}
	if !strings.Contains(out.String(), client.ClientID) || !strings.Contains(out.String(), "enabled") {
		t.Fatalf("list output = %s", out.String())
	}

	out.Reset()
	if err := runner.Run(ctx, []string{"client", "rotate-secret", client.ClientID}); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if !strings.Contains(out.String(), "client_secret: ") {
		t.Fatalf("rotate output = %s", out.String())
	}
	rotated, err := st.ClientByID(ctx, client.ClientID)
	if err != nil || string(rotated.SecretHash) == string(before) {
		t.Fatalf("secret not rotated: %v", err)
	}

	if err := runner.Run(ctx, []string{"client", "disable", client.ClientID}); err != nil {
		t.Fatalf("disable: %v", err)
	}
	disabled, err := st.ClientByID(ctx, client.ClientID)
	if err != nil || disabled.Enabled() {
		t.Fatalf("client still enabled: %v", err)
	}
	if err := runner.Run(ctx, []string{"client", "enable", client.ClientID}); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if err := runner.Run(ctx, []string{"client", "rotate-secret", "rp_missing"}); err == nil {
		t.Fatal("unknown client must fail")
	}
}

func TestBackupAndVerifyCommands(t *testing.T) {
	t.Parallel()
	runner, st, out := newRunner(t)
	ctx := context.Background()
	if _, err := st.CreateUser(ctx, store.User{Email: "backup@example.com", PasswordHash: "x"}, cliNow); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	dest := filepath.Join(t.TempDir(), "snapshot.db")
	if err := runner.Run(ctx, []string{"backup", dest}); err != nil {
		t.Fatalf("backup: %v", err)
	}
	if !strings.Contains(out.String(), "备份完成") {
		t.Fatalf("output = %s", out.String())
	}
	restored, err := store.Open(ctx, dest)
	if err != nil {
		t.Fatalf("open backup: %v", err)
	}
	defer func() { _ = restored.Close() }()
	users, err := restored.CountUsers(ctx)
	if err != nil || users != 1 {
		t.Fatalf("backup users = %d err=%v", users, err)
	}

	out.Reset()
	if err := runner.Run(ctx, []string{"verify"}); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !strings.Contains(out.String(), "OK users=1") {
		t.Fatalf("verify output = %s", out.String())
	}
}

func TestAuditPurgeCommand(t *testing.T) {
	t.Parallel()
	runner, st, out := newRunner(t)
	ctx := context.Background()
	old := store.AuditEvent{At: cliNow.Add(-48 * time.Hour), Event: store.EventLoginFailure, Outcome: store.OutcomeFailure}
	fresh := store.AuditEvent{At: cliNow, Event: store.EventLoginSuccess, Outcome: store.OutcomeSuccess}
	if err := st.AppendAudit(ctx, old); err != nil {
		t.Fatalf("append old: %v", err)
	}
	if err := st.AppendAudit(ctx, fresh); err != nil {
		t.Fatalf("append fresh: %v", err)
	}
	if err := runner.Run(ctx, []string{"audit", "purge", "-days", "1"}); err != nil {
		t.Fatalf("purge: %v", err)
	}
	if !strings.Contains(out.String(), "已删除 1 条") {
		t.Fatalf("output = %s", out.String())
	}
	rows, total, err := st.ListAudit(ctx, store.AuditFilter{})
	if err != nil || total != 1 || rows[0].Event != store.EventLoginSuccess {
		t.Fatalf("remaining audit = %d %v", total, err)
	}
}
