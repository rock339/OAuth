// Command authsvcd runs the authsvc single-binary identity service.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"authsvc/internal/cli"
	"authsvc/internal/config"
	"authsvc/internal/server"
	"authsvc/internal/store"
)

// version is the released version of authsvcd.
const version = "0.1.1"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "authsvcd:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		configPath = flag.String("config", os.Getenv("AUTHSVC_CONFIG_FILE"), "path to a JSON config file (env vars override it)")
		listen     = flag.String("listen", "", "override the listen address (e.g. 127.0.0.1:8080)")
		showVer    = flag.Bool("version", false, "print version and exit")
	)
	flag.Parse()
	if *showVer {
		fmt.Println("authsvcd", version)
		return nil
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	if *listen != "" {
		cfg.Listen = *listen
	}

	// Administrative commands keep stdout for their human-readable result and
	// send structured logs to stderr, so piping CLI output stays usable.
	logOut := os.Stdout
	if len(flag.Args()) > 0 {
		logOut = os.Stderr
	}
	logger := newLogger(cfg.LogLevel, logOut)
	for _, warning := range cfg.Warnings() {
		// Warnings are constant strings built from config validation, not user
		// input, so log injection is not a concern here.
		logger.Warn(warning) //nolint:gosec // G706: messages are constants
	}

	if err := os.MkdirAll(filepath.Dir(cfg.DatabasePath), 0o700); err != nil {
		return fmt.Errorf("create database directory: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	st, err := store.Open(ctx, cfg.DatabasePath)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := st.Close(); closeErr != nil {
			logger.Error("close database", "error", closeErr)
		}
	}()

	now := time.Now()
	// Administrative subcommands (user/key) run against the same database and
	// exit without starting the HTTP server.
	if args := flag.Args(); len(args) > 0 {
		return cli.Run(ctx, args, cfg, st, logger, os.Stdout)
	}

	purgeExpired(ctx, st, logger, now, cfg.AuditRetention)
	// One-off records (challenges, codes, email tokens) keep arriving while the
	// process runs, so purge periodically instead of only at startup.
	go runCleanup(ctx, st, logger, cfg.AuditRetention)

	// Bootstrap administrators listed in AUTHSVC_ADMIN_EMAILS. Accounts must
	// exist first (register, then restart); unknown addresses are skipped.
	for _, email := range cfg.AdminEmails {
		user, lookupErr := st.UserByEmail(ctx, email)
		if lookupErr != nil {
			logger.Warn("admin bootstrap skipped: account not found", "email", email)
			continue
		}
		if user.Role == store.RoleAdmin {
			continue
		}
		if roleErr := st.SetRole(ctx, user.ID, store.RoleAdmin, now); roleErr != nil {
			logger.Error("admin bootstrap failed", "email", email, "error", roleErr)
			continue
		}
		logger.Info("admin bootstrap promoted account", "email", email)
	}

	srv, err := server.New(ctx, cfg, st, logger)
	if err != nil {
		return err
	}

	httpServer := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("authsvc listening",
			"addr", cfg.Listen,
			"issuer", cfg.Issuer,
			"env", cfg.Env,
			"signing_kid", srv.ActiveKID())
		if listenErr := httpServer.ListenAndServe(); listenErr != nil && !errors.Is(listenErr, http.ErrServerClosed) {
			errCh <- listenErr
		}
	}()

	select {
	case err := <-errCh:
		return fmt.Errorf("http server: %w", err)
	case <-ctx.Done():
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	logger.Info("authsvc stopped")
	return nil
}

const cleanupInterval = 15 * time.Minute

// purgeExpired removes expired one-time records and tokens. Errors are logged
// per table so one failure does not stop the rest.
func purgeExpired(ctx context.Context, st *store.Store, logger *slog.Logger, now time.Time, auditRetention time.Duration) {
	if removed, err := st.DeleteExpiredSessions(ctx, now); err != nil {
		logger.Warn("purge expired sessions", "error", err)
	} else if removed > 0 {
		logger.Info("purged expired sessions", "count", removed)
	}
	if _, err := st.DeleteExpiredAuthCodes(ctx, now); err != nil {
		logger.Warn("purge expired auth codes", "error", err)
	}
	if _, err := st.DeleteExpiredEmailTokens(ctx, now); err != nil {
		logger.Warn("purge expired email tokens", "error", err)
	}
	if _, err := st.DeleteExpiredWebAuthnChallenges(ctx, now); err != nil {
		logger.Warn("purge expired webauthn challenges", "error", err)
	}
	if _, err := st.DeleteExpiredAccessTokens(ctx, now); err != nil {
		logger.Warn("purge expired access tokens", "error", err)
	}
	if _, err := st.DeleteExpiredRefreshTokens(ctx, now); err != nil {
		logger.Warn("purge expired refresh tokens", "error", err)
	}
	if _, err := st.DeleteExpiredMFAChallenges(ctx, now); err != nil {
		logger.Warn("purge expired mfa challenges", "error", err)
	}
	if _, err := st.DeleteExpiredDeviceCodes(ctx, now); err != nil {
		logger.Warn("purge expired device codes", "error", err)
	}
	if _, err := st.DeleteExpiredAPITokens(ctx, now); err != nil {
		logger.Warn("purge expired api tokens", "error", err)
	}
	if auditRetention > 0 {
		if removed, err := st.DeleteAuditBefore(ctx, now.Add(-auditRetention)); err != nil {
			logger.Warn("purge audit log", "error", err)
		} else if removed > 0 {
			logger.Info("purged audit rows", "count", removed, "retention", auditRetention.String())
		}
	}
}

// runCleanup periodically purges expired rows until ctx is cancelled.
func runCleanup(ctx context.Context, st *store.Store, logger *slog.Logger, auditRetention time.Duration) {
	ticker := time.NewTicker(cleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			purgeExpired(ctx, st, logger, now, auditRetention)
		}
	}
}

func newLogger(level string, out *os.File) *slog.Logger {
	opts := &slog.HandlerOptions{Level: slog.LevelInfo}
	switch level {
	case "debug":
		opts.Level = slog.LevelDebug
	case "warn":
		opts.Level = slog.LevelWarn
	case "error":
		opts.Level = slog.LevelError
	}
	return slog.New(slog.NewJSONHandler(out, opts)).With("service", "authsvc")
}
