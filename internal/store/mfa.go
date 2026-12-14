package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// MFASecret is a user's TOTP enrollment. EnabledAt == 0 means enrollment is
// pending confirmation.
type MFASecret struct {
	UserID    string
	Secret    string
	EnabledAt int64
	LastStep  int64
	CreatedAt int64
}

// Enabled reports whether the factor is active.
func (m MFASecret) Enabled() bool { return m.EnabledAt > 0 }

// UpsertMFASecret stores (or replaces) a pending TOTP secret.
func (s *Store) UpsertMFASecret(ctx context.Context, userID, secret string, now time.Time) error {
	if userID == "" || secret == "" {
		return errors.New("store: incomplete mfa secret")
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO mfa_totp (user_id, secret, enabled_at, last_step, created_at)
		VALUES (?, ?, 0, 0, ?)
		ON CONFLICT(user_id) DO UPDATE SET secret = excluded.secret, enabled_at = 0, last_step = 0`,
		userID, secret, unix(now))
	if err != nil {
		return fmt.Errorf("store: upsert mfa secret: %w", err)
	}
	return nil
}

// EnableMFA marks the pending secret as active.
func (s *Store) EnableMFA(ctx context.Context, userID string, now time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE mfa_totp SET enabled_at = ? WHERE user_id = ? AND enabled_at = 0`, unix(now), userID)
	if err != nil {
		return fmt.Errorf("store: enable mfa: %w", err)
	}
	return requireOneRow(res, "enable mfa")
}

// DisableMFA removes the factor and its recovery codes.
func (s *Store) DisableMFA(ctx context.Context, userID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin disable mfa: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM mfa_recovery_codes WHERE user_id = ?`, userID); err != nil {
		return fmt.Errorf("store: delete recovery codes: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM mfa_totp WHERE user_id = ?`, userID); err != nil {
		return fmt.Errorf("store: delete mfa secret: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit disable mfa: %w", err)
	}
	return nil
}

// MFASecretByUser returns the enrollment, if any.
func (s *Store) MFASecretByUser(ctx context.Context, userID string) (MFASecret, error) {
	var m MFASecret
	err := s.db.QueryRowContext(ctx, `SELECT user_id, secret, enabled_at, last_step, created_at
		FROM mfa_totp WHERE user_id = ?`, userID).
		Scan(&m.UserID, &m.Secret, &m.EnabledAt, &m.LastStep, &m.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return MFASecret{}, ErrNotFound
	}
	if err != nil {
		return MFASecret{}, fmt.Errorf("store: read mfa secret: %w", err)
	}
	return m, nil
}

// AcceptMFAStep advances the last-used step, rejecting replays of an older or
// identical time step.
func (s *Store) AcceptMFAStep(ctx context.Context, userID string, step int64) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE mfa_totp SET last_step = ? WHERE user_id = ? AND last_step < ?`, step, userID, step)
	if err != nil {
		return false, fmt.Errorf("store: accept mfa step: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: accept mfa step rows: %w", err)
	}
	return n > 0, nil
}

// ReplaceRecoveryCodes swaps in a fresh set of hashed recovery codes.
func (s *Store) ReplaceRecoveryCodes(ctx context.Context, userID string, hashes [][]byte) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin recovery codes: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM mfa_recovery_codes WHERE user_id = ?`, userID); err != nil {
		return fmt.Errorf("store: clear recovery codes: %w", err)
	}
	for _, hash := range hashes {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO mfa_recovery_codes (user_id, code_hash, used_at) VALUES (?, ?, 0)`,
			userID, hash); err != nil {
			return fmt.Errorf("store: insert recovery code: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit recovery codes: %w", err)
	}
	return nil
}

// ConsumeRecoveryCode burns one recovery code.
func (s *Store) ConsumeRecoveryCode(ctx context.Context, userID string, hash []byte, now time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE mfa_recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at = 0`,
		unix(now), userID, hash)
	if err != nil {
		return fmt.Errorf("store: consume recovery code: %w", err)
	}
	return requireOneRow(res, "consume recovery code")
}

// CountUnusedRecoveryCodes reports remaining codes.
func (s *Store) CountUnusedRecoveryCodes(ctx context.Context, userID string) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM mfa_recovery_codes WHERE user_id = ? AND used_at = 0`, userID).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count recovery codes: %w", err)
	}
	return n, nil
}

// CreateMFAChallenge stores a short-lived post-password login challenge.
func (s *Store) CreateMFAChallenge(ctx context.Context, id, userID string, now time.Time, ttl time.Duration) error {
	if id == "" || userID == "" {
		return errors.New("store: incomplete mfa challenge")
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO mfa_challenges (id, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)`,
		id, userID, unix(now), unix(now.Add(ttl)))
	if err != nil {
		return fmt.Errorf("store: create mfa challenge: %w", err)
	}
	return nil
}

// MFAChallengeUser resolves an unexpired challenge to its user.
func (s *Store) MFAChallengeUser(ctx context.Context, id string, now time.Time) (string, error) {
	var (
		userID    string
		expiresAt int64
	)
	err := s.db.QueryRowContext(ctx,
		`SELECT user_id, expires_at FROM mfa_challenges WHERE id = ?`, id).Scan(&userID, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("store: read mfa challenge: %w", err)
	}
	if expiresAt <= unix(now) {
		return "", ErrNotFound
	}
	return userID, nil
}

// DeleteMFAChallenge removes a consumed challenge.
func (s *Store) DeleteMFAChallenge(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM mfa_challenges WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: delete mfa challenge: %w", err)
	}
	return nil
}

// DeleteExpiredMFAChallenges purges stale challenges.
func (s *Store) DeleteExpiredMFAChallenges(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM mfa_challenges WHERE expires_at <= ?`, unix(now))
	if err != nil {
		return 0, fmt.Errorf("store: delete expired mfa challenges: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: delete expired mfa challenges rows: %w", err)
	}
	return n, nil
}

// DeleteAuditBefore trims the audit log, enforcing the retention policy.
func (s *Store) DeleteAuditBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM audit_log WHERE at < ?`, unix(cutoff))
	if err != nil {
		return 0, fmt.Errorf("store: delete audit: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: delete audit rows: %w", err)
	}
	return n, nil
}

// Backup writes a consistent snapshot to dest using SQLite VACUUM INTO. The
// destination must not exist yet.
func (s *Store) Backup(ctx context.Context, dest string) error {
	if dest == "" {
		return errors.New("store: empty backup path")
	}
	if _, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, dest); err != nil {
		return fmt.Errorf("store: backup to %s: %w", dest, err)
	}
	return nil
}
