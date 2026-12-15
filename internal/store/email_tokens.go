package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Email token purposes.
const (
	EmailPurposeVerify = "verify_email"
	EmailPurposeReset  = "reset_password"
)

// EmailToken is a single-use verification or password-reset token.
type EmailToken struct {
	TokenHash []byte
	UserID    string
	Purpose   string
	CreatedAt int64
	ExpiresAt int64
	UsedAt    int64
}

// CreateEmailToken stores a token and invalidates earlier unused tokens of the
// same purpose, so only the newest link works.
func (s *Store) CreateEmailToken(ctx context.Context, t EmailToken, now time.Time) error {
	if len(t.TokenHash) == 0 || t.UserID == "" {
		return errors.New("store: incomplete email token")
	}
	if _, err := s.db.ExecContext(ctx,
		`UPDATE email_tokens SET used_at = ? WHERE user_id = ? AND purpose = ? AND used_at = 0`,
		unix(now), t.UserID, t.Purpose); err != nil {
		return fmt.Errorf("store: invalidate email tokens: %w", err)
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO email_tokens (token_hash, user_id, purpose, created_at, expires_at, used_at)
		VALUES (?, ?, ?, ?, ?, 0)`, t.TokenHash, t.UserID, t.Purpose, t.CreatedAt, t.ExpiresAt)
	if err != nil {
		return fmt.Errorf("store: create email token: %w", err)
	}
	return nil
}

// ValidEmailTokenUser returns the user ID of an unconsumed, unexpired token.
// It does not burn the token, allowing callers to validate the requested new
// password before the single-use token is consumed.
func (s *Store) ValidEmailTokenUser(ctx context.Context, hash []byte, purpose string, now time.Time) (string, error) {
	var userID string
	var usedAt, expiresAt int64
	err := s.db.QueryRowContext(ctx,
		`SELECT user_id, expires_at, used_at FROM email_tokens WHERE token_hash = ? AND purpose = ?`,
		hash, purpose).Scan(&userID, &expiresAt, &usedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("store: read email token: %w", err)
	}
	if usedAt != 0 {
		return "", ErrAlreadyUsed
	}
	if expiresAt <= unix(now) {
		return "", ErrNotFound
	}
	return userID, nil
}

// ConsumeEmailToken burns a token of the expected purpose.
func (s *Store) ConsumeEmailToken(ctx context.Context, hash []byte, purpose string, now time.Time) (EmailToken, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return EmailToken{}, fmt.Errorf("store: begin consume email token: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var t EmailToken
	err = tx.QueryRowContext(ctx, `SELECT token_hash, user_id, purpose, created_at, expires_at, used_at
		FROM email_tokens WHERE token_hash = ?`, hash).
		Scan(&t.TokenHash, &t.UserID, &t.Purpose, &t.CreatedAt, &t.ExpiresAt, &t.UsedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return EmailToken{}, ErrNotFound
	}
	if err != nil {
		return EmailToken{}, fmt.Errorf("store: read email token: %w", err)
	}
	if t.Purpose != purpose {
		return EmailToken{}, ErrNotFound
	}
	if t.UsedAt != 0 {
		return EmailToken{}, ErrAlreadyUsed
	}
	if t.ExpiresAt <= unix(now) {
		return EmailToken{}, ErrNotFound
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE email_tokens SET used_at = ? WHERE token_hash = ? AND used_at = 0`, unix(now), hash)
	if err != nil {
		return EmailToken{}, fmt.Errorf("store: burn email token: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return EmailToken{}, fmt.Errorf("store: burn email token rows: %w", err)
	}
	if n == 0 {
		return EmailToken{}, ErrAlreadyUsed
	}
	if err := tx.Commit(); err != nil {
		return EmailToken{}, fmt.Errorf("store: commit email token: %w", err)
	}
	return t, nil
}

// InvalidateEmailTokens burns all outstanding tokens of a purpose.
func (s *Store) InvalidateEmailTokens(ctx context.Context, userID, purpose string, now time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE email_tokens SET used_at = ? WHERE user_id = ? AND purpose = ? AND used_at = 0`,
		unix(now), userID, purpose)
	if err != nil {
		return fmt.Errorf("store: invalidate email tokens: %w", err)
	}
	return nil
}

// DeleteExpiredEmailTokens purges old rows.
func (s *Store) DeleteExpiredEmailTokens(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM email_tokens WHERE expires_at <= ?`, unix(now))
	if err != nil {
		return 0, fmt.Errorf("store: delete expired email tokens: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: delete expired email tokens rows: %w", err)
	}
	return n, nil
}
