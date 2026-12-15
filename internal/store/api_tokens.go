package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// APIToken is a long-lived bearer token for scripts and CLI clients. The raw
// value is shown once; only its hash and a display prefix are stored.
type APIToken struct {
	ID         string
	UserID     string
	Name       string
	Prefix     string
	TokenHash  []byte
	Scopes     string
	CreatedAt  int64
	ExpiresAt  int64
	LastUsedAt int64
	RevokedAt  int64
}

// Valid reports whether the token may be used at now.
func (t APIToken) Valid(now time.Time) bool {
	return t.RevokedAt == 0 && t.ExpiresAt > unix(now)
}

// CreateAPIToken stores a token hash.
func (s *Store) CreateAPIToken(ctx context.Context, t APIToken, now time.Time) (APIToken, error) {
	if len(t.TokenHash) == 0 || t.UserID == "" || t.Name == "" {
		return APIToken{}, errors.New("store: incomplete api token")
	}
	if t.ID == "" {
		id, err := newID("at")
		if err != nil {
			return APIToken{}, err
		}
		t.ID = id
	}
	t.CreatedAt = unix(now)
	if t.ExpiresAt == 0 {
		t.ExpiresAt = unix(now.Add(90 * 24 * time.Hour))
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO api_tokens (id, user_id, name, token_prefix, token_hash, scopes,
		                        created_at, expires_at, last_used_at, revoked_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 0)`,
		t.ID, t.UserID, t.Name, t.Prefix, t.TokenHash, t.Scopes, t.CreatedAt, t.ExpiresAt)
	if err != nil {
		if isUniqueViolation(err) {
			return APIToken{}, ErrConflict
		}
		return APIToken{}, fmt.Errorf("store: create api token: %w", err)
	}
	return t, nil
}

// APITokenByHash resolves a raw token hash.
func (s *Store) APITokenByHash(ctx context.Context, hash []byte) (APIToken, error) {
	var t APIToken
	err := s.db.QueryRowContext(ctx, `SELECT id, user_id, name, token_prefix, token_hash, scopes,
		created_at, expires_at, last_used_at, revoked_at FROM api_tokens WHERE token_hash = ?`, hash).
		Scan(&t.ID, &t.UserID, &t.Name, &t.Prefix, &t.TokenHash, &t.Scopes,
			&t.CreatedAt, &t.ExpiresAt, &t.LastUsedAt, &t.RevokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return APIToken{}, ErrNotFound
	}
	if err != nil {
		return APIToken{}, fmt.Errorf("store: read api token: %w", err)
	}
	return t, nil
}

// ListAPITokens returns a user's tokens, newest first.
func (s *Store) ListAPITokens(ctx context.Context, userID string) ([]APIToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, user_id, name, token_prefix, token_hash, scopes,
		created_at, expires_at, last_used_at, revoked_at FROM api_tokens
		WHERE user_id = ? ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, fmt.Errorf("store: list api tokens: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []APIToken
	for rows.Next() {
		var t APIToken
		if err := rows.Scan(&t.ID, &t.UserID, &t.Name, &t.Prefix, &t.TokenHash, &t.Scopes,
			&t.CreatedAt, &t.ExpiresAt, &t.LastUsedAt, &t.RevokedAt); err != nil {
			return nil, fmt.Errorf("store: scan api token: %w", err)
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate api tokens: %w", err)
	}
	return out, nil
}

// RevokeAPIToken revokes a token owned by userID.
func (s *Store) RevokeAPIToken(ctx context.Context, userID, id string, now time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at = 0`,
		unix(now), id, userID)
	if err != nil {
		return fmt.Errorf("store: revoke api token: %w", err)
	}
	return requireOneRow(res, "revoke api token")
}

// RevokeAPITokensForUser revokes every live token owned by userID.
func (s *Store) RevokeAPITokensForUser(ctx context.Context, userID string, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE api_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at = 0`,
		unix(now), userID)
	if err != nil {
		return 0, fmt.Errorf("store: revoke user api tokens: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: revoke user api tokens rows: %w", err)
	}
	return n, nil
}

// TouchAPIToken records last usage (throttled by the caller if needed).
func (s *Store) TouchAPIToken(ctx context.Context, id string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE api_tokens SET last_used_at = ? WHERE id = ?`, unix(now), id)
	if err != nil {
		return fmt.Errorf("store: touch api token: %w", err)
	}
	return nil
}

// CountActiveAPITokens reports live tokens for the account page.
func (s *Store) CountActiveAPITokens(ctx context.Context, userID string, now time.Time) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM api_tokens WHERE user_id = ? AND revoked_at = 0 AND expires_at > ?`,
		userID, unix(now)).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count api tokens: %w", err)
	}
	return n, nil
}

// DeleteExpiredAPITokens purges expired rows.
func (s *Store) DeleteExpiredAPITokens(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM api_tokens WHERE expires_at <= ?`, unix(now))
	if err != nil {
		return 0, fmt.Errorf("store: delete expired api tokens: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: delete expired api tokens rows: %w", err)
	}
	return n, nil
}
