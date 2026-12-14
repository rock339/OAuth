package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// splitFields splits on ASCII whitespace (scope strings use spaces).
func splitFields(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
}

// AuthCode is an issued authorization code. Only its hash is stored.
type AuthCode struct {
	CodeHash            []byte
	ClientID            string
	UserID              string
	RedirectURI         string
	Scope               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	AuthTime            int64
	SessionID           string
	CreatedAt           int64
	ExpiresAt           int64
	UsedAt              int64
}

// Expired reports whether the code's lifetime has passed.
func (c AuthCode) Expired(now time.Time) bool { return c.ExpiresAt <= unix(now) }

// CreateAuthCode stores a single-use authorization code.
func (s *Store) CreateAuthCode(ctx context.Context, c AuthCode) error {
	if len(c.CodeHash) == 0 || c.ClientID == "" || c.UserID == "" {
		return errors.New("store: incomplete auth code")
	}
	if c.CodeChallengeMethod == "" {
		c.CodeChallengeMethod = "S256"
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO auth_codes (code_hash, client_id, user_id, redirect_uri, scope, nonce,
		                        code_challenge, code_challenge_method, auth_time, session_id,
		                        created_at, expires_at, used_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`,
		c.CodeHash, c.ClientID, c.UserID, c.RedirectURI, c.Scope, c.Nonce,
		c.CodeChallenge, c.CodeChallengeMethod, c.AuthTime, c.SessionID, c.CreatedAt, c.ExpiresAt)
	if err != nil {
		return fmt.Errorf("store: create auth code: %w", err)
	}
	return nil
}

// ConsumeAuthCode burns a code and returns it. A second call returns
// ErrAlreadyUsed, which callers must treat as a possible code-replay attack.
func (s *Store) ConsumeAuthCode(ctx context.Context, codeHash []byte, now time.Time) (AuthCode, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AuthCode{}, fmt.Errorf("store: begin consume code: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var c AuthCode
	err = tx.QueryRowContext(ctx, `SELECT code_hash, client_id, user_id, redirect_uri, scope, nonce,
		code_challenge, code_challenge_method, auth_time, session_id, created_at, expires_at, used_at
		FROM auth_codes WHERE code_hash = ?`, codeHash).
		Scan(&c.CodeHash, &c.ClientID, &c.UserID, &c.RedirectURI, &c.Scope, &c.Nonce,
			&c.CodeChallenge, &c.CodeChallengeMethod, &c.AuthTime, &c.SessionID,
			&c.CreatedAt, &c.ExpiresAt, &c.UsedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return AuthCode{}, ErrNotFound
	}
	if err != nil {
		return AuthCode{}, fmt.Errorf("store: read auth code: %w", err)
	}
	if c.UsedAt != 0 {
		return AuthCode{}, ErrAlreadyUsed
	}
	res, err := tx.ExecContext(ctx, `UPDATE auth_codes SET used_at = ? WHERE code_hash = ? AND used_at = 0`,
		unix(now), codeHash)
	if err != nil {
		return AuthCode{}, fmt.Errorf("store: burn auth code: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return AuthCode{}, fmt.Errorf("store: burn auth code rows: %w", err)
	}
	if n == 0 {
		return AuthCode{}, ErrAlreadyUsed
	}
	if err := tx.Commit(); err != nil {
		return AuthCode{}, fmt.Errorf("store: commit auth code: %w", err)
	}
	c.UsedAt = unix(now)
	return c, nil
}

// DeleteExpiredAuthCodes removes codes that can no longer be exchanged.
func (s *Store) DeleteExpiredAuthCodes(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM auth_codes WHERE expires_at <= ?`, unix(now))
	if err != nil {
		return 0, fmt.Errorf("store: delete expired codes: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: delete expired codes rows: %w", err)
	}
	return n, nil
}

// AccessToken is an opaque bearer token with its metadata.
type AccessToken struct {
	TokenHash []byte
	UserID    string
	ClientID  string
	Scope     string
	CreatedAt int64
	ExpiresAt int64
	RevokedAt int64
}

// Valid reports whether the token may be used at now.
func (t AccessToken) Valid(now time.Time) bool {
	return t.RevokedAt == 0 && t.ExpiresAt > unix(now)
}

// CreateAccessToken stores a token hash.
func (s *Store) CreateAccessToken(ctx context.Context, t AccessToken) error {
	if len(t.TokenHash) == 0 || t.UserID == "" || t.ClientID == "" {
		return errors.New("store: incomplete access token")
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO access_tokens (token_hash, user_id, client_id, scope, created_at, expires_at, revoked_at)
		VALUES (?, ?, ?, ?, ?, ?, 0)`,
		t.TokenHash, t.UserID, t.ClientID, t.Scope, t.CreatedAt, t.ExpiresAt)
	if err != nil {
		return fmt.Errorf("store: create access token: %w", err)
	}
	return nil
}

// AccessTokenByHash resolves a bearer token hash.
func (s *Store) AccessTokenByHash(ctx context.Context, hash []byte) (AccessToken, error) {
	var t AccessToken
	err := s.db.QueryRowContext(ctx, `SELECT token_hash, user_id, client_id, scope, created_at, expires_at, revoked_at
		FROM access_tokens WHERE token_hash = ?`, hash).
		Scan(&t.TokenHash, &t.UserID, &t.ClientID, &t.Scope, &t.CreatedAt, &t.ExpiresAt, &t.RevokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return AccessToken{}, ErrNotFound
	}
	if err != nil {
		return AccessToken{}, fmt.Errorf("store: read access token: %w", err)
	}
	return t, nil
}

// RevokeAccessTokensForUser invalidates all bearer tokens of an account.
func (s *Store) RevokeAccessTokensForUser(ctx context.Context, userID string, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE access_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at = 0`, unix(now), userID)
	if err != nil {
		return 0, fmt.Errorf("store: revoke access tokens: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: revoke access tokens rows: %w", err)
	}
	return n, nil
}

// RefreshToken is a rotating refresh token. family_id groups a rotation chain
// so reuse of any rotated token can revoke every descendant.
type RefreshToken struct {
	TokenHash []byte
	FamilyID  string
	UserID    string
	ClientID  string
	Scope     string
	Nonce     string
	AuthTime  int64
	CreatedAt int64
	ExpiresAt int64
	RotatedAt int64
	RevokedAt int64
}

// CreateRefreshToken stores a refresh token hash.
func (s *Store) CreateRefreshToken(ctx context.Context, t RefreshToken) error {
	if len(t.TokenHash) == 0 || t.FamilyID == "" || t.UserID == "" || t.ClientID == "" {
		return errors.New("store: incomplete refresh token")
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO refresh_tokens (token_hash, family_id, user_id, client_id, scope, nonce,
		                            auth_time, created_at, expires_at, rotated_at, revoked_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0)`,
		t.TokenHash, t.FamilyID, t.UserID, t.ClientID, t.Scope, t.Nonce,
		t.AuthTime, t.CreatedAt, t.ExpiresAt)
	if err != nil {
		return fmt.Errorf("store: create refresh token: %w", err)
	}
	return nil
}

// RefreshTokenByHash resolves a refresh token hash.
func (s *Store) RefreshTokenByHash(ctx context.Context, hash []byte) (RefreshToken, error) {
	var t RefreshToken
	err := s.db.QueryRowContext(ctx, `SELECT token_hash, family_id, user_id, client_id, scope, nonce,
		auth_time, created_at, expires_at, rotated_at, revoked_at FROM refresh_tokens WHERE token_hash = ?`, hash).
		Scan(&t.TokenHash, &t.FamilyID, &t.UserID, &t.ClientID, &t.Scope, &t.Nonce,
			&t.AuthTime, &t.CreatedAt, &t.ExpiresAt, &t.RotatedAt, &t.RevokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return RefreshToken{}, ErrNotFound
	}
	if err != nil {
		return RefreshToken{}, fmt.Errorf("store: read refresh token: %w", err)
	}
	return t, nil
}

// ErrRefreshExpired reports an expired refresh token.
var ErrRefreshExpired = errors.New("store: refresh token expired")

// RotateRefreshToken atomically marks oldHash rotated and inserts next. It
// returns ErrAlreadyUsed when the old token was already rotated (reuse
// detection) or revoked.
func (s *Store) RotateRefreshToken(ctx context.Context, oldHash []byte, next RefreshToken, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin rotate refresh: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var (
		expiresAt int64
		rotatedAt int64
		revokedAt int64
	)
	err = tx.QueryRowContext(ctx,
		`SELECT expires_at, rotated_at, revoked_at FROM refresh_tokens WHERE token_hash = ?`, oldHash).
		Scan(&expiresAt, &rotatedAt, &revokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("store: read refresh token for rotation: %w", err)
	}
	if revokedAt != 0 || rotatedAt != 0 {
		return ErrAlreadyUsed
	}
	if expiresAt <= unix(now) {
		return ErrRefreshExpired
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE refresh_tokens SET rotated_at = ? WHERE token_hash = ? AND rotated_at = 0 AND revoked_at = 0`,
		unix(now), oldHash)
	if err != nil {
		return fmt.Errorf("store: mark refresh rotated: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: mark refresh rotated rows: %w", err)
	}
	if n == 0 {
		return ErrAlreadyUsed
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO refresh_tokens (token_hash, family_id, user_id, client_id, scope, nonce,
		                            auth_time, created_at, expires_at, rotated_at, revoked_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0)`,
		next.TokenHash, next.FamilyID, next.UserID, next.ClientID, next.Scope, next.Nonce,
		next.AuthTime, next.CreatedAt, next.ExpiresAt); err != nil {
		return fmt.Errorf("store: insert rotated refresh token: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit rotate refresh: %w", err)
	}
	return nil
}

// RevokeRefreshFamily revokes every token in a rotation family.
func (s *Store) RevokeRefreshFamily(ctx context.Context, familyID string, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at = 0`, unix(now), familyID)
	if err != nil {
		return 0, fmt.Errorf("store: revoke refresh family: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: revoke refresh family rows: %w", err)
	}
	return n, nil
}

// RevokeRefreshTokensForUser revokes all refresh tokens of an account.
func (s *Store) RevokeRefreshTokensForUser(ctx context.Context, userID string, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at = 0`, unix(now), userID)
	if err != nil {
		return 0, fmt.Errorf("store: revoke user refresh tokens: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: revoke user refresh tokens rows: %w", err)
	}
	return n, nil
}

// CountActiveRefreshTokens reports live tokens for a user (admin view).
func (s *Store) CountActiveRefreshTokens(ctx context.Context, userID string, now time.Time) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM refresh_tokens WHERE user_id = ? AND revoked_at = 0 AND rotated_at = 0 AND expires_at > ?`,
		userID, unix(now)).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count refresh tokens: %w", err)
	}
	return n, nil
}

// UpsertConsent records the scopes a user granted to a client.
func (s *Store) UpsertConsent(ctx context.Context, userID, clientID, scope string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO consents (user_id, client_id, scope, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(user_id, client_id) DO UPDATE SET scope = excluded.scope, updated_at = excluded.updated_at`,
		userID, clientID, scope, unix(now), unix(now))
	if err != nil {
		return fmt.Errorf("store: upsert consent: %w", err)
	}
	return nil
}

// ConsentScope returns the previously granted scope string, if any.
func (s *Store) ConsentScope(ctx context.Context, userID, clientID string) (string, error) {
	var scope string
	err := s.db.QueryRowContext(ctx,
		`SELECT scope FROM consents WHERE user_id = ? AND client_id = ?`, userID, clientID).Scan(&scope)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("store: read consent: %w", err)
	}
	return scope, nil
}

// DeleteExpiredAccessTokens removes bearer tokens past their expiry.
func (s *Store) DeleteExpiredAccessTokens(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM access_tokens WHERE expires_at <= ?`, unix(now))
	if err != nil {
		return 0, fmt.Errorf("store: delete expired access tokens: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: delete expired access tokens rows: %w", err)
	}
	return n, nil
}

// DeleteExpiredRefreshTokens removes refresh tokens past their expiry.
func (s *Store) DeleteExpiredRefreshTokens(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM refresh_tokens WHERE expires_at <= ?`, unix(now))
	if err != nil {
		return 0, fmt.Errorf("store: delete expired refresh tokens: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: delete expired refresh tokens rows: %w", err)
	}
	return n, nil
}
