package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// WebAuthnCredential is a stored passkey. ID is the raw credential id (bytes),
// PublicKey is the COSE-encoded key produced by the WebAuthn library.
type WebAuthnCredential struct {
	ID             []byte
	UserID         string
	PublicKey      []byte
	AAGUID         []byte
	SignCount      int64
	Transports     []string
	Flags          int64
	Name           string
	BackupEligible bool
	CreatedAt      int64
	LastUsedAt     int64
}

// CreateWebAuthnCredential stores a newly registered passkey.
func (s *Store) CreateWebAuthnCredential(ctx context.Context, c WebAuthnCredential, now time.Time) error {
	if len(c.ID) == 0 || c.UserID == "" || len(c.PublicKey) == 0 {
		return errors.New("store: incomplete webauthn credential")
	}
	transports, err := marshalList(c.Transports)
	if err != nil {
		return err
	}
	aaguid := c.AAGUID
	if aaguid == nil {
		aaguid = []byte{}
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO webauthn_credentials (id, user_id, public_key, aaguid, sign_count, transports,
		                                  flags, name, backup_eligible, created_at, last_used_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`,
		c.ID, c.UserID, c.PublicKey, aaguid, c.SignCount, transports, c.Flags, c.Name,
		boolToInt(c.BackupEligible), unix(now))
	if err != nil {
		if isUniqueViolation(err) {
			return ErrConflict
		}
		return fmt.Errorf("store: create webauthn credential: %w", err)
	}
	return nil
}

// ListWebAuthnCredentials returns all passkeys of a user, newest first.
func (s *Store) ListWebAuthnCredentials(ctx context.Context, userID string) ([]WebAuthnCredential, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, user_id, public_key, aaguid, sign_count, transports,
		flags, name, backup_eligible, created_at, last_used_at
		FROM webauthn_credentials WHERE user_id = ? ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, fmt.Errorf("store: list webauthn credentials: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []WebAuthnCredential
	for rows.Next() {
		c, err := scanWebAuthn(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate webauthn credentials: %w", err)
	}
	return out, nil
}

// WebAuthnCredentialByID loads one credential by raw id.
func (s *Store) WebAuthnCredentialByID(ctx context.Context, id []byte) (WebAuthnCredential, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id, user_id, public_key, aaguid, sign_count, transports,
		flags, name, backup_eligible, created_at, last_used_at
		FROM webauthn_credentials WHERE id = ?`, id)
	var (
		c          WebAuthnCredential
		transports string
		backup     int
	)
	err := row.Scan(&c.ID, &c.UserID, &c.PublicKey, &c.AAGUID, &c.SignCount, &transports,
		&c.Flags, &c.Name, &backup, &c.CreatedAt, &c.LastUsedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return WebAuthnCredential{}, ErrNotFound
	}
	if err != nil {
		return WebAuthnCredential{}, fmt.Errorf("store: read webauthn credential: %w", err)
	}
	c.BackupEligible = backup != 0
	if err := json.Unmarshal([]byte(transports), &c.Transports); err != nil {
		return WebAuthnCredential{}, fmt.Errorf("store: decode transports: %w", err)
	}
	return c, nil
}

// UpdateWebAuthnUsage stores the new sign counter and flags after an assertion.
func (s *Store) UpdateWebAuthnUsage(ctx context.Context, id []byte, signCount, flags int64, now time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE webauthn_credentials SET sign_count = ?, flags = ?, last_used_at = ? WHERE id = ?`,
		signCount, flags, unix(now), id)
	if err != nil {
		return fmt.Errorf("store: update webauthn usage: %w", err)
	}
	return requireOneRow(res, "update webauthn usage")
}

// RenameWebAuthnCredential sets a user-visible label.
func (s *Store) RenameWebAuthnCredential(ctx context.Context, userID string, id []byte, name string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE webauthn_credentials SET name = ? WHERE id = ? AND user_id = ?`, name, id, userID)
	if err != nil {
		return fmt.Errorf("store: rename webauthn credential: %w", err)
	}
	return requireOneRow(res, "rename webauthn credential")
}

// DeleteWebAuthnCredential removes a passkey owned by userID.
func (s *Store) DeleteWebAuthnCredential(ctx context.Context, userID string, id []byte) error {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM webauthn_credentials WHERE id = ? AND user_id = ?`, id, userID)
	if err != nil {
		return fmt.Errorf("store: delete webauthn credential: %w", err)
	}
	return requireOneRow(res, "delete webauthn credential")
}

// CountWebAuthnCredentials returns how many passkeys a user has.
func (s *Store) CountWebAuthnCredentials(ctx context.Context, userID string) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = ?`, userID).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count webauthn credentials: %w", err)
	}
	return n, nil
}

// CountWebAuthnCredentialsByUser returns passkey counts keyed by user id.
func (s *Store) CountWebAuthnCredentialsByUser(ctx context.Context, userIDs []string) (map[string]int, error) {
	counts := make(map[string]int, len(userIDs))
	if len(userIDs) == 0 {
		return counts, nil
	}
	args := make([]any, 0, len(userIDs))
	for _, id := range userIDs {
		args = append(args, id)
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT user_id, COUNT(*) FROM webauthn_credentials
		 WHERE user_id IN (`+placeholders(len(userIDs))+`) GROUP BY user_id`, args...)
	if err != nil {
		return nil, fmt.Errorf("store: count webauthn credentials by user: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var userID string
		var n int
		if err := rows.Scan(&userID, &n); err != nil {
			return nil, fmt.Errorf("store: scan webauthn count: %w", err)
		}
		counts[userID] = n
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate webauthn counts: %w", err)
	}
	return counts, nil
}

func scanWebAuthn(rows *sql.Rows) (WebAuthnCredential, error) {
	var (
		c          WebAuthnCredential
		transports string
		backup     int
	)
	if err := rows.Scan(&c.ID, &c.UserID, &c.PublicKey, &c.AAGUID, &c.SignCount, &transports,
		&c.Flags, &c.Name, &backup, &c.CreatedAt, &c.LastUsedAt); err != nil {
		return WebAuthnCredential{}, fmt.Errorf("store: scan webauthn credential: %w", err)
	}
	c.BackupEligible = backup != 0
	if err := json.Unmarshal([]byte(transports), &c.Transports); err != nil {
		return WebAuthnCredential{}, fmt.Errorf("store: decode transports: %w", err)
	}
	return c, nil
}

// WebAuthn challenge kinds.
const (
	WebAuthnKindRegister = "register"
	WebAuthnKindLogin    = "login"
)

// WebAuthnChallenge is server-side ceremony state keyed by an opaque id that
// the browser carries in an HttpOnly cookie.
type WebAuthnChallenge struct {
	ID          string
	Kind        string
	UserID      string
	SessionData string
	CreatedAt   int64
	ExpiresAt   int64
}

// CreateWebAuthnChallenge stores ceremony state for five minutes.
func (s *Store) CreateWebAuthnChallenge(ctx context.Context, c WebAuthnChallenge, now time.Time) error {
	if c.ID == "" || c.SessionData == "" {
		return errors.New("store: incomplete webauthn challenge")
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO webauthn_challenges (id, kind, user_id, session_data, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		c.ID, c.Kind, c.UserID, c.SessionData, unix(now), unix(now.Add(5*time.Minute)))
	if err != nil {
		return fmt.Errorf("store: create webauthn challenge: %w", err)
	}
	return nil
}

// TakeWebAuthnChallenge returns and deletes a challenge (single use).
func (s *Store) TakeWebAuthnChallenge(ctx context.Context, id string, now time.Time) (WebAuthnChallenge, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return WebAuthnChallenge{}, fmt.Errorf("store: begin take challenge: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var c WebAuthnChallenge
	err = tx.QueryRowContext(ctx, `SELECT id, kind, user_id, session_data, created_at, expires_at
		FROM webauthn_challenges WHERE id = ?`, id).
		Scan(&c.ID, &c.Kind, &c.UserID, &c.SessionData, &c.CreatedAt, &c.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return WebAuthnChallenge{}, ErrNotFound
	}
	if err != nil {
		return WebAuthnChallenge{}, fmt.Errorf("store: read webauthn challenge: %w", err)
	}
	if c.ExpiresAt <= unix(now) {
		return WebAuthnChallenge{}, ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM webauthn_challenges WHERE id = ?`, id); err != nil {
		return WebAuthnChallenge{}, fmt.Errorf("store: delete webauthn challenge: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return WebAuthnChallenge{}, fmt.Errorf("store: commit take challenge: %w", err)
	}
	return c, nil
}

// DeleteExpiredWebAuthnChallenges purges stale ceremony state.
func (s *Store) DeleteExpiredWebAuthnChallenges(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM webauthn_challenges WHERE expires_at <= ?`, unix(now))
	if err != nil {
		return 0, fmt.Errorf("store: delete expired challenges: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: delete expired challenges rows: %w", err)
	}
	return n, nil
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}
