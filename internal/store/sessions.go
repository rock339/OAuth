package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Session is a server-side session record. The bearer token lives only in the
// cookie; the database keeps its SHA-256 hash.
type Session struct {
	ID                string
	UserID            string
	CreatedAt         int64
	LastSeenAt        int64
	IdleExpiresAt     int64
	AbsoluteExpiresAt int64
	RevokedAt         int64
	IP                string
	UserAgent         string
}

// Expired reports whether the session may no longer be used at now.
func (s Session) Expired(now time.Time) bool {
	t := unix(now)
	if s.RevokedAt > 0 {
		return true
	}
	return s.IdleExpiresAt <= t || s.AbsoluteExpiresAt <= t
}

const sessionColumns = `id, user_id, created_at, last_seen_at, idle_expires_at, absolute_expires_at,
	revoked_at, ip, user_agent`

// CreateSession persists a session and its token hash.
func (s *Store) CreateSession(ctx context.Context, sess Session, tokenHash []byte) (Session, error) {
	if len(tokenHash) == 0 {
		return Session{}, errors.New("store: empty session token hash")
	}
	if sess.ID == "" {
		id, err := newID("s")
		if err != nil {
			return Session{}, err
		}
		sess.ID = id
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO sessions (id, user_id, token_hash, created_at, last_seen_at, idle_expires_at,
		                      absolute_expires_at, revoked_at, ip, user_agent)
		VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
		sess.ID, sess.UserID, tokenHash, sess.CreatedAt, sess.LastSeenAt, sess.IdleExpiresAt,
		sess.AbsoluteExpiresAt, sess.IP, sess.UserAgent)
	if err != nil {
		return Session{}, fmt.Errorf("store: create session: %w", err)
	}
	return sess, nil
}

// SessionByTokenHash resolves a cookie token hash to its session.
func (s *Store) SessionByTokenHash(ctx context.Context, tokenHash []byte) (Session, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+sessionColumns+` FROM sessions WHERE token_hash = ?`, tokenHash)
	return scanSession(row)
}

// SessionByID resolves a session by primary key.
func (s *Store) SessionByID(ctx context.Context, id string) (Session, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+sessionColumns+` FROM sessions WHERE id = ?`, id)
	return scanSession(row)
}

// SessionAndUserByTokenHash resolves a session and its owning account in a
// single query. The load-session middleware uses it so every authenticated
// request costs one round-trip instead of two.
//
// If the referenced user no longer exists the JOIN yields no row and
// ErrNotFound is returned, mirroring the previous separate-lookup behaviour.
func (s *Store) SessionAndUserByTokenHash(ctx context.Context, tokenHash []byte) (Session, User, error) {
	row := s.db.QueryRowContext(ctx, `SELECT
			sessions.id, sessions.user_id, sessions.created_at, sessions.last_seen_at,
			sessions.idle_expires_at, sessions.absolute_expires_at, sessions.revoked_at,
			sessions.ip, sessions.user_agent,
			users.id, users.email, users.email_normalized, users.display_name,
			users.password_hash, users.status, COALESCE(users.email_verified_at, 0),
			users.failed_login_count, users.locked_until, users.password_changed_at,
			users.created_at, users.updated_at, users.role
		FROM sessions JOIN users ON users.id = sessions.user_id
		WHERE sessions.token_hash = ?`, tokenHash)
	var sess Session
	var u User
	err := row.Scan(&sess.ID, &sess.UserID, &sess.CreatedAt, &sess.LastSeenAt, &sess.IdleExpiresAt,
		&sess.AbsoluteExpiresAt, &sess.RevokedAt, &sess.IP, &sess.UserAgent,
		&u.ID, &u.Email, &u.EmailNormalized, &u.DisplayName, &u.PasswordHash, &u.Status,
		&u.EmailVerifiedAt, &u.FailedLoginCount, &u.LockedUntil, &u.PasswordChangedAt, &u.CreatedAt, &u.UpdatedAt, &u.Role)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, User{}, ErrNotFound
	}
	if err != nil {
		return Session{}, User{}, fmt.Errorf("store: scan session+user: %w", err)
	}
	return sess, u, nil
}

// TouchSession extends the idle window and records last-seen time.
func (s *Store) TouchSession(ctx context.Context, id string, now time.Time, idleExpires time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE sessions SET last_seen_at = ?, idle_expires_at = ? WHERE id = ? AND revoked_at = 0`,
		unix(now), unix(idleExpires), id)
	if err != nil {
		return fmt.Errorf("store: touch session: %w", err)
	}
	return requireOneRow(res, "touch session")
}

// RevokeSession marks one session revoked. Unknown IDs yield ErrNotFound.
func (s *Store) RevokeSession(ctx context.Context, id string, now time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at = 0`, unix(now), id)
	if err != nil {
		return fmt.Errorf("store: revoke session: %w", err)
	}
	return requireOneRow(res, "revoke session")
}

// RevokeAllForUser revokes every live session of an account and returns how
// many were revoked. Used after password changes and for "log out everywhere".
func (s *Store) RevokeAllForUser(ctx context.Context, userID string, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at = 0`, unix(now), userID)
	if err != nil {
		return 0, fmt.Errorf("store: revoke user sessions: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: revoke user sessions rows affected: %w", err)
	}
	return n, nil
}

// DeleteExpiredSessions removes rows whose absolute expiry has passed.
func (s *Store) DeleteExpiredSessions(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM sessions WHERE absolute_expires_at <= ?`, unix(now))
	if err != nil {
		return 0, fmt.Errorf("store: delete expired sessions: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: delete expired sessions rows affected: %w", err)
	}
	return n, nil
}

func scanSession(row *sql.Row) (Session, error) {
	var sess Session
	err := row.Scan(&sess.ID, &sess.UserID, &sess.CreatedAt, &sess.LastSeenAt, &sess.IdleExpiresAt,
		&sess.AbsoluteExpiresAt, &sess.RevokedAt, &sess.IP, &sess.UserAgent)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, fmt.Errorf("store: scan session: %w", err)
	}
	return sess, nil
}

// ListSessionsForUser returns a user's sessions, newest first.
func (s *Store) ListSessionsForUser(ctx context.Context, userID string) ([]Session, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+sessionColumns+` FROM sessions
		WHERE user_id = ? ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, fmt.Errorf("store: list sessions: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []Session
	for rows.Next() {
		var sess Session
		if err := rows.Scan(&sess.ID, &sess.UserID, &sess.CreatedAt, &sess.LastSeenAt, &sess.IdleExpiresAt,
			&sess.AbsoluteExpiresAt, &sess.RevokedAt, &sess.IP, &sess.UserAgent); err != nil {
			return nil, fmt.Errorf("store: scan session row: %w", err)
		}
		out = append(out, sess)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate sessions: %w", err)
	}
	return out, nil
}

// AccountCounts summarises the counters shown on the account page.
type AccountCounts struct {
	Sessions      int
	Passkeys      int
	RefreshTokens int
	APITokens     int
}

// AccountCounts loads all account-page counters in a single round trip.
func (s *Store) AccountCounts(ctx context.Context, userID string, now time.Time) (AccountCounts, error) {
	var c AccountCounts
	err := s.db.QueryRowContext(ctx, `
		SELECT
			(SELECT COUNT(*) FROM sessions
			 WHERE user_id = ? AND revoked_at = 0 AND idle_expires_at > ? AND absolute_expires_at > ?),
			(SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = ?),
			(SELECT COUNT(*) FROM refresh_tokens
			 WHERE user_id = ? AND revoked_at = 0 AND rotated_at = 0 AND expires_at > ?),
			(SELECT COUNT(*) FROM api_tokens
			 WHERE user_id = ? AND revoked_at = 0 AND expires_at > ?)`,
		userID, unix(now), unix(now), userID, userID, unix(now), userID, unix(now),
	).Scan(&c.Sessions, &c.Passkeys, &c.RefreshTokens, &c.APITokens)
	if err != nil {
		return AccountCounts{}, fmt.Errorf("store: account counts: %w", err)
	}
	return c, nil
}

// CountActiveSessionsByUser returns live session counts keyed by user id.
func (s *Store) CountActiveSessionsByUser(ctx context.Context, userIDs []string, now time.Time) (map[string]int, error) {
	counts := make(map[string]int, len(userIDs))
	if len(userIDs) == 0 {
		return counts, nil
	}
	args := make([]any, 0, len(userIDs)+2)
	args = append(args, unix(now), unix(now))
	for _, id := range userIDs {
		args = append(args, id)
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT user_id, COUNT(*) FROM sessions
		 WHERE revoked_at = 0 AND idle_expires_at > ? AND absolute_expires_at > ?
		 AND user_id IN (`+placeholders(len(userIDs))+`) GROUP BY user_id`, args...)
	if err != nil {
		return nil, fmt.Errorf("store: count active sessions by user: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var userID string
		var n int
		if err := rows.Scan(&userID, &n); err != nil {
			return nil, fmt.Errorf("store: scan active session count: %w", err)
		}
		counts[userID] = n
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate active session counts: %w", err)
	}
	return counts, nil
}

// CountActiveSessions reports live sessions (admin dashboard).
func (s *Store) CountActiveSessions(ctx context.Context, now time.Time) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sessions WHERE revoked_at = 0 AND idle_expires_at > ? AND absolute_expires_at > ?`,
		unix(now), unix(now)).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count sessions: %w", err)
	}
	return n, nil
}
