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
