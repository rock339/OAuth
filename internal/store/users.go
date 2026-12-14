package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"authsvc/internal/auth"
)

// User status values.
const (
	UserStatusActive   = "active"
	UserStatusDisabled = "disabled"
)

// User roles.
const (
	RoleUser  = "user"
	RoleAdmin = "admin"
)

// User is an account row.
type User struct {
	ID                string
	Email             string
	EmailNormalized   string
	DisplayName       string
	PasswordHash      string
	Status            string
	EmailVerifiedAt   int64
	FailedLoginCount  int
	LockedUntil       int64
	PasswordChangedAt int64
	CreatedAt         int64
	UpdatedAt         int64
	Role              string
}

// IsAdmin reports whether the account may use the admin console.
func (u User) IsAdmin() bool { return u.Role == RoleAdmin }

// EmailVerified reports whether the address was confirmed.
func (u User) EmailVerified() bool { return u.EmailVerifiedAt > 0 }

// Locked reports whether the account is temporarily locked at now.
func (u User) Locked(now time.Time) bool {
	return u.LockedUntil > 0 && u.LockedUntil > unix(now)
}

// NormalizeEmail lower-cases and trims an address. Deliberately conservative:
// no Gmail dot-stripping or plus-tag folding, because those rules are provider
// specific and would surprise users.
func NormalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// CreateUser inserts an account. ErrConflict means the email is taken.
func (s *Store) CreateUser(ctx context.Context, u User, now time.Time) (User, error) {
	u.EmailNormalized = NormalizeEmail(u.Email)
	if u.ID == "" {
		id, err := newID("u")
		if err != nil {
			return User{}, err
		}
		u.ID = id
	}
	if u.Status == "" {
		u.Status = UserStatusActive
	}
	u.Role = roleOrDefault(u.Role)
	u.CreatedAt = unix(now)
	u.UpdatedAt = u.CreatedAt
	if u.PasswordChangedAt == 0 {
		u.PasswordChangedAt = u.CreatedAt
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO users (id, email, email_normalized, display_name, password_hash, status,
		                   failed_login_count, locked_until, password_changed_at, created_at, updated_at, role)
		VALUES (?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?, ?)`,
		u.ID, u.Email, u.EmailNormalized, u.DisplayName, u.PasswordHash, u.Status,
		u.PasswordChangedAt, u.CreatedAt, u.UpdatedAt, roleOrDefault(u.Role))
	if err != nil {
		if isUniqueViolation(err) {
			return User{}, ErrConflict
		}
		return User{}, fmt.Errorf("store: create user: %w", err)
	}
	return u, nil
}

const userColumns = `id, email, email_normalized, display_name, password_hash, status,
	COALESCE(email_verified_at, 0), failed_login_count, locked_until, password_changed_at, created_at, updated_at, role`

// UserByEmail looks an account up by normalized email.
func (s *Store) UserByEmail(ctx context.Context, email string) (User, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE email_normalized = ?`, NormalizeEmail(email))
	return scanUser(row)
}

// UserByID looks an account up by primary key.
func (s *Store) UserByID(ctx context.Context, id string) (User, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE id = ?`, id)
	return scanUser(row)
}

// UpdatePasswordHash replaces the stored hash after a rehash or password change.
func (s *Store) UpdatePasswordHash(ctx context.Context, userID, hash string, now time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE users SET password_hash = ?, password_changed_at = ?, updated_at = ? WHERE id = ?`,
		hash, unix(now), unix(now), userID)
	if err != nil {
		return fmt.Errorf("store: update password hash: %w", err)
	}
	return requireOneRow(res, "update password hash")
}

// RecordLoginSuccess clears the failure counter and any lock.
func (s *Store) RecordLoginSuccess(ctx context.Context, userID string, now time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE users SET failed_login_count = 0, locked_until = 0, updated_at = ? WHERE id = ?`,
		unix(now), userID)
	if err != nil {
		return fmt.Errorf("store: record login success: %w", err)
	}
	return nil
}

// RecordLoginFailure increments the failure counter and locks the account for
// lockFor once threshold is reached. It returns the new counter value.
func (s *Store) RecordLoginFailure(ctx context.Context, userID string, now time.Time, threshold int, lockFor time.Duration) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("store: begin login failure tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var count int
	if err := tx.QueryRowContext(ctx, `SELECT failed_login_count FROM users WHERE id = ?`, userID).Scan(&count); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrNotFound
		}
		return 0, fmt.Errorf("store: read failure counter: %w", err)
	}
	count++
	lockUntil := int64(0)
	if threshold > 0 && count >= threshold {
		lockUntil = unix(now.Add(lockFor))
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE users SET failed_login_count = ?, locked_until = ?, updated_at = ? WHERE id = ?`,
		count, lockUntil, unix(now), userID); err != nil {
		return 0, fmt.Errorf("store: update failure counter: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("store: commit login failure tx: %w", err)
	}
	return count, nil
}

func scanUser(row *sql.Row) (User, error) {
	var u User
	err := row.Scan(&u.ID, &u.Email, &u.EmailNormalized, &u.DisplayName, &u.PasswordHash, &u.Status,
		&u.EmailVerifiedAt, &u.FailedLoginCount, &u.LockedUntil, &u.PasswordChangedAt, &u.CreatedAt, &u.UpdatedAt, &u.Role)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("store: scan user: %w", err)
	}
	return u, nil
}

func requireOneRow(res sql.Result, op string) error {
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: %s rows affected: %w", op, err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func roleOrDefault(role string) string {
	if role == RoleAdmin {
		return RoleAdmin
	}
	return RoleUser
}

// SetRole grants or revokes the admin role.
func (s *Store) SetRole(ctx context.Context, userID, role string, now time.Time) error {
	if role != RoleUser && role != RoleAdmin {
		return fmt.Errorf("store: invalid role %q", role)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE users SET role = ?, updated_at = ? WHERE id = ?`,
		role, unix(now), userID)
	if err != nil {
		return fmt.Errorf("store: set role: %w", err)
	}
	return requireOneRow(res, "set role")
}

// SetStatus enables or disables an account.
func (s *Store) SetStatus(ctx context.Context, userID, status string, now time.Time) error {
	if status != UserStatusActive && status != UserStatusDisabled {
		return fmt.Errorf("store: invalid status %q", status)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE users SET status = ?, updated_at = ? WHERE id = ?`,
		status, unix(now), userID)
	if err != nil {
		return fmt.Errorf("store: set status: %w", err)
	}
	return requireOneRow(res, "set status")
}

// MarkEmailVerified stamps the address as confirmed.
func (s *Store) MarkEmailVerified(ctx context.Context, userID string, now time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE users SET email_verified_at = ?, updated_at = ? WHERE id = ? AND email_verified_at IS NULL`,
		unix(now), unix(now), userID)
	if err != nil {
		return fmt.Errorf("store: mark email verified: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: mark email verified rows: %w", err)
	}
	if n == 0 {
		// Either unknown user or already verified; distinguish for callers.
		if _, lookupErr := s.UserByID(ctx, userID); lookupErr != nil {
			return lookupErr
		}
	}
	return nil
}

// DeleteUser removes an account. Sessions, credentials, tokens and consents
// cascade; audit rows are retained.
func (s *Store) DeleteUser(ctx context.Context, userID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, userID)
	if err != nil {
		return fmt.Errorf("store: delete user: %w", err)
	}
	return requireOneRow(res, "delete user")
}

// UserFilter narrows ListUsers.
type UserFilter struct {
	Query  string // matches email (substring, case-insensitive)
	Limit  int
	Offset int
}

// ListUsers returns matching accounts and the total count.
func (s *Store) ListUsers(ctx context.Context, f UserFilter) ([]User, int, error) {
	where := "1=1"
	args := make([]any, 0, 2)
	if q := strings.TrimSpace(f.Query); q != "" {
		where += " AND email_normalized LIKE ?"
		args = append(args, "%"+strings.ToLower(q)+"%")
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("store: count users: %w", err)
	}
	limit := f.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+userColumns+` FROM users WHERE `+where+` ORDER BY created_at DESC LIMIT ? OFFSET ?`, //nolint:gosec // G202: where holds constant fragments only
		append(args, limit, f.Offset)...)
	if err != nil {
		return nil, 0, fmt.Errorf("store: list users: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var users []User
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Email, &u.EmailNormalized, &u.DisplayName, &u.PasswordHash, &u.Status,
			&u.EmailVerifiedAt, &u.FailedLoginCount, &u.LockedUntil, &u.PasswordChangedAt,
			&u.CreatedAt, &u.UpdatedAt, &u.Role); err != nil {
			return nil, 0, fmt.Errorf("store: scan user row: %w", err)
		}
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("store: iterate users: %w", err)
	}
	return users, total, nil
}

// CountUsers returns the number of accounts.
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count users: %w", err)
	}
	return n, nil
}

func newID(prefix string) (string, error) {
	tok, err := auth.NewToken(16)
	if err != nil {
		return "", err
	}
	return prefix + "_" + tok, nil
}
