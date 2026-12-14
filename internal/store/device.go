package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Device authorization states (RFC 8628).
const (
	DeviceStatusPending  = "pending"
	DeviceStatusApproved = "approved"
	DeviceStatusDenied   = "denied"
	DeviceStatusConsumed = "consumed"
)

// DeviceCode is an RFC 8628 device authorization grant. The long device_code
// is stored hashed; the short user_code is stored as typed (it is public by
// design and rate limited at the endpoints).
type DeviceCode struct {
	DeviceHash   []byte
	UserCode     string
	ClientID     string
	Scope        string
	Status       string
	UserID       string
	CreatedAt    int64
	ExpiresAt    int64
	Interval     int
	LastPolledAt int64
	ApprovedAt   int64
}

// Expired reports whether the device code is past its expiry.
func (d DeviceCode) Expired(now time.Time) bool { return d.ExpiresAt <= unix(now) }

// CreateDeviceCode stores a new pending device authorization.
func (s *Store) CreateDeviceCode(ctx context.Context, d DeviceCode, now time.Time) error {
	if len(d.DeviceHash) == 0 || d.UserCode == "" || d.ClientID == "" {
		return errors.New("store: incomplete device code")
	}
	if d.Interval <= 0 {
		d.Interval = 5
	}
	expiresAt := d.ExpiresAt
	if expiresAt == 0 {
		expiresAt = unix(now.Add(10 * time.Minute))
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO device_codes (device_hash, user_code, client_id, scope, status, user_id,
		                          created_at, expires_at, interval_seconds, last_polled_at, approved_at)
		VALUES (?, ?, ?, ?, 'pending', '', ?, ?, ?, 0, 0)`,
		d.DeviceHash, d.UserCode, d.ClientID, d.Scope, unix(now), expiresAt, d.Interval)
	if err != nil {
		if isUniqueViolation(err) {
			return ErrConflict
		}
		return fmt.Errorf("store: create device code: %w", err)
	}
	return nil
}

const deviceColumns = `device_hash, user_code, client_id, scope, status, user_id,
	created_at, expires_at, interval_seconds, last_polled_at, approved_at`

// DeviceCodeByDeviceHash resolves a device_code hash.
func (s *Store) DeviceCodeByDeviceHash(ctx context.Context, hash []byte) (DeviceCode, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+deviceColumns+` FROM device_codes WHERE device_hash = ?`, hash)
	return scanDeviceCode(row)
}

// DeviceCodeByUserCode resolves the short code a user typed.
func (s *Store) DeviceCodeByUserCode(ctx context.Context, userCode string) (DeviceCode, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+deviceColumns+` FROM device_codes WHERE user_code = ?`, userCode)
	return scanDeviceCode(row)
}

// ApproveDeviceCode binds a pending code to the approving user.
func (s *Store) ApproveDeviceCode(ctx context.Context, userCode, userID string, now time.Time) (DeviceCode, error) {
	res, err := s.db.ExecContext(ctx, `
		UPDATE device_codes SET status = 'approved', user_id = ?, approved_at = ?
		WHERE user_code = ? AND status = 'pending' AND expires_at > ?`,
		userID, unix(now), userCode, unix(now))
	if err != nil {
		return DeviceCode{}, fmt.Errorf("store: approve device code: %w", err)
	}
	if err := requireOneRow(res, "approve device code"); err != nil {
		return DeviceCode{}, err
	}
	return s.DeviceCodeByUserCode(ctx, userCode)
}

// DenyDeviceCode marks a pending code as denied.
func (s *Store) DenyDeviceCode(ctx context.Context, userCode string, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE device_codes SET status = 'denied'
		WHERE user_code = ? AND status = 'pending' AND expires_at > ?`, userCode, unix(now))
	if err != nil {
		return fmt.Errorf("store: deny device code: %w", err)
	}
	return requireOneRow(res, "deny device code")
}

// RecordDevicePoll stores the last poll time and the (possibly increased)
// interval used for slow_down handling.
func (s *Store) RecordDevicePoll(ctx context.Context, hash []byte, now time.Time, interval int) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE device_codes SET last_polled_at = ?, interval_seconds = ? WHERE device_hash = ?`,
		unix(now), interval, hash)
	if err != nil {
		return fmt.Errorf("store: record device poll: %w", err)
	}
	return requireOneRow(res, "record device poll")
}

// ConsumeApprovedDeviceCode atomically turns an approved code into a consumed
// one so tokens are issued at most once.
func (s *Store) ConsumeApprovedDeviceCode(ctx context.Context, hash []byte) (DeviceCode, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return DeviceCode{}, fmt.Errorf("store: begin consume device code: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var d DeviceCode
	err = tx.QueryRowContext(ctx, `SELECT `+deviceColumns+` FROM device_codes WHERE device_hash = ?`, hash).
		Scan(&d.DeviceHash, &d.UserCode, &d.ClientID, &d.Scope, &d.Status, &d.UserID,
			&d.CreatedAt, &d.ExpiresAt, &d.Interval, &d.LastPolledAt, &d.ApprovedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DeviceCode{}, ErrNotFound
	}
	if err != nil {
		return DeviceCode{}, fmt.Errorf("store: read device code: %w", err)
	}
	if d.Status != DeviceStatusApproved {
		return DeviceCode{}, ErrAlreadyUsed
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE device_codes SET status = 'consumed' WHERE device_hash = ? AND status = 'approved'`, hash)
	if err != nil {
		return DeviceCode{}, fmt.Errorf("store: consume device code: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return DeviceCode{}, fmt.Errorf("store: consume device code rows: %w", err)
	}
	if n == 0 {
		return DeviceCode{}, ErrAlreadyUsed
	}
	if err := tx.Commit(); err != nil {
		return DeviceCode{}, fmt.Errorf("store: commit device code: %w", err)
	}
	d.Status = DeviceStatusConsumed
	return d, nil
}

// DeleteExpiredDeviceCodes purges stale rows.
func (s *Store) DeleteExpiredDeviceCodes(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM device_codes WHERE expires_at <= ?`, unix(now))
	if err != nil {
		return 0, fmt.Errorf("store: delete expired device codes: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: delete expired device codes rows: %w", err)
	}
	return n, nil
}

func scanDeviceCode(row *sql.Row) (DeviceCode, error) {
	var d DeviceCode
	err := row.Scan(&d.DeviceHash, &d.UserCode, &d.ClientID, &d.Scope, &d.Status, &d.UserID,
		&d.CreatedAt, &d.ExpiresAt, &d.Interval, &d.LastPolledAt, &d.ApprovedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DeviceCode{}, ErrNotFound
	}
	if err != nil {
		return DeviceCode{}, fmt.Errorf("store: scan device code: %w", err)
	}
	return d, nil
}
