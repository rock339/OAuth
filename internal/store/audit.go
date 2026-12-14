package store

import (
	"context"
	"fmt"
	"time"
)

// Audit event names. They are stable strings because they end up in logs and
// later in the admin UI.
const (
	EventUserRegistered = "user.register"
	EventLoginSuccess   = "auth.login.success"
	EventLoginFailure   = "auth.login.failure"
	EventLoginBlocked   = "auth.login.blocked"
	EventLoginThrottled = "auth.login.throttled"
	EventLogout         = "auth.logout"

	EventPasswordChange = "account.password.change"
	EventPasswordReset  = "account.password.reset"
	EventResetRequested = "account.password.reset_requested"
	EventEmailVerified  = "account.email.verified"
	EventEmailSent      = "account.email.sent"
	EventSessionRevoked = "account.session.revoked"
	EventDeactivated    = "account.deactivated"

	EventPasskeyRegistered = "passkey.registered"
	EventPasskeyDeleted    = "passkey.deleted"
	EventPasskeyLoginOK    = "passkey.login.success" //nolint:gosec // G101: audit event name, not a credential
	EventPasskeyLoginFail  = "passkey.login.failure" //nolint:gosec // G101: audit event name, not a credential

	EventAuthorize     = "oidc.authorize"
	EventConsent       = "oidc.consent"
	EventTokenIssued   = "oidc.token.issued" //nolint:gosec // G101: audit event name, not a credential
	EventRefreshIssued = "oidc.token.refreshed"
	EventRefreshReuse  = "oidc.token.reuse_detected"
	EventRPInitLogout  = "oidc.logout"

	EventAdminUserStatus   = "admin.user.status"
	EventAdminUserDelete   = "admin.user.deleted"
	EventAdminUserReset    = "admin.user.reset"
	EventAdminClientNew    = "admin.client.created"
	EventAdminClientSecret = "admin.client.secret_rotated"
	EventAdminClientStatus = "admin.client.status"

	EventPasskeyAnomaly = "passkey.sign_count_anomaly" //nolint:gosec // G101: audit event name
	EventDeviceApproved = "device.approved"
	EventDeviceDenied   = "device.denied"
	EventDeviceToken    = "device.token.issued"
	EventAPITokenNew    = "api_token.created"
	EventAPITokenRevoke = "api_token.revoked"
	EventKeyRotated     = "key.rotated"
	EventKeyRetired     = "key.retired"

	EventMFAChallenge = "auth.mfa.challenge"
	EventMFAVerified  = "auth.mfa.verified"
	EventMFAFailed    = "auth.mfa.failure"
	EventMFAEnabled   = "mfa.enabled"
	EventMFADisabled  = "mfa.disabled"
	EventMFAReset     = "mfa.reset"
)

// Audit outcomes.
const (
	OutcomeSuccess = "success"
	OutcomeFailure = "failure"
	OutcomeDenied  = "denied"
)

// AuditEvent is one row of the append-only audit log.
type AuditEvent struct {
	At        time.Time
	Event     string
	Outcome   string
	UserID    string
	Email     string
	IP        string
	UserAgent string
	RequestID string
	Detail    string
}

// AppendAudit writes an audit row. Callers must not put secrets (passwords,
// tokens, cookie values) in Detail.
func (s *Store) AppendAudit(ctx context.Context, e AuditEvent) error {
	if e.Event == "" {
		return fmt.Errorf("store: audit event name required")
	}
	at := e.At
	if at.IsZero() {
		at = time.Now()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO audit_log (at, event, outcome, user_id, email, ip, user_agent, request_id, detail)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		unix(at), e.Event, e.Outcome, e.UserID, truncate(e.Email, 254), truncate(e.IP, 64),
		truncate(e.UserAgent, 256), truncate(e.RequestID, 64), truncate(e.Detail, 512))
	if err != nil {
		return fmt.Errorf("store: append audit: %w", err)
	}
	return nil
}

// CountAudit returns how many rows match event, for tests and basic metrics.
func (s *Store) CountAudit(ctx context.Context, event string) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE event = ?`, event).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count audit: %w", err)
	}
	return n, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// AuditRecord is a decoded audit row for the admin console.
type AuditRecord struct {
	ID        int64
	At        int64
	Event     string
	Outcome   string
	UserID    string
	Email     string
	IP        string
	UserAgent string
	RequestID string
	Detail    string
}

// AuditFilter narrows ListAudit.
type AuditFilter struct {
	Event  string
	Email  string
	Limit  int
	Offset int
}

// ListAudit returns audit rows and the total matching count, newest first.
func (s *Store) ListAudit(ctx context.Context, f AuditFilter) ([]AuditRecord, int, error) {
	where := "1=1"
	args := make([]any, 0, 2)
	if f.Event != "" {
		where += " AND event = ?"
		args = append(args, f.Event)
	}
	if f.Email != "" {
		where += " AND email LIKE ?"
		args = append(args, "%"+f.Email+"%")
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("store: count audit: %w", err)
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	query := `SELECT id, at, event, outcome, user_id, email, ip, user_agent, request_id, detail FROM audit_log WHERE ` + where + ` ORDER BY id DESC LIMIT ? OFFSET ?` //nolint:gosec // G202: where holds constant fragments only
	rows, err := s.db.QueryContext(ctx, query, append(args, limit, f.Offset)...)
	if err != nil {
		return nil, 0, fmt.Errorf("store: list audit: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []AuditRecord
	for rows.Next() {
		var r AuditRecord
		if err := rows.Scan(&r.ID, &r.At, &r.Event, &r.Outcome, &r.UserID, &r.Email,
			&r.IP, &r.UserAgent, &r.RequestID, &r.Detail); err != nil {
			return nil, 0, fmt.Errorf("store: scan audit: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("store: iterate audit: %w", err)
	}
	return out, total, nil
}
