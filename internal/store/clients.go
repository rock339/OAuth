package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// OIDC client types.
const (
	ClientTypePublic       = "public"
	ClientTypeConfidential = "confidential"
)

// Client is a registered application (RP).
type Client struct {
	ClientID               string
	Name                   string
	Type                   string
	SecretHash             []byte
	RedirectURIs           []string
	PostLogoutRedirectURIs []string
	AllowedScopes          []string
	CreatedAt              int64
	DisabledAt             int64
}

// IsPublic reports whether the client is a public (no secret) client.
func (c Client) IsPublic() bool { return c.Type == ClientTypePublic }

// Enabled reports whether the client may still authenticate users.
func (c Client) Enabled() bool { return c.DisabledAt == 0 }

// AllowsRedirect reports whether uri is registered verbatim. OIDC requires
// exact matching; prefix or wildcard matching is an open-redirect vector.
func (c Client) AllowsRedirect(uri string) bool { return containsString(c.RedirectURIs, uri) }

// AllowsPostLogoutRedirect reports whether uri is a registered logout target.
func (c Client) AllowsPostLogoutRedirect(uri string) bool {
	return containsString(c.PostLogoutRedirectURIs, uri)
}

// AllowsScope reports whether every requested scope is registered for the
// client. Empty requests are rejected by callers.
func (c Client) AllowsScope(scope string) bool {
	for _, s := range splitScope(scope) {
		if !containsString(c.AllowedScopes, s) {
			return false
		}
	}
	return true
}

// CreateClient inserts a client registration.
func (s *Store) CreateClient(ctx context.Context, c Client, now time.Time) error {
	if c.ClientID == "" || c.Name == "" {
		return errors.New("store: client id and name are required")
	}
	if c.Type != ClientTypePublic && c.Type != ClientTypeConfidential {
		return fmt.Errorf("store: invalid client type %q", c.Type)
	}
	redirects, err := marshalList(c.RedirectURIs)
	if err != nil {
		return err
	}
	logouts, err := marshalList(c.PostLogoutRedirectURIs)
	if err != nil {
		return err
	}
	scopes, err := marshalList(c.AllowedScopes)
	if err != nil {
		return err
	}
	secretHash := c.SecretHash
	if secretHash == nil {
		secretHash = []byte{}
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO oidc_clients (client_id, name, type, secret_hash, redirect_uris,
		                          post_logout_redirect_uris, allowed_scopes, created_at, disabled_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)`,
		c.ClientID, c.Name, c.Type, secretHash, redirects, logouts, scopes, unix(now))
	if err != nil {
		if isUniqueViolation(err) {
			return ErrConflict
		}
		return fmt.Errorf("store: create client: %w", err)
	}
	return nil
}

const clientColumns = `client_id, name, type, secret_hash, redirect_uris,
	post_logout_redirect_uris, allowed_scopes, created_at, disabled_at`

// ClientByID loads a client registration.
func (s *Store) ClientByID(ctx context.Context, clientID string) (Client, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+clientColumns+` FROM oidc_clients WHERE client_id = ?`, clientID)
	return scanClient(row)
}

// ListClients returns all registrations, newest first.
func (s *Store) ListClients(ctx context.Context) ([]Client, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+clientColumns+` FROM oidc_clients ORDER BY created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("store: list clients: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []Client
	for rows.Next() {
		c, err := scanClientFields(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate clients: %w", err)
	}
	return out, nil
}

// UpdateClientSecret replaces the stored secret hash.
func (s *Store) UpdateClientSecret(ctx context.Context, clientID string, hash []byte) error {
	res, err := s.db.ExecContext(ctx, `UPDATE oidc_clients SET secret_hash = ? WHERE client_id = ?`, hash, clientID)
	if err != nil {
		return fmt.Errorf("store: update client secret: %w", err)
	}
	return requireOneRow(res, "update client secret")
}

// SetClientDisabled toggles a client registration.
func (s *Store) SetClientDisabled(ctx context.Context, clientID string, disabled bool, now time.Time) error {
	var ts int64
	if disabled {
		ts = unix(now)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE oidc_clients SET disabled_at = ? WHERE client_id = ?`, ts, clientID)
	if err != nil {
		return fmt.Errorf("store: set client disabled: %w", err)
	}
	return requireOneRow(res, "set client disabled")
}

// CountClients returns the number of registered clients.
func (s *Store) CountClients(ctx context.Context) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM oidc_clients`).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count clients: %w", err)
	}
	return n, nil
}

func scanClient(row *sql.Row) (Client, error) {
	var (
		c                         Client
		redirects, logouts, scope string
	)
	err := row.Scan(&c.ClientID, &c.Name, &c.Type, &c.SecretHash, &redirects, &logouts, &scope,
		&c.CreatedAt, &c.DisabledAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Client{}, ErrNotFound
	}
	if err != nil {
		return Client{}, fmt.Errorf("store: scan client: %w", err)
	}
	if err := decodeLists(&c, redirects, logouts, scope); err != nil {
		return Client{}, err
	}
	return c, nil
}

func scanClientFields(rows *sql.Rows) (Client, error) {
	var (
		c                         Client
		redirects, logouts, scope string
	)
	if err := rows.Scan(&c.ClientID, &c.Name, &c.Type, &c.SecretHash, &redirects, &logouts, &scope,
		&c.CreatedAt, &c.DisabledAt); err != nil {
		return Client{}, fmt.Errorf("store: scan client row: %w", err)
	}
	if err := decodeLists(&c, redirects, logouts, scope); err != nil {
		return Client{}, err
	}
	return c, nil
}

func decodeLists(c *Client, redirects, logouts, scope string) error {
	if err := json.Unmarshal([]byte(redirects), &c.RedirectURIs); err != nil {
		return fmt.Errorf("store: decode redirect uris: %w", err)
	}
	if err := json.Unmarshal([]byte(logouts), &c.PostLogoutRedirectURIs); err != nil {
		return fmt.Errorf("store: decode logout uris: %w", err)
	}
	if err := json.Unmarshal([]byte(scope), &c.AllowedScopes); err != nil {
		return fmt.Errorf("store: decode scopes: %w", err)
	}
	return nil
}

func marshalList(values []string) (string, error) {
	if values == nil {
		values = []string{}
	}
	raw, err := json.Marshal(values)
	if err != nil {
		return "", fmt.Errorf("store: marshal list: %w", err)
	}
	return string(raw), nil
}

func containsString(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

func splitScope(scope string) []string {
	var out []string
	for _, field := range splitFields(scope) {
		if field != "" {
			out = append(out, field)
		}
	}
	return out
}
