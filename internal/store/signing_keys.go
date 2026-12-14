package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// SigningKey is a JWT signing key pair. PrivatePEM is stored encrypted when a
// key-encryption key (KEK) is configured; see internal/oidc.
type SigningKey struct {
	KID        string
	Alg        string
	PublicJWK  string
	PrivatePEM string
	CreatedAt  int64
	RetiredAt  int64
}

// ActiveSigningKey returns the newest non-retired key.
func (s *Store) ActiveSigningKey(ctx context.Context) (SigningKey, error) {
	row := s.db.QueryRowContext(ctx, `SELECT kid, alg, public_jwk, private_pem, created_at, retired_at
		FROM signing_keys WHERE retired_at = 0 ORDER BY created_at DESC, kid DESC LIMIT 1`)
	return scanSigningKey(row)
}

// InsertSigningKey stores a new key pair.
func (s *Store) InsertSigningKey(ctx context.Context, k SigningKey, now time.Time) error {
	if k.CreatedAt == 0 {
		k.CreatedAt = unix(now)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO signing_keys (kid, alg, public_jwk, private_pem, created_at, retired_at)
		VALUES (?, ?, ?, ?, ?, 0)`, k.KID, k.Alg, k.PublicJWK, k.PrivatePEM, k.CreatedAt)
	if err != nil {
		if isUniqueViolation(err) {
			return ErrConflict
		}
		return fmt.Errorf("store: insert signing key: %w", err)
	}
	return nil
}

// ListSigningKeys returns every non-retired key, newest first.
func (s *Store) ListSigningKeys(ctx context.Context) ([]SigningKey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT kid, alg, public_jwk, private_pem, created_at, retired_at
		FROM signing_keys WHERE retired_at = 0 ORDER BY created_at DESC, kid DESC`)
	if err != nil {
		return nil, fmt.Errorf("store: list signing keys: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []SigningKey
	for rows.Next() {
		var k SigningKey
		if err := rows.Scan(&k.KID, &k.Alg, &k.PublicJWK, &k.PrivatePEM, &k.CreatedAt, &k.RetiredAt); err != nil {
			return nil, fmt.Errorf("store: scan signing key: %w", err)
		}
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate signing keys: %w", err)
	}
	return out, nil
}

func scanSigningKey(row *sql.Row) (SigningKey, error) {
	var k SigningKey
	err := row.Scan(&k.KID, &k.Alg, &k.PublicJWK, &k.PrivatePEM, &k.CreatedAt, &k.RetiredAt)
	if errors.Is(err, sql.ErrNoRows) {
		return SigningKey{}, ErrNotFound
	}
	if err != nil {
		return SigningKey{}, fmt.Errorf("store: scan signing key: %w", err)
	}
	return k, nil
}
