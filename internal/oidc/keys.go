// Package oidc holds the OpenID Provider metadata and signing keys.
//
// P0 scope: publish discovery metadata and a JWKS with a stable, generated
// RSA key. ID Token issuance, the authorization endpoint and token endpoint
// land in P1 (docs/design.md, "分阶段计划"), so discovery deliberately omits
// endpoints that do not exist yet instead of advertising 404 URLs.
package oidc

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"time"

	"authsvc/internal/store"
)

// SigningAlg is the JWS algorithm used for ID Tokens.
const SigningAlg = "RS256"

// keySize is the RSA modulus size. 2048 matches the CA/Browser Forum and OIDC
// interoperability expectations; rotate well before 2030.
const keySize = 2048

// keyEncPrefix marks AES-GCM wrapped private keys in signing_keys.private_pem.
const keyEncPrefix = "v1:"

// KeySet is the immutable, in-memory view of published verification keys plus
// the active signing key.
type KeySet struct {
	activeKID string
	jwks      []byte
	signer    *rsa.PrivateKey
	public    map[string]*rsa.PublicKey
}

// ActiveKID returns the kid used for new signatures.
func (k *KeySet) ActiveKID() string { return k.activeKID }

// JWKS returns the JSON document served at jwks_uri.
func (k *KeySet) JWKS() []byte { return k.jwks }

type jwk struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg,omitempty"`
	Kid string `json:"kid"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
}

// Ensure loads the active signing key, generating and persisting one on first
// start. When kek is non-empty the private key must decrypt successfully; a
// mismatch is fatal rather than silently rotating (that would invalidate every
// token issued with the old kid).
func Ensure(ctx context.Context, st *store.Store, kek []byte, now time.Time) (*KeySet, error) {
	keys, err := st.ListSigningKeys(ctx)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		created, genErr := generate(kek, now)
		if genErr != nil {
			return nil, genErr
		}
		if err := st.InsertSigningKey(ctx, created, now); err != nil {
			return nil, fmt.Errorf("oidc: persist signing key: %w", err)
		}
		if keys, err = st.ListSigningKeys(ctx); err != nil {
			return nil, err
		}
	}

	published := make([]jwk, 0, len(keys))
	publicKeys := make(map[string]*rsa.PublicKey, len(keys))
	var signer *rsa.PrivateKey
	for i, k := range keys {
		pemBytes, decErr := decryptPrivate(k.PrivatePEM, kek, k.KID)
		if decErr != nil {
			return nil, fmt.Errorf("oidc: signing key %s: %w", k.KID, decErr)
		}
		priv, parseErr := parsePrivateKey(pemBytes)
		if parseErr != nil {
			return nil, fmt.Errorf("oidc: signing key %s: %w", k.KID, parseErr)
		}
		if i == 0 {
			signer = priv
		}
		var public jwk
		if err := json.Unmarshal([]byte(k.PublicJWK), &public); err != nil {
			return nil, fmt.Errorf("oidc: signing key %s: invalid public JWK: %w", k.KID, err)
		}
		key, pubErr := parseJWKPublic(public)
		if pubErr != nil {
			return nil, fmt.Errorf("oidc: signing key %s: %w", k.KID, pubErr)
		}
		if k.KID != public.Kid {
			return nil, fmt.Errorf("oidc: signing key %s: kid mismatch in stored JWK", k.KID)
		}
		publicKeys[k.KID] = key
		published = append(published, public)
	}

	doc, err := json.Marshal(map[string]any{"keys": published})
	if err != nil {
		return nil, fmt.Errorf("oidc: marshal jwks: %w", err)
	}
	return &KeySet{activeKID: keys[0].KID, jwks: doc, signer: signer, public: publicKeys}, nil
}

// parseJWKPublic rebuilds an RSA public key from a stored JWK.
func parseJWKPublic(k jwk) (*rsa.PublicKey, error) {
	if k.Kty != "RSA" {
		return nil, fmt.Errorf("unsupported kty %q", k.Kty)
	}
	nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil || len(nBytes) == 0 {
		return nil, errors.New("invalid JWK modulus")
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil || len(eBytes) == 0 {
		return nil, errors.New("invalid JWK exponent")
	}
	e := new(big.Int).SetBytes(eBytes)
	if !e.IsInt64() || e.Int64() > int64(^uint32(0)) {
		return nil, errors.New("invalid JWK exponent value")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: int(e.Int64())}, nil
}

func generate(kek []byte, now time.Time) (store.SigningKey, error) {
	priv, err := rsa.GenerateKey(rand.Reader, keySize)
	if err != nil {
		return store.SigningKey{}, fmt.Errorf("oidc: generate rsa key: %w", err)
	}
	kid, err := thumbprint(&priv.PublicKey)
	if err != nil {
		return store.SigningKey{}, err
	}
	public, err := json.Marshal(jwk{
		Kty: "RSA",
		Use: "sig",
		Alg: SigningAlg,
		Kid: kid,
		N:   base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes()),
	})
	if err != nil {
		return store.SigningKey{}, fmt.Errorf("oidc: marshal public jwk: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return store.SigningKey{}, fmt.Errorf("oidc: marshal private key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	wrapped, err := encryptPrivate(pemBytes, kek, kid)
	if err != nil {
		return store.SigningKey{}, err
	}
	return store.SigningKey{
		KID:        kid,
		Alg:        SigningAlg,
		PublicJWK:  string(public),
		PrivatePEM: wrapped,
		CreatedAt:  now.UTC().Unix(),
	}, nil
}

// thumbprint computes the RFC 7638 JWK thumbprint (SHA-256) as the kid.
func thumbprint(pub *rsa.PublicKey) (string, error) {
	canonical := fmt.Sprintf(`{"e":"%s","kty":"RSA","n":"%s"}`,
		base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		base64.RawURLEncoding.EncodeToString(pub.N.Bytes()))
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func parsePrivateKey(pemBytes []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("oidc: private key is not PKCS#8 PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("oidc: parse pkcs8: %w", err)
	}
	rsaKey, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("oidc: signing key is not RSA")
	}
	if rsaKey.N.BitLen() < keySize {
		return nil, fmt.Errorf("oidc: signing key is %d bits, need >= %d", rsaKey.N.BitLen(), keySize)
	}
	return rsaKey, nil
}

// encryptPrivate wraps a PEM private key with AES-256-GCM. The kid is the
// additional authenticated data, so ciphertexts cannot be swapped between keys.
// An empty kek means "development, store as-is"; production config rejects it.
func encryptPrivate(pemBytes, kek []byte, kid string) (string, error) {
	if len(kek) == 0 {
		return string(pemBytes), nil
	}
	gcm, err := newGCM(kek)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("oidc: read nonce: %w", err)
	}
	sealed := gcm.Seal(nonce, nonce, pemBytes, []byte(kid))
	return keyEncPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

func decryptPrivate(stored string, kek []byte, kid string) ([]byte, error) {
	if len(kek) == 0 {
		if len(stored) >= len(keyEncPrefix) && stored[:len(keyEncPrefix)] == keyEncPrefix {
			return nil, errors.New("oidc: signing key is encrypted but no key encryption key is configured")
		}
		return []byte(stored), nil
	}
	if len(stored) < len(keyEncPrefix) || stored[:len(keyEncPrefix)] != keyEncPrefix {
		return nil, errors.New("oidc: signing key is not encrypted; expected a wrapped key")
	}
	raw, err := base64.StdEncoding.DecodeString(stored[len(keyEncPrefix):])
	if err != nil {
		return nil, fmt.Errorf("oidc: decode wrapped key: %w", err)
	}
	gcm, err := newGCM(kek)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize() {
		return nil, errors.New("oidc: wrapped key is truncated")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], []byte(kid))
	if err != nil {
		return nil, fmt.Errorf("oidc: decrypt signing key (wrong AUTHSVC_KEY_KEK?): %w", err)
	}
	return plain, nil
}

func newGCM(kek []byte) (cipher.AEAD, error) {
	if len(kek) != 32 {
		return nil, fmt.Errorf("oidc: key encryption key must be 32 bytes, got %d", len(kek))
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, fmt.Errorf("oidc: aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("oidc: gcm: %w", err)
	}
	return gcm, nil
}

// Rotate generates and persists a new signing key. The new key becomes the
// active one (newest created_at wins) while existing keys stay published, so
// tokens signed before the rotation remain verifiable during the overlap.
func Rotate(ctx context.Context, st *store.Store, kek []byte, now time.Time) (string, error) {
	existing, err := st.ListAllSigningKeys(ctx)
	if err != nil {
		return "", err
	}
	createdAt := now.UTC().Unix()
	for _, k := range existing {
		if k.CreatedAt >= createdAt {
			createdAt = k.CreatedAt + 1
		}
	}
	created, err := generate(kek, time.Unix(createdAt, 0))
	if err != nil {
		return "", err
	}
	if err := st.InsertSigningKey(ctx, created, now); err != nil {
		return "", fmt.Errorf("oidc: persist rotated signing key: %w", err)
	}
	return created.KID, nil
}

// Retire marks a key as no longer published. Callers must wait out the
// documented overlap (max token lifetime + clock skew) before retiring.
func Retire(ctx context.Context, st *store.Store, kid string, now time.Time) error {
	return st.RetireSigningKey(ctx, kid, now)
}
