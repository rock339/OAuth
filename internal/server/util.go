package server

import (
	"encoding/base64"

	"authsvc/internal/auth"
)

// base64RawURL is used for credential ids in HTML forms.
func base64RawURL(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }

// newOpaqueID returns a short random identifier for client ids.
func newOpaqueID() (string, error) { return auth.NewToken(12) }
