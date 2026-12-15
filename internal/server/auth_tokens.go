package server

import (
	"context"
	"net/http"
	"strings"
	"time"

	"authsvc/internal/auth"
	"authsvc/internal/store"
)

// apiTokenPrefix disambiguates long-lived API tokens from one-shot OAuth
// access tokens so bearer resolution queries exactly one table.
const apiTokenPrefix = "asv_"

// resolveBearer accepts both OAuth access tokens and long-lived API tokens.
// The returned scope drives which claims /userinfo exposes.
func (s *Server) resolveBearer(ctx context.Context, raw string, now time.Time) (store.User, string, bool) {
	hash := auth.HashToken(raw)

	if strings.HasPrefix(raw, apiTokenPrefix) {
		token, err := s.st.APITokenByHash(ctx, hash)
		if err != nil || !token.Valid(now) {
			return store.User{}, "", false
		}
		user, err := s.st.UserByID(ctx, token.UserID)
		if err != nil || user.Status != store.UserStatusActive {
			return store.User{}, "", false
		}
		// Keep last_used_at useful without writing on every request.
		if now.Unix()-token.LastUsedAt > 300 {
			if err := s.st.TouchAPIToken(ctx, token.ID, now); err != nil {
				s.log.Warn("touch api token", "error", err)
			}
		}
		return user, token.Scopes, true
	}

	token, err := s.st.AccessTokenByHash(ctx, hash)
	if err != nil || !token.Valid(now) {
		return store.User{}, "", false
	}
	user, err := s.st.UserByID(ctx, token.UserID)
	if err != nil || user.Status != store.UserStatusActive {
		return store.User{}, "", false
	}
	return user, token.Scope, true
}

// handleIntrospect implements RFC 7662. Only confidential clients may call it:
// resource servers register as confidential clients and authenticate here.
func (s *Server) handleIntrospect(w http.ResponseWriter, r *http.Request) {
	if !s.limitTokenIP(w, r) {
		return
	}
	if err := r.ParseForm(); err != nil {
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_request", "请求体无法解析")
		return
	}
	client, ok := s.authenticateClient(r)
	if !ok || client.IsPublic() {
		oauthErrorJSON(w, http.StatusUnauthorized, "invalid_client", "内省需要机密客户端认证")
		return
	}

	response := map[string]any{"active": false}
	raw := r.PostFormValue("token")
	if raw != "" {
		now := s.now()
		hash := auth.HashToken(raw)
		if strings.HasPrefix(raw, apiTokenPrefix) {
			if token, err := s.st.APITokenByHash(r.Context(), hash); err == nil && token.Valid(now) {
				user, userErr := s.st.UserByID(r.Context(), token.UserID)
				if userErr == nil && user.Status == store.UserStatusActive {
					response = map[string]any{
						"active":     true,
						"token_type": "Bearer",
						"sub":        token.UserID,
						"username":   user.Email,
						"scope":      token.Scopes,
						"exp":        token.ExpiresAt,
						"iat":        token.CreatedAt,
					}
				}
			}
		} else if token, err := s.st.AccessTokenByHash(r.Context(), hash); err == nil && token.Valid(now) {
			// The introspection client may only look at tokens it issued:
			// Resource servers trade their own client_id here, so a token
			// minted for another client must not be introspected.
			user, userErr := s.st.UserByID(r.Context(), token.UserID)
			if userErr == nil && user.Status == store.UserStatusActive && token.ClientID == client.ClientID {
				response = map[string]any{
					"active":     true,
					"token_type": "Bearer",
					"client_id":  token.ClientID,
					"sub":        token.UserID,
					"scope":      token.Scope,
					"exp":        token.ExpiresAt,
					"iat":        token.CreatedAt,
				}
			}
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, response)
}
