package server

import (
	"context"
	"net/http"
	"time"

	"authsvc/internal/oidc"
)

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.st.Ping(ctx); err != nil {
		s.log.Error("health check failed", "error", err)
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// handleDiscovery publishes OpenID Provider metadata.
//
// Only implemented capabilities are advertised: authorization_endpoint,
// token_endpoint and userinfo_endpoint appear in P1 together with the handlers
// behind them. Advertising them now would hand clients URLs that 404.
func (s *Server) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	meta := map[string]any{
		"issuer":                        s.cfg.Issuer,
		"jwks_uri":                      s.cfg.Issuer + "/jwks.json",
		"authorization_endpoint":        s.cfg.Issuer + "/authorize",
		"token_endpoint":                s.cfg.Issuer + "/token",
		"userinfo_endpoint":             s.cfg.Issuer + "/userinfo",
		"end_session_endpoint":          s.cfg.Issuer + "/logout",
		"device_authorization_endpoint": s.cfg.Issuer + "/device_authorization",
		"introspection_endpoint":        s.cfg.Issuer + "/introspect",
		"introspection_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post"},
		"prompt_values_supported":                       []string{"none", "login", "consent"},
		"response_types_supported":                      []string{"code"},
		"response_modes_supported":                      []string{"query"},
		"grant_types_supported": []string{
			"authorization_code", "refresh_token",
			"urn:ietf:params:oauth:grant-type:device_code",
		},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{oidc.SigningAlg},
		"scopes_supported":                      []string{"openid", "profile", "email"},
		"token_endpoint_auth_methods_supported": []string{"none", "client_secret_basic", "client_secret_post"},
		"code_challenge_methods_supported":      []string{"S256"},
		"claims_supported": []string{
			"iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "at_hash", "jti",
			"email", "email_verified", "name", "updated_at",
		},
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, meta)
}

// handleReady reports whether the instance can serve authentication traffic.
func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.st.Ping(ctx); err != nil {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable", "database": "down"})
		return
	}
	kid := s.currentKeys(ctx).ActiveKID()
	if kid == "" {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable", "signing_key": "missing"})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "signing_key": kid})
}

// handleMetrics exposes Prometheus text metrics. It contains no user data,
// only aggregate counters.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.MetricsEnabled {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(s.metrics.Render()))
}

func (s *Server) handleJWKS(w http.ResponseWriter, r *http.Request) {
	body := s.currentKeys(r.Context()).JWKS()
	h := w.Header()
	h.Set("Content-Type", "application/jwk-set+json")
	h.Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// handleAPIme is the JSON endpoint the five apps can use after a cookie-based
// login, before OIDC is wired in.
func (s *Server) handleAPIme(w http.ResponseWriter, r *http.Request) {
	state, ok := s.currentSession(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, CodeUnauthenticated, "尚未登录")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user": map[string]any{
			"id":             state.User.ID,
			"email":          state.User.Email,
			"display_name":   state.User.DisplayName,
			"email_verified": state.User.EmailVerifiedAt > 0,
			"role":           state.User.Role,
			"created_at":     time.Unix(state.User.CreatedAt, 0).UTC().Format(time.RFC3339),
		},
		"session": map[string]any{
			"id":                  state.Session.ID,
			"created_at":          time.Unix(state.Session.CreatedAt, 0).UTC().Format(time.RFC3339),
			"idle_expires_at":     time.Unix(state.Session.IdleExpiresAt, 0).UTC().Format(time.RFC3339),
			"absolute_expires_at": time.Unix(state.Session.AbsoluteExpiresAt, 0).UTC().Format(time.RFC3339),
		},
	})
}
