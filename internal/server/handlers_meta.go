package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"time"

	"authsvc/internal/oidc"
)

// buildDiscoveryJSON renders the OpenID Provider metadata once at startup; the
// document is static for the lifetime of the process.
func buildDiscoveryJSON(issuer string) []byte {
	meta := map[string]any{
		"issuer":                        issuer,
		"jwks_uri":                      issuer + "/jwks.json",
		"authorization_endpoint":        issuer + "/authorize",
		"token_endpoint":                issuer + "/token",
		"userinfo_endpoint":             issuer + "/userinfo",
		"end_session_endpoint":          issuer + "/logout",
		"device_authorization_endpoint": issuer + "/device_authorization",
		"introspection_endpoint":        issuer + "/introspect",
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
	b, err := json.Marshal(meta)
	if err != nil {
		return []byte("{}") // unreachable: static, marshalable input
	}
	return b
}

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
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.discovery)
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
// only aggregate counters. If a metrics token is configured it is protected
// by a constant-time Bearer check, so it can be exposed without exposing
// counters to unauthenticated scrapers.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.MetricsEnabled {
		http.NotFound(w, r)
		return
	}
	if s.cfg.MetricsToken != "" && subtle.ConstantTimeCompare([]byte(bearerToken(r)), []byte(s.cfg.MetricsToken)) != 1 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="authsvc"`)
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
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
