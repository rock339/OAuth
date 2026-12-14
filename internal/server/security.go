package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"time"

	"authsvc/internal/auth"
	"authsvc/internal/store"
)

// sessionState is the authenticated view attached to a request.
type sessionState struct {
	Session store.Session
	User    store.User
}

func withValue(r *http.Request, key ctxKey, val any) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), key, val))
}

func (s *Server) currentSession(r *http.Request) (*sessionState, bool) {
	state, ok := r.Context().Value(sessionStateKey).(*sessionState)
	return state, ok
}

// Cookie names: __Host- enforces Secure + Path=/ + no Domain, which stops a
// sibling subdomain from overwriting the session cookie.
func (s *Server) sessionCookieName() string {
	if s.cfg.CookieSecure {
		return "__Host-authsvc_session"
	}
	return "authsvc_session"
}

func (s *Server) csrfCookieName() string {
	if s.cfg.CookieSecure {
		return "__Host-authsvc_csrf"
	}
	return "authsvc_csrf"
}

func (s *Server) setSessionCookie(w http.ResponseWriter, token string, expires time.Time) {
	// Secure follows configuration (mandatory in production); HttpOnly and
	// SameSite=Lax are always set, so the G124 heuristic is a false positive.
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure from config, HttpOnly/SameSite always set
		Name:     s.sessionCookieName(),
		Value:    token,
		Path:     "/",
		Expires:  expires,
		MaxAge:   int(s.cfg.SessionAbsoluteTTL.Seconds()),
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure from config, HttpOnly/SameSite always set
		Name:     s.sessionCookieName(),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) setCSRFCookie(w http.ResponseWriter, raw string) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure conditional, HttpOnly/SameSite always set
		Name:     s.csrfCookieName(),
		Value:    raw,
		Path:     "/",
		MaxAge:   int(s.cfg.SessionAbsoluteTTL.Seconds()),
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

// csrfTokenFor derives the form token from the cookie value with HMAC, so the
// cookie alone (which an attacker on a sibling origin may be able to plant)
// is not enough to forge a valid form token.
func (s *Server) csrfTokenFor(raw string) string {
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte("csrf:" + raw))
	return hex.EncodeToString(mac.Sum(nil))
}

// ensureCSRF returns the token to embed in a form, issuing a cookie if needed.
func (s *Server) ensureCSRF(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(s.csrfCookieName()); err == nil && len(c.Value) >= 32 {
		return s.csrfTokenFor(c.Value)
	}
	raw, err := auth.NewToken(auth.TokenBytes)
	if err != nil {
		// A CSPRNG failure is fatal for CSRF safety: the form will carry an
		// empty token and the subsequent POST is rejected.
		s.log.Error("generate csrf token", "error", err)
		return ""
	}
	s.setCSRFCookie(w, raw)
	return s.csrfTokenFor(raw)
}

// verifyCSRF enforces both the Origin/Sec-Fetch-Site signal and the signed
// double-submit token. It must be called after ParseForm.
func (s *Server) verifyCSRF(r *http.Request) bool {
	if !s.sameOrigin(r) {
		return false
	}
	c, err := r.Cookie(s.csrfCookieName())
	if err != nil || c.Value == "" {
		return false
	}
	// Browser forms send the token in the body; fetch-based calls (WebAuthn)
	// send the same value in X-CSRF-Token.
	token := r.Header.Get("X-CSRF-Token")
	if token == "" {
		token = r.PostFormValue("csrf_token")
	}
	if token == "" {
		return false
	}
	expected := s.csrfTokenFor(c.Value)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(token)) == 1
}

// rotateCSRF issues a fresh CSRF token; called whenever the session changes.
func (s *Server) rotateCSRF(w http.ResponseWriter) {
	raw, err := auth.NewToken(auth.TokenBytes)
	if err != nil {
		s.log.Error("rotate csrf token", "error", err)
		return
	}
	s.setCSRFCookie(w, raw)
}

func (s *Server) sameOrigin(r *http.Request) bool {
	switch site := r.Header.Get("Sec-Fetch-Site"); site {
	case "", "same-origin", "none":
	default:
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true // non-browser client; the token check still applies
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return u.Scheme+"://"+u.Host == s.origin
}

// loadSession resolves the session cookie into request state and slides the
// idle window. Invalid or expired cookies are cleared so the browser stops
// replaying them.
func (s *Server) loadSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(s.sessionCookieName())
		if err != nil || c.Value == "" {
			next.ServeHTTP(w, r)
			return
		}
		state, lookupErr := s.lookupSession(r, c.Value)
		if lookupErr != nil {
			s.clearSessionCookie(w)
			next.ServeHTTP(w, r)
			return
		}
		now := s.now()
		if now.Sub(time.Unix(state.Session.LastSeenAt, 0)) >= s.cfg.SessionTouchInterval {
			idleExpires := now.Add(s.cfg.SessionIdleTTL)
			if err := s.st.TouchSession(r.Context(), state.Session.ID, now, idleExpires); err != nil {
				s.log.Warn("touch session", "error", err)
			}
			state.Session.LastSeenAt = now.Unix()
			state.Session.IdleExpiresAt = idleExpires.Unix()
		}
		next.ServeHTTP(w, withValue(r, sessionStateKey, state))
	})
}

func (s *Server) lookupSession(r *http.Request, token string) (*sessionState, error) {
	sess, err := s.st.SessionByTokenHash(r.Context(), auth.HashToken(token))
	if err != nil {
		return nil, err
	}
	if sess.Expired(s.now()) {
		return nil, errors.New("session expired")
	}
	user, err := s.st.UserByID(r.Context(), sess.UserID)
	if err != nil {
		return nil, err
	}
	if user.Status != store.UserStatusActive {
		return nil, errors.New("account disabled")
	}
	return &sessionState{Session: sess, User: user}, nil
}

// establishSession creates a fresh session id and token after authentication.
// Creating a new record instead of reusing a pre-login one is the session
// fixation defence: the identifier the attacker may have planted is discarded.
func (s *Server) establishSession(w http.ResponseWriter, r *http.Request, user store.User) error {
	raw, err := auth.NewToken(auth.TokenBytes)
	if err != nil {
		return err
	}
	now := s.now()
	sess := store.Session{
		UserID:            user.ID,
		CreatedAt:         now.Unix(),
		LastSeenAt:        now.Unix(),
		IdleExpiresAt:     now.Add(s.cfg.SessionIdleTTL).Unix(),
		AbsoluteExpiresAt: now.Add(s.cfg.SessionAbsoluteTTL).Unix(),
		IP:                s.clientIP(r),
		UserAgent:         truncate(r.UserAgent(), 256),
	}
	if _, err := s.st.CreateSession(r.Context(), sess, auth.HashToken(raw)); err != nil {
		return err
	}
	s.setSessionCookie(w, raw, now.Add(s.cfg.SessionAbsoluteTTL))
	s.rotateCSRF(w)
	return nil
}

func (s *Server) audit(r *http.Request, ev store.AuditEvent) {
	ev.At = s.now()
	if ev.IP == "" {
		ev.IP = s.clientIP(r)
	}
	if ev.UserAgent == "" {
		ev.UserAgent = truncate(r.UserAgent(), 256)
	}
	if ev.RequestID == "" {
		ev.RequestID = requestIDFrom(r)
	}
	if err := s.st.AppendAudit(r.Context(), ev); err != nil {
		s.log.Error("append audit", "event", ev.Event, "error", err)
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
