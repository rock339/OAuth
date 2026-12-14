package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Unified API error codes. Every JSON API error uses:
//
//	{"error":{"code":"invalid_credentials","message":"..."}}
//
// OAuth2 endpoints (/token, /userinfo) are the deliberate exception: they use
// the RFC 6749/6750 flat error format so standard clients work unchanged.
const (
	CodeUnauthenticated    = "unauthenticated"
	CodeForbidden          = "forbidden"
	CodeNotFound           = "not_found"
	CodeInvalidRequest     = "invalid_request"
	CodeInvalidCredentials = "invalid_credentials" //nolint:gosec // G101: error code, not a credential
	CodeRateLimited        = "rate_limited"
	CodeConflict           = "conflict"
	CodeInvalidToken       = "invalid_token"
	CodeInternal           = "internal_error"
	CodeBadCSRF            = "csrf_failed"
)

type apiErrorEnvelope struct {
	Error apiErrorBody `json:"error"`
}

type apiErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// writeAPIError emits the unified error envelope.
func writeAPIError(w http.ResponseWriter, status int, code, message string) {
	body, err := json.Marshal(apiErrorEnvelope{Error: apiErrorBody{Code: code, Message: message}})
	if err != nil {
		http.Error(w, `{"error":{"code":"internal_error","message":"internal error"}}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "no-store")
	}
	w.WriteHeader(status)
	_, _ = w.Write(append(body, '\n'))
}

func codeForStatus(status int) string {
	switch status {
	case http.StatusBadRequest:
		return CodeInvalidRequest
	case http.StatusUnauthorized:
		return CodeUnauthenticated
	case http.StatusForbidden:
		return CodeForbidden
	case http.StatusNotFound:
		return CodeNotFound
	case http.StatusConflict:
		return CodeConflict
	case http.StatusTooManyRequests:
		return CodeRateLimited
	default:
		return CodeInternal
	}
}

// oauthErrorJSON writes an RFC 6749 error response. It is used by /token and
// /userinfo where interoperability matters more than our own envelope.
func oauthErrorJSON(w http.ResponseWriter, status int, code, description string) {
	payload := map[string]string{"error": code}
	if description != "" {
		payload["error_description"] = description
	}
	body, err := json.Marshal(payload)
	if err != nil {
		http.Error(w, `{"error":"server_error"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if status == http.StatusUnauthorized && w.Header().Get("WWW-Authenticate") == "" {
		w.Header().Set("WWW-Authenticate", `Basic realm="authsvc", charset="UTF-8"`)
	}
	w.WriteHeader(status)
	_, _ = w.Write(append(body, '\n'))
}

// redirectError sends the user agent back to a validated redirect_uri with
// error/error_description/state, as required by RFC 6749 §4.1.2.1.
func redirectError(w http.ResponseWriter, r *http.Request, redirectURI, state, code, description string) {
	target, err := appendQuery(redirectURI, url.Values{
		"error":             {code},
		"error_description": {description},
		"state":             {state},
	})
	if err != nil {
		http.Error(w, "invalid redirect", http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, target, http.StatusFound)
}

// appendQuery merges params into base, preserving any existing query.
func appendQuery(base string, params url.Values) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	q := u.Query()
	for key, values := range params {
		for _, v := range values {
			if v == "" {
				continue
			}
			q.Set(key, v)
		}
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// parsePositiveInt parses a query/form integer, returning def on failure.
func parsePositiveInt(raw string, def, max int) int {
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return def
	}
	if n > max {
		return max
	}
	return n
}

func scopeContains(scope, want string) bool {
	for _, s := range strings.Fields(scope) {
		if s == want {
			return true
		}
	}
	return false
}

func scopeCovers(granted, requested string) bool {
	for _, s := range strings.Fields(requested) {
		if !scopeContains(granted, s) {
			return false
		}
	}
	return true
}
