package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"authsvc/internal/auth"
	"authsvc/internal/store"
)

type apiTokenRow struct {
	ID       string
	Name     string
	Prefix   string
	Scopes   string
	Created  string
	Expires  string
	LastUsed string
	Status   string
}

type apiTokensView struct {
	Tokens   []apiTokenRow
	NewToken string
}

func (s *Server) handleAPITokenPage(w http.ResponseWriter, r *http.Request) {
	state, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	s.renderAPITokens(w, r, state, http.StatusOK, "", "")
}

func (s *Server) renderAPITokens(w http.ResponseWriter, r *http.Request, state *sessionState, status int, newToken, errMsg string) {
	tokens, err := s.st.ListAPITokens(r.Context(), state.User.ID)
	if err != nil {
		s.log.Error("list api tokens", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	now := s.now()
	rows := make([]apiTokenRow, 0, len(tokens))
	for _, token := range tokens {
		status := "有效"
		switch {
		case token.RevokedAt != 0:
			status = "已吊销"
		case !token.Valid(now):
			status = "已过期"
		}
		rows = append(rows, apiTokenRow{
			ID:       token.ID,
			Name:     token.Name,
			Prefix:   token.Prefix,
			Scopes:   token.Scopes,
			Created:  formatUnixLocal(token.CreatedAt),
			Expires:  formatUnixLocal(token.ExpiresAt),
			LastUsed: formatUnixLocal(token.LastUsedAt),
			Status:   status,
		})
	}
	d := s.baseData(r, "API 令牌")
	d.Error = errMsg
	d.Data = apiTokensView{Tokens: rows, NewToken: newToken}
	s.render(w, r, status, "account_api_tokens", d)
}

func (s *Server) handleAPITokenCreate(w http.ResponseWriter, r *http.Request) {
	state, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderAPITokens(w, r, state, http.StatusBadRequest, "", msgInvalidInput)
		return
	}
	if !s.verifyCSRF(r) {
		s.renderAPITokens(w, r, state, http.StatusForbidden, "", msgCSRF)
		return
	}
	name := strings.TrimSpace(r.PostFormValue("name"))
	if name == "" {
		name = "API 令牌"
	}
	if len(name) > 40 {
		name = name[:40]
	}
	days := parsePositiveInt(r.PostFormValue("days"), 90, 365)

	requested := r.PostForm["scopes"]
	scopes := make([]string, 0, 2)
	for _, candidate := range []string{scopeProfile, scopeEmail} {
		if contains(requested, candidate) {
			scopes = append(scopes, candidate)
		}
	}
	if len(scopes) == 0 {
		s.renderAPITokens(w, r, state, http.StatusBadRequest, "", "请至少选择一个权限（profile 或 email）。")
		return
	}

	raw := "asv_" + mustToken(s)
	now := s.now()
	token, err := s.st.CreateAPIToken(r.Context(), store.APIToken{
		UserID:    state.User.ID,
		Name:      name,
		Prefix:    raw[:12],
		TokenHash: auth.HashToken(raw),
		Scopes:    strings.Join(scopes, " "),
		ExpiresAt: now.Add(time.Duration(days) * 24 * time.Hour).Unix(),
	}, now)
	if err != nil {
		s.log.Error("create api token", "error", err)
		s.renderAPITokens(w, r, state, http.StatusInternalServerError, "", msgInternal)
		return
	}
	s.audit(r, store.AuditEvent{Event: store.EventAPITokenNew, Outcome: store.OutcomeSuccess,
		UserID: state.User.ID, Email: state.User.Email,
		Detail: token.ID + " scope=" + token.Scopes})
	s.renderAPITokens(w, r, state, http.StatusOK, raw, "")
}

func (s *Server) handleAPITokenRevoke(w http.ResponseWriter, r *http.Request) {
	state, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, msgInvalidInput)
		return
	}
	if !s.verifyCSRF(r) {
		s.renderError(w, r, http.StatusForbidden, msgCSRF)
		return
	}
	id := strings.TrimSpace(r.PostFormValue("id"))
	if err := s.st.RevokeAPIToken(r.Context(), state.User.ID, id, s.now()); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.renderAPITokens(w, r, state, http.StatusNotFound, "", "令牌不存在或已吊销。")
			return
		}
		s.log.Error("revoke api token", "error", err)
		s.renderAPITokens(w, r, state, http.StatusInternalServerError, "", msgInternal)
		return
	}
	s.audit(r, store.AuditEvent{Event: store.EventAPITokenRevoke, Outcome: store.OutcomeSuccess,
		UserID: state.User.ID, Email: state.User.Email, Detail: id})
	http.Redirect(w, r, "/account/api-tokens", http.StatusSeeOther)
}

// mustToken returns a random token or panics; used only where a CSPRNG failure
// means the process cannot safely continue.
func mustToken(s *Server) string {
	token, err := auth.NewToken(auth.TokenBytes)
	if err != nil {
		s.log.Error("generate token", "error", err)
		return strconv.FormatInt(s.now().UnixNano(), 36)
	}
	return token
}
