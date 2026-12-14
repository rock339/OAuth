package server

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"authsvc/internal/auth"
	"authsvc/internal/store"
)

type adminStats struct {
	Users    int
	Clients  int
	Sessions int
}

type adminUserRow struct {
	ID       string
	Email    string
	Role     string
	Status   string
	Created  string
	Verified bool
	Sessions int
	Passkeys int
}

type adminUserDetail struct {
	ID        string
	Email     string
	Role      string
	Status    string
	Created   string
	Verified  string
	IsSelf    bool
	Sessions  []sessionRow
	Passkeys  []passkeyRow
	ResetLink string
}

type adminClientRow struct {
	ID        string
	Name      string
	Type      string
	Created   string
	Disabled  bool
	Redirects int
}

type adminClientDetail struct {
	ID         string
	Name       string
	Type       string
	Created    string
	Disabled   bool
	Redirects  []string
	LogoutURIs []string
	Scopes     []string
	SecretSet  bool
	NewSecret  string
	IsPublic   bool
}

type auditRowView struct {
	At      string
	Event   string
	Outcome string
	Email   string
	IP      string
	Detail  string
}

func (s *Server) handleAdminDashboard(w http.ResponseWriter, r *http.Request) {
	state, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	users, err := s.st.CountUsers(r.Context())
	if err != nil {
		s.log.Error("count users", "error", err)
	}
	clients, err := s.st.CountClients(r.Context())
	if err != nil {
		s.log.Error("count clients", "error", err)
	}
	sessions, err := s.st.CountActiveSessions(r.Context(), s.now())
	if err != nil {
		s.log.Error("count sessions", "error", err)
	}
	recent, _, err := s.st.ListAudit(r.Context(), store.AuditFilter{Limit: 10})
	if err != nil {
		s.log.Error("list audit", "error", err)
	}
	rows := make([]auditRowView, 0, len(recent))
	for _, rec := range recent {
		rows = append(rows, auditRowView{
			At: formatUnixLocal(rec.At), Event: rec.Event, Outcome: rec.Outcome,
			Email: rec.Email, IP: rec.IP, Detail: truncate(rec.Detail, 120),
		})
	}
	d := s.baseData(r, "管理后台")
	d.Data = struct {
		Stats  adminStats
		Recent []auditRowView
		Self   string
	}{
		Stats:  adminStats{Users: users, Clients: clients, Sessions: sessions},
		Recent: rows,
		Self:   state.User.Email,
	}
	s.render(w, r, http.StatusOK, "admin_dashboard", d)
}

func (s *Server) handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	page := parsePositiveInt(r.URL.Query().Get("page"), 1, 1000)
	const perPage = 25
	users, total, err := s.st.ListUsers(r.Context(), store.UserFilter{
		Query: query, Limit: perPage, Offset: (page - 1) * perPage,
	})
	if err != nil {
		s.log.Error("list users", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	rows := make([]adminUserRow, 0, len(users))
	now := s.now()
	for _, user := range users {
		sessions, err := s.st.ListSessionsForUser(r.Context(), user.ID)
		if err != nil {
			s.log.Warn("list user sessions", "error", err)
		}
		active := 0
		for _, sess := range sessions {
			if !sess.Expired(now) {
				active++
			}
		}
		passkeys, err := s.st.CountWebAuthnCredentials(r.Context(), user.ID)
		if err != nil {
			s.log.Warn("count user passkeys", "error", err)
		}
		rows = append(rows, adminUserRow{
			ID:       user.ID,
			Email:    user.Email,
			Role:     user.Role,
			Status:   user.Status,
			Created:  formatUnixLocal(user.CreatedAt),
			Verified: user.EmailVerified(),
			Sessions: active,
			Passkeys: passkeys,
		})
	}
	d := s.baseData(r, "用户管理")
	d.Data = struct {
		Query   string
		Users   []adminUserRow
		Total   int
		Page    int
		HasNext bool
		HasPrev bool
		PerPage int
	}{Query: query, Users: rows, Total: total, Page: page,
		HasNext: page*perPage < total, HasPrev: page > 1, PerPage: perPage}
	s.render(w, r, http.StatusOK, "admin_users", d)
}

func (s *Server) handleAdminUser(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	user, err := s.st.UserByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "用户不存在。")
		return
	}
	s.renderAdminUser(w, r, user, "")
}

func (s *Server) renderAdminUser(w http.ResponseWriter, r *http.Request, user store.User, resetLink string) {
	current, _ := s.currentSession(r)
	sessions, err := s.st.ListSessionsForUser(r.Context(), user.ID)
	if err != nil {
		s.log.Warn("list sessions", "error", err)
	}
	now := s.now()
	rows := make([]sessionRow, 0, len(sessions))
	for _, sess := range sessions {
		rows = append(rows, sessionRow{
			ID:        shortSessionID(sess.ID),
			Created:   formatUnixLocal(sess.CreatedAt),
			LastSeen:  formatUnixLocal(sess.LastSeenAt),
			IP:        sess.IP,
			UserAgent: truncate(sess.UserAgent, 80),
			Active:    !sess.Expired(now),
		})
	}
	creds, err := s.st.ListWebAuthnCredentials(r.Context(), user.ID)
	if err != nil {
		s.log.Warn("list passkeys", "error", err)
	}
	passkeys := make([]passkeyRow, 0, len(creds))
	for _, c := range creds {
		passkeys = append(passkeys, passkeyRow{
			ID:       encodeBase64(c.ID),
			Name:     c.Name,
			Created:  formatUnixLocal(c.CreatedAt),
			LastUsed: formatUnixLocal(c.LastUsedAt),
		})
	}
	verified := "未验证"
	if user.EmailVerified() {
		verified = formatUnixLocal(user.EmailVerifiedAt)
	}
	d := s.baseData(r, "用户详情")
	d.Data = adminUserDetail{
		ID:        user.ID,
		Email:     user.Email,
		Role:      user.Role,
		Status:    user.Status,
		Created:   formatUnixLocal(user.CreatedAt),
		Verified:  verified,
		IsSelf:    current != nil && current.User.ID == user.ID,
		Sessions:  rows,
		Passkeys:  passkeys,
		ResetLink: resetLink,
	}
	s.render(w, r, http.StatusOK, "admin_user", d)
}

func (s *Server) handleAdminUserStatus(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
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
	user, err := s.st.UserByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "用户不存在。")
		return
	}
	if user.ID == admin.User.ID {
		s.renderError(w, r, http.StatusBadRequest, "不能停用自己的账号。")
		return
	}
	status := store.UserStatusActive
	if r.PostFormValue("action") == "disable" {
		status = store.UserStatusDisabled
	}
	now := s.now()
	if err := s.st.SetStatus(r.Context(), user.ID, status, now); err != nil {
		s.log.Error("admin set status", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	if status == store.UserStatusDisabled {
		s.revokeEverything(r.Context(), user.ID, now)
	}
	s.audit(r, store.AuditEvent{Event: store.EventAdminUserStatus, Outcome: store.OutcomeSuccess,
		UserID: user.ID, Email: user.Email, Detail: "status=" + status})
	http.Redirect(w, r, "/admin/users/"+url.PathEscape(user.ID), http.StatusSeeOther)
}

func (s *Server) handleAdminUserDelete(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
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
	user, err := s.st.UserByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "用户不存在。")
		return
	}
	if user.ID == admin.User.ID {
		s.renderError(w, r, http.StatusBadRequest, "不能删除自己的账号。")
		return
	}
	if r.PostFormValue("confirm") != "yes" {
		s.renderError(w, r, http.StatusBadRequest, "请确认删除操作。")
		return
	}
	if err := s.st.DeleteUser(r.Context(), user.ID); err != nil {
		s.log.Error("admin delete user", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	s.audit(r, store.AuditEvent{Event: store.EventAdminUserDelete, Outcome: store.OutcomeSuccess,
		UserID: user.ID, Email: user.Email})
	http.Redirect(w, r, "/admin/users", http.StatusSeeOther)
}

func (s *Server) handleAdminUserReset(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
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
	user, err := s.st.UserByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "用户不存在。")
		return
	}
	raw, err := s.newEmailToken(r.Context(), user, store.EmailPurposeReset, s.cfg.ResetTokenTTL)
	if err != nil {
		s.log.Error("admin create reset token", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	s.revokeEverything(r.Context(), user.ID, s.now())
	s.audit(r, store.AuditEvent{Event: store.EventAdminUserReset, Outcome: store.OutcomeSuccess,
		UserID: user.ID, Email: user.Email, Detail: "admin=" + admin.User.Email})
	link := s.cfg.Issuer + "/reset-password?token=" + url.QueryEscape(raw)
	s.renderAdminUser(w, r, user, link)
}

func (s *Server) handleAdminClients(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	clients, err := s.st.ListClients(r.Context())
	if err != nil {
		s.log.Error("list clients", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	rows := make([]adminClientRow, 0, len(clients))
	for _, c := range clients {
		rows = append(rows, adminClientRow{
			ID: c.ClientID, Name: c.Name, Type: c.Type,
			Created: formatUnixLocal(c.CreatedAt), Disabled: !c.Enabled(),
			Redirects: len(c.RedirectURIs),
		})
	}
	d := s.baseData(r, "应用管理")
	d.Data = struct{ Clients []adminClientRow }{Clients: rows}
	s.render(w, r, http.StatusOK, "admin_clients", d)
}

func (s *Server) handleAdminClientNew(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	d := s.baseData(r, "注册应用")
	d.Data = adminClientDetail{Type: store.ClientTypeConfidential}
	s.render(w, r, http.StatusOK, "admin_client_new", d)
}

func (s *Server) handleAdminClientCreate(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderAdminClientNew(w, r, http.StatusBadRequest, msgInvalidInput)
		return
	}
	if !s.verifyCSRF(r) {
		s.renderAdminClientNew(w, r, http.StatusForbidden, msgCSRF)
		return
	}
	name := strings.TrimSpace(r.PostFormValue("name"))
	clientType := r.PostFormValue("type")
	redirects := splitLines(r.PostFormValue("redirect_uris"))
	postLogout := splitLines(r.PostFormValue("post_logout_redirect_uris"))
	scopes := parseScopes(r.PostFormValue("scopes"))

	if name == "" || len(name) > 60 {
		s.renderAdminClientNew(w, r, http.StatusBadRequest, "应用名称必填，且不超过 60 个字符。")
		return
	}
	if clientType != store.ClientTypePublic && clientType != store.ClientTypeConfidential {
		s.renderAdminClientNew(w, r, http.StatusBadRequest, "客户端类型无效。")
		return
	}
	if len(redirects) == 0 {
		s.renderAdminClientNew(w, r, http.StatusBadRequest, "至少需要注册一个回调地址。")
		return
	}
	if err := validateRedirectURIs(redirects); err != nil {
		s.renderAdminClientNew(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if err := validateRedirectURIs(postLogout); err != nil {
		s.renderAdminClientNew(w, r, http.StatusBadRequest, "登出回调地址无效："+err.Error())
		return
	}
	clientID, err := newOpaqueID()
	if err != nil {
		s.log.Error("generate client id", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	clientID = "rp_" + clientID
	secret := ""
	var secretHash []byte
	if clientType == store.ClientTypeConfidential {
		if secret, err = auth.NewToken(auth.TokenBytes); err != nil {
			s.log.Error("generate client secret", "error", err)
			s.renderError(w, r, http.StatusInternalServerError, msgInternal)
			return
		}
		sum := sha256.Sum256([]byte(secret))
		secretHash = sum[:]
	}
	client := store.Client{
		ClientID:               clientID,
		Name:                   name,
		Type:                   clientType,
		SecretHash:             secretHash,
		RedirectURIs:           redirects,
		PostLogoutRedirectURIs: postLogout,
		AllowedScopes:          scopes,
	}
	if err := s.st.CreateClient(r.Context(), client, s.now()); err != nil {
		s.log.Error("create client", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	s.audit(r, store.AuditEvent{Event: store.EventAdminClientNew, Outcome: store.OutcomeSuccess,
		UserID: admin.User.ID, Email: admin.User.Email, Detail: clientID})
	client.CreatedAt = s.now().Unix()
	s.renderAdminClient(w, r, client, secret)
}

func (s *Server) handleAdminClient(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	client, err := s.st.ClientByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "应用不存在。")
		return
	}
	s.renderAdminClient(w, r, client, "")
}

func (s *Server) renderAdminClient(w http.ResponseWriter, r *http.Request, client store.Client, newSecret string) {
	d := s.baseData(r, "应用详情")
	d.Data = adminClientDetail{
		ID:         client.ClientID,
		Name:       client.Name,
		Type:       client.Type,
		Created:    formatUnixLocal(client.CreatedAt),
		Disabled:   !client.Enabled(),
		Redirects:  client.RedirectURIs,
		LogoutURIs: client.PostLogoutRedirectURIs,
		Scopes:     client.AllowedScopes,
		SecretSet:  len(client.SecretHash) > 0,
		NewSecret:  newSecret,
		IsPublic:   client.IsPublic(),
	}
	s.render(w, r, http.StatusOK, "admin_client", d)
}

func (s *Server) renderAdminClientNew(w http.ResponseWriter, r *http.Request, status int, msg string) {
	d := s.baseData(r, "注册应用")
	d.Error = msg
	d.Data = adminClientDetail{Type: store.ClientTypeConfidential}
	s.render(w, r, status, "admin_client_new", d)
}

func (s *Server) handleAdminClientRotateSecret(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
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
	client, err := s.st.ClientByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "应用不存在。")
		return
	}
	if client.IsPublic() {
		s.renderError(w, r, http.StatusBadRequest, "公共客户端没有密钥。")
		return
	}
	secret, err := auth.NewToken(auth.TokenBytes)
	if err != nil {
		s.log.Error("generate client secret", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	sum := sha256.Sum256([]byte(secret))
	if err := s.st.UpdateClientSecret(r.Context(), client.ClientID, sum[:]); err != nil {
		s.log.Error("update client secret", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	client.SecretHash = sum[:]
	s.audit(r, store.AuditEvent{Event: store.EventAdminClientSecret, Outcome: store.OutcomeSuccess,
		UserID: admin.User.ID, Email: admin.User.Email, Detail: client.ClientID})
	s.renderAdminClient(w, r, client, secret)
}

func (s *Server) handleAdminClientStatus(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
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
	client, err := s.st.ClientByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "应用不存在。")
		return
	}
	disabled := r.PostFormValue("action") == "disable"
	if err := s.st.SetClientDisabled(r.Context(), client.ClientID, disabled, s.now()); err != nil {
		s.log.Error("set client status", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	s.audit(r, store.AuditEvent{Event: store.EventAdminClientStatus, Outcome: store.OutcomeSuccess,
		UserID: admin.User.ID, Email: admin.User.Email,
		Detail: fmt.Sprintf("%s disabled=%t", client.ClientID, disabled)})
	http.Redirect(w, r, "/admin/clients/"+url.PathEscape(client.ClientID), http.StatusSeeOther)
}

func (s *Server) handleAdminAudit(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	event := strings.TrimSpace(r.URL.Query().Get("event"))
	email := strings.TrimSpace(r.URL.Query().Get("email"))
	page := parsePositiveInt(r.URL.Query().Get("page"), 1, 1000)
	const perPage = 50
	records, total, err := s.st.ListAudit(r.Context(), store.AuditFilter{
		Event: event, Email: strings.ToLower(email), Limit: perPage, Offset: (page - 1) * perPage,
	})
	if err != nil {
		s.log.Error("list audit", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	rows := make([]auditRowView, 0, len(records))
	for _, rec := range records {
		rows = append(rows, auditRowView{
			At: formatUnixLocal(rec.At), Event: rec.Event, Outcome: rec.Outcome,
			Email: rec.Email, IP: rec.IP, Detail: truncate(rec.Detail, 160),
		})
	}
	d := s.baseData(r, "审计日志")
	d.Data = struct {
		Event   string
		Email   string
		Rows    []auditRowView
		Total   int
		Page    int
		HasNext bool
		HasPrev bool
	}{Event: event, Email: email, Rows: rows, Total: total, Page: page,
		HasNext: page*perPage < total, HasPrev: page > 1}
	s.render(w, r, http.StatusOK, "admin_audit", d)
}

func splitLines(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ','
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if trimmed := strings.TrimSpace(f); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func parseScopes(raw string) []string {
	scopes := splitLines(raw)
	if len(scopes) == 0 {
		return []string{scopeOpenID, scopeProfile, scopeEmail}
	}
	allowed := map[string]bool{
		scopeOpenID: true, scopeProfile: true, scopeEmail: true, scopeOffline: true,
	}
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if allowed[s] {
			out = append(out, s)
		}
	}
	if !contains(out, scopeOpenID) {
		out = append([]string{scopeOpenID}, out...)
	}
	return out
}

func validateRedirectURIs(uris []string) error {
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil || !u.IsAbs() || u.Host == "" {
			return errors.New("回调地址必须是绝对 URL：" + raw)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return errors.New("回调地址只支持 http/https：" + raw)
		}
		if u.Fragment != "" {
			return errors.New("回调地址不能包含片段：" + raw)
		}
		if strings.Contains(raw, "*") {
			return errors.New("回调地址不支持通配符：" + raw)
		}
	}
	return nil
}

func encodeBase64(raw []byte) string {
	return base64RawURL(raw)
}

func contains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}
