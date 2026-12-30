package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	sessionCookieName = "tg_session"
	sessionTTL        = 14 * 24 * time.Hour
	bcryptCost        = 10 // low CPU/RAM footprint for 1 GB RAM VPS
	patPrefix         = "tg_pat_"
)

var usernameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,31}$`)

type caller struct {
	IsAdmin    bool
	BreakGlass bool
	ViaCookie  bool
	User       *User
	Actor      string
}

func (c caller) canAccessApp(a App) bool {
	if c.IsAdmin {
		return true
	}
	return c.User != nil && a.OwnerUserID != "" && a.OwnerUserID == c.User.ID
}

type ipRateLimiter struct {
	mu      sync.Mutex
	max     int
	window  time.Duration
	buckets map[string][]time.Time
}

func newIPRateLimiter(max int, window time.Duration) *ipRateLimiter {
	return &ipRateLimiter{max: max, window: window, buckets: map[string][]time.Time{}}
}

func (rl *ipRateLimiter) allow(key string) bool {
	if rl == nil {
		return true
	}
	now := time.Now()
	cutoff := now.Add(-rl.window)
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if len(rl.buckets) > 1024 {
		for k, ts := range rl.buckets {
			if len(ts) == 0 || ts[len(ts)-1].Before(cutoff) {
				delete(rl.buckets, k)
			}
		}
	}
	var kept []time.Time
	for _, t := range rl.buckets[key] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= rl.max {
		rl.buckets[key] = kept
		return false
	}
	rl.buckets[key] = append(kept, now)
	return true
}

func isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

func isSafeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

func passesCSRFCheck(r *http.Request) bool {
	if isSafeMethod(r.Method) {
		return true
	}
	if r.Header.Get("X-Requested-With") == "tunnel-gate" {
		return true
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin != "" {
		oHost := strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(origin), "https://"), "http://")
		if normalizeHost(oHost) == normalizeHost(r.Host) {
			return true
		}
	}
	return false
}

func (s *Server) resolveCaller(r *http.Request) (caller, bool) {
	if tok := bearerToken(r); tok != "" {
		if s.adminToken != "" && secureEq(tok, s.adminToken) {
			return caller{IsAdmin: true, BreakGlass: true, Actor: "admin"}, true
		}
		if s.db != nil && strings.HasPrefix(tok, patPrefix) {
			sum := hashSecret(tok)
			var tokID, userID, tokName string
			err := s.db.QueryRow(`SELECT id, user_id, name FROM api_tokens WHERE token_hash = ?`, sum).Scan(&tokID, &userID, &tokName)
			if err != nil {
				return caller{}, false
			}
			u, uerr := s.getUserByID(userID)
			if uerr != nil || u.Disabled {
				return caller{}, false
			}
			_, _ = s.db.Exec(`UPDATE api_tokens SET last_used_at = ? WHERE id = ?`, time.Now().Unix(), tokID)
			return caller{
				IsAdmin: u.Role == "admin",
				User:    &u,
				Actor:   "token:" + u.Username + ":" + tokName,
			}, true
		}
		return caller{}, false
	}
	if s.db == nil {
		return caller{}, false
	}
	ck, err := r.Cookie(sessionCookieName)
	if err != nil || strings.TrimSpace(ck.Value) == "" {
		return caller{}, false
	}
	sum := hashSecret(strings.TrimSpace(ck.Value))
	var userID string
	var expiresAt int64
	if err := s.db.QueryRow(`SELECT user_id, expires_at FROM sessions WHERE token_hash = ?`, sum).Scan(&userID, &expiresAt); err != nil {
		return caller{}, false
	}
	if expiresAt < time.Now().Unix() {
		_, _ = s.db.Exec(`DELETE FROM sessions WHERE token_hash = ?`, sum)
		return caller{}, false
	}
	u, uerr := s.getUserByID(userID)
	if uerr != nil || u.Disabled {
		return caller{}, false
	}
	return caller{
		IsAdmin:   u.Role == "admin",
		ViaCookie: true,
		User:      &u,
		Actor:     "user:" + u.Username,
	}, true
}

func (s *Server) requireAuth(next func(http.ResponseWriter, *http.Request, caller)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, ok := s.resolveCaller(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		if c.ViaCookie && !passesCSRFCheck(r) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing CSRF header"})
			return
		}
		next(w, r, c)
	}
}

func (s *Server) requireAdminCaller(next func(http.ResponseWriter, *http.Request, caller)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, ok := s.resolveCaller(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		if !c.IsAdmin {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "admin role required"})
			return
		}
		if c.ViaCookie && !passesCSRFCheck(r) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing CSRF header"})
			return
		}
		next(w, r, c)
	}
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, userID string) error {
	raw, err := randomHex(32)
	if err != nil {
		return err
	}
	now := time.Now()
	exp := now.Add(sessionTTL).Unix()
	if _, err := s.db.Exec(`INSERT INTO sessions(token_hash, user_id, expires_at, created_at) VALUES(?, ?, ?, ?)`,
		hashSecret(raw), userID, exp, now.Unix()); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    raw,
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(sessionTTL.Seconds()),
	})
	return nil
}

func clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	count, _ := s.countUsers()
	settings := s.loadSettings()
	resp := map[string]any{
		"authenticated": false,
		"dbEnabled":     s.db != nil,
		"setupRequired": s.db != nil && count == 0,
		"allowSignup":   settings.AllowSignup,
		"defaultDomain": s.defaultDomain,
		"panelHost":     s.reservedHost,
		"version":       version,
	}
	if c, ok := s.resolveCaller(r); ok {
		resp["authenticated"] = true
		resp["isAdmin"] = c.IsAdmin
		resp["breakGlass"] = c.BreakGlass
		if c.User != nil {
			resp["user"] = c.User
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	if s.db == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"error": "database not configured"})
		return
	}
	if !s.authLimiter.allow(clientIP(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "too many requests; try again shortly"})
		return
	}
	var in struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	username := strings.ToLower(strings.TrimSpace(in.Username))
	if !usernameRe.MatchString(username) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "username must be 2-32 chars (a-z, 0-9, ., _, -)"})
		return
	}
	if len(in.Password) < 8 || len(in.Password) > 128 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "password must be 8-128 characters"})
		return
	}
	n, err := s.countUsers()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if n > 0 {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "setup is already completed"})
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(in.Password), bcryptCost)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	id, err := randomHex(8)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	u := User{
		ID:               id,
		Username:         username,
		Email:            strings.TrimSpace(in.Email),
		PasswordHash:     string(hash),
		Role:             "admin",
		MaxApps:          100,
		MaxPorts:         1000,
		MaxCustomDomains: 100,
	}
	if err := s.createUser(u); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	_ = s.adoptUnownedApps(u.ID)
	_ = s.setSessionCookie(w, r, u.ID)
	s.audit.record(AuditEvent{
		Action: "auth.setup",
		Actor:  "user:" + u.Username,
		Remote: clientIP(r),
		Detail: "first admin account created; existing unowned apps adopted",
	})
	writeJSON(w, http.StatusCreated, map[string]any{"user": u})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if s.db == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"error": "database not configured"})
		return
	}
	if !s.authLimiter.allow(clientIP(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "too many login attempts; try again shortly"})
		return
	}
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	u, err := s.getUserByLogin(in.Username)
	if err != nil || u.Disabled || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(in.Password)) != nil {
		s.audit.recordThrottled("login-fail:"+clientIP(r), 15*time.Second, AuditEvent{
			Action: "auth.login_fail",
			Actor:  "anonymous",
			Remote: clientIP(r),
			Detail: "login=" + strings.TrimSpace(in.Username),
		})
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid username or password"})
		return
	}
	if err := s.setSessionCookie(w, r, u.ID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.audit.record(AuditEvent{
		Action: "auth.login",
		Actor:  "user:" + u.Username,
		Remote: clientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if s.db != nil {
		if ck, err := r.Cookie(sessionCookieName); err == nil && ck.Value != "" {
			_, _ = s.db.Exec(`DELETE FROM sessions WHERE token_hash = ?`, hashSecret(ck.Value))
		}
	}
	clearSessionCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAuthSignup(w http.ResponseWriter, r *http.Request) {
	if s.db == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"error": "database not configured"})
		return
	}
	if !s.authLimiter.allow(clientIP(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "too many requests; try again shortly"})
		return
	}
	var in struct {
		Username   string `json:"username"`
		Email      string `json:"email"`
		Password   string `json:"password"`
		InviteCode string `json:"inviteCode"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	nUsers, _ := s.countUsers()
	if nUsers == 0 {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "no admin exists yet; use /api/auth/setup first"})
		return
	}
	settings := s.loadSettings()
	var consumedInviteID string
	userMaxApps := settings.DefaultMaxApps
	userMaxPorts := settings.DefaultMaxPorts
	code := strings.TrimSpace(in.InviteCode)
	if !settings.AllowSignup || code != "" {
		if code == "" {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "invite code required"})
			return
		}
		var invID string
		var maxUses, uses int
		var maxApps, maxPorts sql.NullInt64
		var exp int64
		err := s.db.QueryRow(`SELECT id, max_uses, uses, max_apps, max_ports, expires_at FROM invites WHERE code_hash = ?`, hashSecret(code)).
			Scan(&invID, &maxUses, &uses, &maxApps, &maxPorts, &exp)
		if err != nil {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "invalid invite code"})
			return
		}
		if (exp > 0 && exp < time.Now().Unix()) || (maxUses > 0 && uses >= maxUses) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "invite code expired or exhausted"})
			return
		}
		consumedInviteID = invID
		if maxApps.Valid && maxApps.Int64 >= -1 {
			userMaxApps = int(maxApps.Int64)
		}
		if maxPorts.Valid && maxPorts.Int64 >= 0 {
			userMaxPorts = int(maxPorts.Int64)
		}
	}
	username := strings.ToLower(strings.TrimSpace(in.Username))
	if !usernameRe.MatchString(username) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "username must be 2-32 chars (a-z, 0-9, ., _, -)"})
		return
	}
	if len(in.Password) < 8 || len(in.Password) > 128 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "password must be 8-128 characters"})
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(in.Password), bcryptCost)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	id, err := randomHex(8)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	u := User{
		ID:               id,
		Username:         username,
		Email:            strings.TrimSpace(in.Email),
		PasswordHash:     string(hash),
		Role:             "user",
		MaxApps:          userMaxApps,
		MaxPorts:         userMaxPorts,
		MaxCustomDomains: settings.DefaultMaxCustomDomains,
	}
	if err := s.createUser(u); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "username is already taken"})
		return
	}
	if consumedInviteID != "" {
		_, _ = s.db.Exec(`UPDATE invites SET uses = uses + 1 WHERE id = ?`, consumedInviteID)
	}
	_ = s.setSessionCookie(w, r, u.ID)
	s.audit.record(AuditEvent{
		Action: "auth.signup",
		Actor:  "user:" + u.Username,
		Remote: clientIP(r),
		Detail: fmt.Sprintf("invite=%t", consumedInviteID != ""),
	})
	writeJSON(w, http.StatusCreated, map[string]any{"user": u})
}

func (s *Server) handleListTokens(w http.ResponseWriter, _ *http.Request, c caller) {
	if s.db == nil || c.User == nil {
		writeJSON(w, http.StatusOK, map[string]any{"tokens": []APITokenView{}})
		return
	}
	rows, err := s.db.Query(`SELECT id, user_id, name, prefix, created_at, last_used_at FROM api_tokens WHERE user_id = ? ORDER BY created_at DESC`, c.User.ID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	defer rows.Close()
	out := make([]APITokenView, 0)
	for rows.Next() {
		var tk APITokenView
		if serr := rows.Scan(&tk.ID, &tk.UserID, &tk.Name, &tk.Prefix, &tk.CreatedAt, &tk.LastUsedAt); serr == nil {
			out = append(out, tk)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": out})
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request, c caller) {
	if s.db == nil || c.User == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "personal tokens require a user session"})
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 64 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "name must be 1-64 characters"})
		return
	}
	secretHex, err := randomHex(20)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	id, err := randomHex(8)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	raw := patPrefix + secretHex
	prefix := raw[:len(patPrefix)+8] + "..."
	now := time.Now().Unix()
	if _, err := s.db.Exec(`INSERT INTO api_tokens(id, user_id, name, token_hash, prefix, created_at, last_used_at) VALUES(?, ?, ?, ?, ?, ?, 0)`,
		id, c.User.ID, name, hashSecret(raw), prefix, now); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.audit.record(AuditEvent{Action: "token.create", Actor: c.Actor, Remote: clientIP(r), Detail: name})
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":  raw,
		"record": APITokenView{ID: id, UserID: c.User.ID, Name: name, Prefix: prefix, CreatedAt: now},
	})
}

func (s *Server) handleDeleteToken(w http.ResponseWriter, r *http.Request, c caller) {
	if s.db == nil || c.User == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "token not found"})
		return
	}
	id := r.PathValue("id")
	res, err := s.db.Exec(`DELETE FROM api_tokens WHERE id = ? AND user_id = ?`, id, c.User.ID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	aff, _ := res.RowsAffected()
	if aff == 0 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "token not found"})
		return
	}
	s.audit.record(AuditEvent{Action: "token.delete", Actor: c.Actor, Remote: clientIP(r), Detail: id})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAdminListUsers(w http.ResponseWriter, _ *http.Request, _ caller) {
	if s.db == nil {
		writeJSON(w, http.StatusOK, map[string]any{"users": []User{}})
		return
	}
	users, err := s.listUsers()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.mu.RLock()
	appCount := map[string]int{}
	portCount := map[string]int{}
	for _, a := range s.apps {
		if a.OwnerUserID != "" {
			appCount[a.OwnerUserID]++
			portCount[a.OwnerUserID] += countPorts(a.TCPPorts) + countPorts(a.UDPPorts)
		}
	}
	s.mu.RUnlock()
	type userWithUsage struct {
		User
		AppsUsed  int `json:"appsUsed"`
		PortsUsed int `json:"portsUsed"`
	}
	out := make([]userWithUsage, 0, len(users))
	for _, u := range users {
		out = append(out, userWithUsage{User: u, AppsUsed: appCount[u.ID], PortsUsed: portCount[u.ID]})
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out})
}

func (s *Server) handleAdminCreateUser(w http.ResponseWriter, r *http.Request, c caller) {
	var in struct {
		Username         string `json:"username"`
		Email            string `json:"email"`
		Password         string `json:"password"`
		Role             string `json:"role"`
		MaxApps          *int   `json:"maxApps"`
		MaxPorts         *int   `json:"maxPorts"`
		MaxCustomDomains *int   `json:"maxCustomDomains"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	username := strings.ToLower(strings.TrimSpace(in.Username))
	if !usernameRe.MatchString(username) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "username must be 2-32 chars (a-z, 0-9, ., _, -)"})
		return
	}
	if len(in.Password) < 8 || len(in.Password) > 128 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "password must be 8-128 characters"})
		return
	}
	role := strings.ToLower(strings.TrimSpace(in.Role))
	if role == "" {
		role = "user"
	}
	if role != "user" && role != "admin" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "role must be user or admin"})
		return
	}
	settings := s.loadSettings()
	maxApps := settings.DefaultMaxApps
	maxPorts := settings.DefaultMaxPorts
	maxCust := settings.DefaultMaxCustomDomains
	if in.MaxApps != nil && *in.MaxApps >= -1 {
		maxApps = *in.MaxApps
	}
	if in.MaxPorts != nil && *in.MaxPorts >= 0 {
		maxPorts = *in.MaxPorts
	}
	if in.MaxCustomDomains != nil && *in.MaxCustomDomains >= 0 {
		maxCust = *in.MaxCustomDomains
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(in.Password), bcryptCost)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	id, err := randomHex(8)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	u := User{
		ID:               id,
		Username:         username,
		Email:            strings.TrimSpace(in.Email),
		PasswordHash:     string(hash),
		Role:             role,
		MaxApps:          maxApps,
		MaxPorts:         maxPorts,
		MaxCustomDomains: maxCust,
	}
	if err := s.createUser(u); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "username already exists"})
		return
	}
	s.audit.record(AuditEvent{Action: "user.create", Actor: c.Actor, Remote: clientIP(r), Detail: username + " role=" + role})
	writeJSON(w, http.StatusCreated, map[string]any{"user": u})
}

func (s *Server) handleAdminUpdateUser(w http.ResponseWriter, r *http.Request, c caller) {
	id := r.PathValue("id")
	u, err := s.getUserByID(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "user not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	var in struct {
		Email            *string `json:"email"`
		Password         *string `json:"password"`
		Role             *string `json:"role"`
		MaxApps          *int    `json:"maxApps"`
		MaxPorts         *int    `json:"maxPorts"`
		MaxCustomDomains *int    `json:"maxCustomDomains"`
		Disabled         *bool   `json:"disabled"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if in.Email != nil {
		u.Email = strings.TrimSpace(*in.Email)
	}
	if in.Password != nil && *in.Password != "" {
		if len(*in.Password) < 8 || len(*in.Password) > 128 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "password must be 8-128 characters"})
			return
		}
		hash, herr := bcrypt.GenerateFromPassword([]byte(*in.Password), bcryptCost)
		if herr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": herr.Error()})
			return
		}
		u.PasswordHash = string(hash)
	}
	if in.Role != nil {
		role := strings.ToLower(strings.TrimSpace(*in.Role))
		if role != "user" && role != "admin" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "role must be user or admin"})
			return
		}
		if c.User != nil && c.User.ID == id && role != "admin" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "cannot demote your own account"})
			return
		}
		u.Role = role
	}
	if in.MaxApps != nil && *in.MaxApps >= -1 {
		u.MaxApps = *in.MaxApps
	}
	if in.MaxPorts != nil && *in.MaxPorts >= 0 {
		u.MaxPorts = *in.MaxPorts
	}
	if in.MaxCustomDomains != nil && *in.MaxCustomDomains >= 0 {
		u.MaxCustomDomains = *in.MaxCustomDomains
	}
	if in.Disabled != nil {
		if *in.Disabled && c.User != nil && c.User.ID == id {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "cannot suspend your own account"})
			return
		}
		u.Disabled = *in.Disabled
	}
	if u.Disabled || u.Role != "admin" {
		if orig, oerr := s.getUserByID(id); oerr == nil && orig.Role == "admin" && !orig.Disabled {
			var otherAdmins int
			_ = s.db.QueryRow(`SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled = 0 AND id <> ?`, id).Scan(&otherAdmins)
			if otherAdmins == 0 {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "cannot suspend or demote the last enabled admin"})
				return
			}
		}
	}
	if err := s.updateUser(u); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if u.Disabled {
		_, _ = s.db.Exec(`DELETE FROM sessions WHERE user_id = ?`, u.ID)
	}
	s.audit.record(AuditEvent{Action: "user.update", Actor: c.Actor, Remote: clientIP(r), Detail: fmt.Sprintf("%s role=%s disabled=%t", u.Username, u.Role, u.Disabled)})
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (s *Server) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request, c caller) {
	id := r.PathValue("id")
	if c.User != nil && c.User.ID == id {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "cannot delete your own account"})
		return
	}
	u, err := s.getUserByID(id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "user not found"})
		return
	}
	// Release all apps owned by this user.
	s.mu.Lock()
	var dropSessions []*activeSession
	for aid, a := range s.apps {
		if a.OwnerUserID == id {
			delete(s.apps, aid)
			if as := s.sessions[aid]; as != nil {
				dropSessions = append(dropSessions, as)
			}
			_ = s.removeAppLocked(aid)
		}
	}
	s.mu.Unlock()
	for _, as := range dropSessions {
		s.dropSession(as)
	}
	if err := s.deleteUser(id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.audit.record(AuditEvent{Action: "user.delete", Actor: c.Actor, Remote: clientIP(r), Detail: u.Username})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAdminListInvites(w http.ResponseWriter, r *http.Request, _ caller) {
	emptyCounts := map[string]int{"all": 0, "active": 0, "used": 0, "expired": 0}
	if s.db == nil {
		writeJSON(w, http.StatusOK, map[string]any{"invites": []InviteView{}, "total": 0, "limit": 50, "offset": 0, "counts": emptyCounts})
		return
	}
	now := time.Now().Unix()
	qr := r.URL.Query()
	search := strings.ToLower(strings.TrimSpace(qr.Get("q")))
	status := strings.ToLower(strings.TrimSpace(qr.Get("status")))
	limit := 50
	if raw := qr.Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > 500 {
		limit = 500
	}
	offset := 0
	if raw := qr.Get("offset"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
			offset = n
		}
	}

	var cAll, cActive, cUsed, cExpired int
	if err := s.db.QueryRow(`SELECT
		COUNT(*),
		COALESCE(SUM(CASE WHEN (expires_at = 0 OR expires_at >= ?) AND (max_uses = 0 OR uses < max_uses) THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN (expires_at = 0 OR expires_at >= ?) AND max_uses > 0 AND uses >= max_uses THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN expires_at > 0 AND expires_at < ? THEN 1 ELSE 0 END), 0)
		FROM invites`, now, now, now).Scan(&cAll, &cActive, &cUsed, &cExpired); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	var conds []string
	var args []any
	if search != "" {
		like := "%" + search + "%"
		conds = append(conds, `(lower(label) LIKE ? OR lower(id) LIKE ? OR lower(created_by) LIKE ?)`)
		args = append(args, like, like, like)
	}
	switch status {
	case "active":
		conds = append(conds, `(expires_at = 0 OR expires_at >= ?) AND (max_uses = 0 OR uses < max_uses)`)
		args = append(args, now)
	case "used":
		conds = append(conds, `(expires_at = 0 OR expires_at >= ?) AND max_uses > 0 AND uses >= max_uses`)
		args = append(args, now)
	case "expired":
		conds = append(conds, `expires_at > 0 AND expires_at < ?`)
		args = append(args, now)
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM invites`+where, args...).Scan(&total); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	listArgs := append(append([]any{}, args...), limit, offset)
	rows, err := s.db.Query(`SELECT id, label, max_uses, uses, max_apps, max_ports, expires_at, created_by, created_at FROM invites`+where+` ORDER BY created_at DESC LIMIT ? OFFSET ?`, listArgs...)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	defer rows.Close()
	out := make([]InviteView, 0)
	for rows.Next() {
		var inv InviteView
		var maxApps, maxPorts sql.NullInt64
		if serr := rows.Scan(&inv.ID, &inv.Label, &inv.MaxUses, &inv.Uses, &maxApps, &maxPorts, &inv.ExpiresAt, &inv.CreatedBy, &inv.CreatedAt); serr == nil {
			if maxApps.Valid {
				v := int(maxApps.Int64)
				inv.MaxApps = &v
			}
			if maxPorts.Valid {
				v := int(maxPorts.Int64)
				inv.MaxPorts = &v
			}
			out = append(out, inv)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"invites": out,
		"total":   total,
		"limit":   limit,
		"offset":  offset,
		"counts": map[string]int{
			"all":     cAll,
			"active":  cActive,
			"used":    cUsed,
			"expired": cExpired,
		},
	})
}

func (s *Server) handleAdminPurgeInvites(w http.ResponseWriter, r *http.Request, c caller) {
	if s.db == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": 0})
		return
	}
	if r.URL.Query().Get("stale") != "true" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "pass ?stale=true to delete used-up and expired invites"})
		return
	}
	now := time.Now().Unix()
	res, err := s.db.Exec(`DELETE FROM invites WHERE (expires_at > 0 AND expires_at < ?) OR (max_uses > 0 AND uses >= max_uses)`, now)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	deleted, _ := res.RowsAffected()
	s.audit.record(AuditEvent{Action: "invite.purge", Actor: c.Actor, Remote: clientIP(r), Detail: fmt.Sprintf("stale deleted=%d", deleted)})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": deleted})
}

func (s *Server) handleAdminCreateInvite(w http.ResponseWriter, r *http.Request, c caller) {
	var in struct {
		Label       string `json:"label"`
		MaxUses     int    `json:"maxUses"`
		MaxApps     *int   `json:"maxApps"`
		MaxPorts    *int   `json:"maxPorts"`
		ExpiresDays int    `json:"expiresDays"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&in); err != nil && !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	maxUses := in.MaxUses
	if maxUses <= 0 {
		maxUses = 1
	}
	if maxUses > 1000 {
		maxUses = 1000
	}
	var maxAppsVal, maxPortsVal any
	var maxAppsPtr, maxPortsPtr *int
	if in.MaxApps != nil {
		if *in.MaxApps < -1 || *in.MaxApps > 1000 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "maxApps must be -1 (unlimited) or between 0 and 1000"})
			return
		}
		v := *in.MaxApps
		maxAppsVal = v
		maxAppsPtr = &v
	}
	if in.MaxPorts != nil {
		if *in.MaxPorts < 0 || *in.MaxPorts > 10000 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "maxPorts must be between 0 and 10000"})
			return
		}
		v := *in.MaxPorts
		maxPortsVal = v
		maxPortsPtr = &v
	}
	var expiresAt int64
	if in.ExpiresDays > 0 {
		expiresAt = time.Now().Add(time.Duration(in.ExpiresDays) * 24 * time.Hour).Unix()
	}
	id, err := randomHex(8)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	codeRaw, err := randomHex(10)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	code := "tg_inv_" + codeRaw
	now := time.Now().Unix()
	label := strings.TrimSpace(in.Label)
	if _, err := s.db.Exec(`INSERT INTO invites(id, code_hash, label, max_uses, uses, max_apps, max_ports, expires_at, created_by, created_at) VALUES(?, ?, ?, ?, 0, ?, ?, ?, ?, ?)`,
		id, hashSecret(code), label, maxUses, maxAppsVal, maxPortsVal, expiresAt, c.Actor, now); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	detail := fmt.Sprintf("label=%s maxUses=%d", label, maxUses)
	if maxAppsPtr != nil {
		detail += fmt.Sprintf(" maxApps=%d", *maxAppsPtr)
	}
	if maxPortsPtr != nil {
		detail += fmt.Sprintf(" maxPorts=%d", *maxPortsPtr)
	}
	s.audit.record(AuditEvent{Action: "invite.create", Actor: c.Actor, Remote: clientIP(r), Detail: detail})
	writeJSON(w, http.StatusCreated, map[string]any{
		"code":   code,
		"invite": InviteView{ID: id, Label: label, MaxUses: maxUses, Uses: 0, MaxApps: maxAppsPtr, MaxPorts: maxPortsPtr, ExpiresAt: expiresAt, CreatedBy: c.Actor, CreatedAt: now},
	})
}

func (s *Server) handleAdminDeleteInvite(w http.ResponseWriter, r *http.Request, c caller) {
	id := r.PathValue("id")
	if _, err := s.db.Exec(`DELETE FROM invites WHERE id = ?`, id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.audit.record(AuditEvent{Action: "invite.delete", Actor: c.Actor, Remote: clientIP(r), Detail: id})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAdminGetSettings(w http.ResponseWriter, _ *http.Request, _ caller) {
	writeJSON(w, http.StatusOK, map[string]any{"settings": s.loadSettings()})
}

func (s *Server) handleAdminUpdateSettings(w http.ResponseWriter, r *http.Request, c caller) {
	var in struct {
		AllowSignup             *bool `json:"allowSignup"`
		DefaultMaxApps          *int  `json:"defaultMaxApps"`
		DefaultMaxPorts         *int  `json:"defaultMaxPorts"`
		DefaultMaxCustomDomains *int  `json:"defaultMaxCustomDomains"`
		AllowAnonShare          *bool `json:"allowAnonShare"`
		AnonMaxGlobal           *int  `json:"anonMaxGlobal"`
		AnonMaxTTLMinutes       *int  `json:"anonMaxTtlMinutes"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if in.AllowSignup != nil {
		_ = s.setSetting("allow_signup", strconv.FormatBool(*in.AllowSignup))
	}
	if in.DefaultMaxApps != nil && *in.DefaultMaxApps >= -1 {
		_ = s.setSetting("default_max_apps", strconv.Itoa(*in.DefaultMaxApps))
	}
	if in.DefaultMaxPorts != nil && *in.DefaultMaxPorts >= 0 {
		_ = s.setSetting("default_max_ports", strconv.Itoa(*in.DefaultMaxPorts))
	}
	if in.DefaultMaxCustomDomains != nil && *in.DefaultMaxCustomDomains >= 0 {
		_ = s.setSetting("default_max_custom_domains", strconv.Itoa(*in.DefaultMaxCustomDomains))
	}
	if in.AllowAnonShare != nil {
		_ = s.setSetting("allow_anon_share", strconv.FormatBool(*in.AllowAnonShare))
	}
	if in.AnonMaxGlobal != nil && *in.AnonMaxGlobal >= 1 && *in.AnonMaxGlobal <= 200 {
		_ = s.setSetting("anon_max_global", strconv.Itoa(*in.AnonMaxGlobal))
	}
	if in.AnonMaxTTLMinutes != nil && *in.AnonMaxTTLMinutes >= 5 && *in.AnonMaxTTLMinutes <= 1440 {
		_ = s.setSetting("anon_max_ttl_minutes", strconv.Itoa(*in.AnonMaxTTLMinutes))
	}
	st := s.loadSettings()
	s.audit.record(AuditEvent{Action: "settings.update", Actor: c.Actor, Remote: clientIP(r), Detail: fmt.Sprintf("allowSignup=%t allowAnonShare=%t maxApps=%d maxPorts=%d maxCustom=%d anonGlobal=%d anonTTL=%dm", st.AllowSignup, st.AllowAnonShare, st.DefaultMaxApps, st.DefaultMaxPorts, st.DefaultMaxCustomDomains, st.AnonMaxGlobal, st.AnonMaxTTLMinutes)})
	writeJSON(w, http.StatusOK, map[string]any{"settings": st})
}

func (s *Server) countUserResourcesLocked(userID, excludeAppID string) (apps, ports, customDomains int) {
	for id, a := range s.apps {
		if a.OwnerUserID != userID {
			continue
		}
		if id != excludeAppID {
			apps++
			ports += countPorts(a.TCPPorts) + countPorts(a.UDPPorts)
			customDomains += s.countCustomDomains(a.Name, a.Domains)
		}
	}
	return apps, ports, customDomains
}

func (s *Server) countCustomDomains(appName string, domains []string) int {
	autoHost := ""
	if s.defaultDomain != "" && appName != "" {
		autoHost = normalizeHost(appName + "." + s.defaultDomain)
	}
	n := 0
	for _, d := range domains {
		if autoHost != "" && normalizeHost(d) == autoHost {
			continue
		}
		n++
	}
	return n
}

func (s *Server) handleOverview(w http.ResponseWriter, _ *http.Request, c caller) {
	now := time.Now().Unix()
	s.mu.RLock()
	var (
		appsTotal, appsOnline, portsUsed, customDomainsUsed int
		httpReqs, tcpConns, udpPkts, bytesIn, bytesOut      int64
		sessList                                            []sessionView
	)
	for _, a := range s.apps {
		if !c.canAccessApp(a) {
			continue
		}
		appsTotal++
		portsUsed += countPorts(a.TCPPorts) + countPorts(a.UDPPorts)
		customDomainsUsed += s.countCustomDomains(a.Name, a.Domains)
		if as := s.sessions[a.ID]; as != nil {
			appsOnline++
			v := as.view(now)
			httpReqs += v.HTTPRequests
			tcpConns += v.TCPConns
			udpPkts += v.UDPPackets
			bytesIn += v.BytesIn
			bytesOut += v.BytesOut
			sessList = append(sessList, v)
		}
	}
	s.mu.RUnlock()
	sort.Slice(sessList, func(i, j int) bool { return sessList[i].AppName < sessList[j].AppName })
	resp := map[string]any{
		"version":           version,
		"panelHost":         s.reservedHost,
		"defaultDomain":     s.defaultDomain,
		"connectUrl":        "wss://" + s.reservedHost + "/connect",
		"appsTotal":         appsTotal,
		"appsOnline":        appsOnline,
		"portsUsed":         portsUsed,
		"customDomainsUsed": customDomainsUsed,
		"httpRequests":      httpReqs,
		"tcpConns":          tcpConns,
		"udpPackets":        udpPkts,
		"bytesIn":           bytesIn,
		"bytesOut":          bytesOut,
		"sessions":          sessList,
	}
	if c.User != nil {
		resp["quotas"] = map[string]int{
			"maxApps":          c.User.MaxApps,
			"maxPorts":         c.User.MaxPorts,
			"maxCustomDomains": c.User.MaxCustomDomains,
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAppEvents(w http.ResponseWriter, r *http.Request, c caller) {
	id := r.PathValue("id")
	s.mu.RLock()
	a, ok := s.apps[id]
	s.mu.RUnlock()
	if !ok || !c.canAccessApp(a) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "app not found"})
		return
	}
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			limit = n
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": s.audit.query(id, strings.TrimSpace(r.URL.Query().Get("action")), limit)})
}

func (s *Server) handleAppAllocatePort(w http.ResponseWriter, r *http.Request, c caller) {
	id := r.PathValue("id")
	var in struct {
		Protocol string `json:"protocol"`
		Port     int    `json:"port"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	proto := strings.ToLower(strings.TrimSpace(in.Protocol))
	if proto == "" {
		proto = "tcp"
	}
	if proto != "tcp" && proto != "udp" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "protocol must be tcp or udp"})
		return
	}
	if in.Port < 0 || in.Port > 65535 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid port"})
		return
	}
	if in.Port > 0 && !c.IsAdmin {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "requesting a specific port is admin-only"})
		return
	}

	s.mu.Lock()
	cur, ok := s.apps[id]
	if !ok || !c.canAccessApp(cur) {
		s.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "app not found"})
		return
	}
	if !c.IsAdmin && c.User != nil {
		_, otherPorts, _ := s.countUserResourcesLocked(c.User.ID, cur.ID)
		curPorts := countPorts(cur.TCPPorts) + countPorts(cur.UDPPorts)
		if otherPorts+curPorts+1 > c.User.MaxPorts {
			s.mu.Unlock()
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error": fmt.Sprintf("port quota reached (%d/%d total ports)", otherPorts+curPorts, c.User.MaxPorts),
			})
			return
		}
	}
	var port int
	var err error
	if in.Port > 0 {
		port = in.Port
		if portListAllows(s.usedPortsLocked(proto), port) {
			s.mu.Unlock()
			writeJSON(w, http.StatusConflict, map[string]any{"error": fmt.Sprintf("%s port %d is already in use", proto, port)})
			return
		}
	} else {
		pool := s.poolForProto(proto)
		if len(pool) == 0 {
			s.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("no firewall %s port pool configured", strings.ToUpper(proto))})
			return
		}
		port, err = allocateRandomFreePort(pool, s.usedPortsLocked(proto), true)
		if err != nil {
			s.mu.Unlock()
			writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
			return
		}
	}
	if proto == "udp" {
		cur.UDPPorts = mergeRanges(append(cur.UDPPorts, PortRange{Start: port, End: port}))
	} else {
		cur.TCPPorts = mergeRanges(append(cur.TCPPorts, PortRange{Start: port, End: port}))
	}
	cur.UpdatedAt = time.Now().Unix()
	s.apps[cur.ID] = cur
	saveErr := s.saveAppLocked(cur)
	v := s.appViewLocked(cur)
	s.mu.Unlock()
	if saveErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": saveErr.Error()})
		return
	}
	s.audit.record(AuditEvent{
		Action:  "port.allocate",
		Actor:   c.Actor,
		AppID:   cur.ID,
		AppName: cur.Name,
		Remote:  clientIP(r),
		Detail:  fmt.Sprintf("%s:%d specific=%t", proto, port, in.Port > 0),
	})
	resp := map[string]any{"protocol": proto, "port": port, "app": v}
	if warnings := s.firewallWarnings(cur.TCPPorts, cur.UDPPorts); len(warnings) > 0 {
		resp["warnings"] = warnings
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleAppReleasePort(w http.ResponseWriter, r *http.Request, c caller) {
	id := r.PathValue("id")
	proto := strings.ToLower(strings.TrimSpace(r.PathValue("proto")))
	if proto != "tcp" && proto != "udp" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "protocol must be tcp or udp"})
		return
	}
	port, err := strconv.Atoi(r.PathValue("port"))
	if err != nil || port < 1 || port > 65535 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid port"})
		return
	}
	s.mu.Lock()
	cur, ok := s.apps[id]
	if !ok || !c.canAccessApp(cur) {
		s.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "app not found"})
		return
	}
	var removed bool
	if proto == "udp" {
		cur.UDPPorts, removed = removePortFromRanges(cur.UDPPorts, port)
	} else {
		cur.TCPPorts, removed = removePortFromRanges(cur.TCPPorts, port)
	}
	if !removed {
		s.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"error": fmt.Sprintf("%s port %d is not assigned to this app", proto, port)})
		return
	}
	cur.UpdatedAt = time.Now().Unix()
	s.apps[cur.ID] = cur
	saveErr := s.saveAppLocked(cur)
	v := s.appViewLocked(cur)
	s.mu.Unlock()
	if saveErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": saveErr.Error()})
		return
	}
	s.audit.record(AuditEvent{
		Action:  "port.release",
		Actor:   c.Actor,
		AppID:   cur.ID,
		AppName: cur.Name,
		Remote:  clientIP(r),
		Detail:  fmt.Sprintf("%s:%d", proto, port),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "app": v})
}
