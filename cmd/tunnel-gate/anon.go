package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	defaultAnonMaxGlobal  = 20
	defaultAnonMaxTTLMin  = 120 // 2 hours
	anonRateLimitMax      = 6
	anonRateLimitWindow   = 10 * time.Minute
	anonGraceCleanupDelay = 15 * time.Second
)

// handlePublicShare implements unauthenticated, Cloudflare-style quick HTTPS
// tunnels (HTTP/HTTPS only, auto-assigned quick-<hex>.<defaultDomain>, 1 active
// per IP, global cap, rate-limited, ephemeral, max lifetime enforced).
func (s *Server) handlePublicShare(w http.ResponseWriter, r *http.Request) {
	st := s.loadSettings()
	if !st.AllowAnonShare {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "anonymous quick tunnels are disabled on this gateway"})
		return
	}
	if s.defaultDomain == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "gateway has no defaultDomain configured for quick tunnels"})
		return
	}
	ip := clientIP(r)
	if !s.anonLimiter.allow(ip) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "too many quick tunnel requests; please try again in a few minutes"})
		return
	}

	var in struct {
		Access *AccessInput `json:"access"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&in); err != nil && !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
	}
	accessCfg, err := applyAccessInput(AccessConfig{}, in.Access)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}

	suf, err := randomHex(4)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	id, err := randomHex(8)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	secret, err := randomHex(24)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	name := "quick-" + suf
	domain := name + "." + s.defaultDomain
	maxGlobal := st.AnonMaxGlobal
	if maxGlobal <= 0 {
		maxGlobal = defaultAnonMaxGlobal
	}
	maxTTLMin := st.AnonMaxTTLMinutes
	if maxTTLMin <= 0 {
		maxTTLMin = defaultAnonMaxTTLMin
	}

	s.mu.Lock()
	var staleIDs []string
	activeAnon := 0
	for aid, existing := range s.apps {
		if existing.AnonIP == "" {
			continue
		}
		_, online := s.sessions[aid]
		if existing.AnonIP == ip {
			if online {
				s.mu.Unlock()
				writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "you already have an active anonymous tunnel (limit: 1 per IP); stop it or sign in for more"})
				return
			}
			// Reclaim a previously disconnected anonymous tunnel from the same IP immediately.
			staleIDs = append(staleIDs, aid)
			continue
		}
		activeAnon++
	}
	if activeAnon >= maxGlobal {
		s.mu.Unlock()
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "anonymous quick tunnel capacity reached; please try again later or sign in"})
		return
	}
	for _, sid := range staleIDs {
		delete(s.apps, sid)
		_ = s.removeAppLocked(sid)
	}
	ts := time.Now().Unix()
	app := App{
		ID:               id,
		Name:             name,
		SecretHash:       hashSecret(secret),
		Domains:          []string{domain},
		Access:           accessCfg,
		Ephemeral:        true,
		AnonIP:           ip,
		AllowSelfDomains: false,
		AllowSelfPorts:   false,
		CreatedAt:        ts,
		UpdatedAt:        ts,
	}
	s.apps[app.ID] = app
	saveErr := s.saveAppLocked(app)
	v := s.appViewLocked(app)
	s.mu.Unlock()
	if saveErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": saveErr.Error()})
		return
	}
	s.audit.record(AuditEvent{
		Action:  "anon.create",
		Actor:   "anonymous",
		AppID:   app.ID,
		AppName: app.Name,
		Remote:  ip,
		Detail:  fmt.Sprintf("domain=%s maxTtlMin=%d", domain, maxTTLMin),
	})
	s.log.Info("anonymous quick tunnel created", "id", app.ID, "domain", domain, "ip", ip)
	writeJSON(w, http.StatusCreated, map[string]any{
		"app":           v,
		"secret":        secret,
		"clientConfig":  s.renderClientConfig(app, secret),
		"maxTtlMinutes": maxTTLMin,
	})
}

func (s *Server) expireAnonTunnel(id, name string) {
	s.mu.Lock()
	cur, ok := s.apps[id]
	if !ok || cur.AnonIP == "" {
		s.mu.Unlock()
		return
	}
	drop := s.sessions[id]
	delete(s.apps, id)
	_ = s.removeAppLocked(id)
	s.mu.Unlock()
	if drop != nil {
		s.dropSession(drop)
	}
	s.audit.record(AuditEvent{
		Action:  "anon.expire",
		Actor:   "system",
		AppID:   id,
		AppName: name,
		Detail:  "max anonymous tunnel lifetime reached",
	})
	s.log.Info("anonymous quick tunnel expired", "id", id, "name", name)
}
