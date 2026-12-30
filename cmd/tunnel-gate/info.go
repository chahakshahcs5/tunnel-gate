package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

type sessionView struct {
	AppID        string   `json:"appId"`
	AppName      string   `json:"appName"`
	RemoteAddr   string   `json:"remoteAddr,omitempty"`
	ConnectedAt  int64    `json:"connectedAt"`
	UptimeSec    int64    `json:"uptimeSec"`
	Domains      []string `json:"domains,omitempty"`
	TCPPorts     []int    `json:"tcpPorts,omitempty"`
	UDPPorts     []int    `json:"udpPorts,omitempty"`
	TLSRoutes    []string `json:"tlsRoutes,omitempty"`
	HTTPRequests int64    `json:"httpRequests"`
	TCPConns     int64    `json:"tcpConns"`
	TLSConns     int64    `json:"tlsConns,omitempty"`
	UDPPackets   int64    `json:"udpPackets"`
	BytesIn      int64    `json:"bytesIn"`
	BytesOut     int64    `json:"bytesOut"`
	LastError    string   `json:"lastError,omitempty"`
	LastErrorAt  int64    `json:"lastErrorAt,omitempty"`
}

func (as *activeSession) view(now int64) sessionView {
	as.errMu.Lock()
	lastErr, lastErrAt := as.lastError, as.lastErrorAt
	as.errMu.Unlock()
	up := now - as.connectedAt
	if up < 0 {
		up = 0
	}
	var tlsLabels []string
	for _, rt := range as.tlsRoutes {
		tlsLabels = append(tlsLabels, fmt.Sprintf("%s (%s/%s)", strings.Join(rt.Domains, ","), rt.ALPN, rt.Mode))
	}
	return sessionView{
		AppID:        as.appID,
		AppName:      as.appName,
		RemoteAddr:   as.remoteAddr,
		ConnectedAt:  as.connectedAt,
		UptimeSec:    up,
		Domains:      append([]string(nil), as.domains...),
		TCPPorts:     append([]int(nil), as.tcpPorts...),
		UDPPorts:     append([]int(nil), as.udpPorts...),
		TLSRoutes:    tlsLabels,
		HTTPRequests: as.httpReqs.Load(),
		TCPConns:     as.tcpConns.Load(),
		TLSConns:     as.tlsConns.Load(),
		UDPPackets:   as.udpPkts.Load(),
		BytesIn:      as.bytesIn.Load(),
		BytesOut:     as.bytesOut.Load(),
		LastError:    lastErr,
		LastErrorAt:  lastErrAt,
	}
}

func (as *activeSession) recordError(msg string) {
	if as == nil {
		return
	}
	if len(msg) > 240 {
		msg = msg[:240]
	}
	as.errMu.Lock()
	as.lastError = msg
	as.lastErrorAt = time.Now().Unix()
	as.errMu.Unlock()
}

func (s *Server) requireApp(next func(http.ResponseWriter, *http.Request, App)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		appID := strings.TrimSpace(r.Header.Get("X-Tunnel-App"))
		secret := bearerToken(r)
		app, err := s.authApp(appID, secret)
		if err != nil {
			s.audit.recordThrottled("auth:"+clientIP(r)+":"+appID, 15*time.Second, AuditEvent{
				Action: "auth.fail",
				Actor:  "client",
				AppID:  appID,
				Remote: clientIP(r),
				Detail: err.Error(),
			})
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		next(w, r, app)
	}
}

func (s *Server) handleInfo(w http.ResponseWriter, _ *http.Request) {
	now := time.Now().Unix()
	type usedEntry struct {
		AppID   string `json:"appId"`
		AppName string `json:"appName"`
		Start   int    `json:"start"`
		End     int    `json:"end"`
	}
	type domainEntry struct {
		Domain string `json:"domain"`
		AppID  string `json:"appId"`
		Name   string `json:"appName"`
		Online bool   `json:"online"`
	}

	s.mu.RLock()
	var usedTCP, usedUDP []PortRange
	var usedTCPDetail, usedUDPDetail []usedEntry
	var domains []domainEntry
	var warnings []string
	for _, a := range s.apps {
		_, online := s.sessions[a.ID]
		for _, r := range a.TCPPorts {
			usedTCP = append(usedTCP, r)
			usedTCPDetail = append(usedTCPDetail, usedEntry{AppID: a.ID, AppName: a.Name, Start: r.Start, End: r.End})
		}
		for _, r := range a.UDPPorts {
			usedUDP = append(usedUDP, r)
			usedUDPDetail = append(usedUDPDetail, usedEntry{AppID: a.ID, AppName: a.Name, Start: r.Start, End: r.End})
		}
		for _, d := range a.Domains {
			domains = append(domains, domainEntry{Domain: d, AppID: a.ID, Name: a.Name, Online: online})
		}
		for _, warn := range s.firewallWarnings(a.TCPPorts, a.UDPPorts) {
			warnings = append(warnings, a.Name+": "+warn)
		}
	}
	nApps := len(s.apps)
	nOnline := len(s.sessions)
	s.mu.RUnlock()

	sort.Slice(usedTCPDetail, func(i, j int) bool { return usedTCPDetail[i].Start < usedTCPDetail[j].Start })
	sort.Slice(usedUDPDetail, func(i, j int) bool { return usedUDPDetail[i].Start < usedUDPDetail[j].Start })
	sort.Slice(domains, func(i, j int) bool { return domains[i].Domain < domains[j].Domain })

	freeTCP := subtractRanges(s.fwTCP, usedTCP)
	freeUDP := subtractRanges(s.fwUDP, usedUDP)

	writeJSON(w, http.StatusOK, map[string]any{
		"version":          version,
		"panelHost":        s.reservedHost,
		"defaultDomain":    s.defaultDomain,
		"connectUrl":       "wss://" + s.reservedHost + "/connect",
		"uptimeSec":        max(0, now-s.startedAt),
		"appsTotal":        nApps,
		"sessionsOnline":   nOnline,
		"firewallTcpPorts": formatPortRanges(s.fwTCP),
		"firewallUdpPorts": formatPortRanges(s.fwUDP),
		"usedTcpPorts":     usedTCPDetail,
		"usedUdpPorts":     usedUDPDetail,
		"freeTcpPorts":     formatPortRanges(freeTCP),
		"freeUdpPorts":     formatPortRanges(freeUDP),
		"suggestedTcpPort": firstNonReservedPort(freeTCP),
		"suggestedUdpPort": firstNonReservedPort(freeUDP),
		"domains":          domains,
		"warnings":         warnings,
	})
}

func (s *Server) handleListSessions(w http.ResponseWriter, _ *http.Request) {
	now := time.Now().Unix()
	s.mu.RLock()
	out := make([]sessionView, 0, len(s.sessions))
	for _, as := range s.sessions {
		out = append(out, as.view(now))
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].AppName < out[j].AppName })
	writeJSON(w, http.StatusOK, map[string]any{"sessions": out})
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 100
	if raw := q.Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			limit = n
		}
	}
	offset := 0
	if raw := q.Get("offset"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
			offset = n
		}
	}
	res := s.audit.queryFiltered(auditFilter{
		App:    q.Get("app"),
		Action: q.Get("action"),
		Actor:  q.Get("actor"),
		Query:  q.Get("q"),
		Sort:   q.Get("sort"),
		Limit:  limit,
		Offset: offset,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"events":  res.Events,
		"total":   res.Total,
		"actions": res.Actions,
		"limit":   limit,
		"offset":  offset,
	})
}

func (s *Server) handleMe(w http.ResponseWriter, _ *http.Request, app App) {
	now := time.Now().Unix()
	s.mu.RLock()
	cur := s.apps[app.ID]
	as := s.sessions[app.ID]
	var usedTCP, usedUDP []PortRange
	if cur.AllowSelfPorts {
		for _, a := range s.apps {
			usedTCP = append(usedTCP, a.TCPPorts...)
			usedUDP = append(usedUDP, a.UDPPorts...)
		}
	}
	s.mu.RUnlock()
	cur.SecretHash = ""
	var sv *sessionView
	if as != nil {
		v := as.view(now)
		sv = &v
	}
	resp := map[string]any{
		"app":              cur,
		"online":           as != nil,
		"session":          sv,
		"panelHost":        s.reservedHost,
		"defaultDomain":    s.defaultDomain,
		"connectUrl":       "wss://" + s.reservedHost + "/connect",
		"firewallTcpPorts": formatPortRanges(s.fwTCP),
		"firewallUdpPorts": formatPortRanges(s.fwUDP),
		"warnings":         s.firewallWarnings(cur.TCPPorts, cur.UDPPorts),
	}
	if cur.AllowSelfPorts {
		freeTCP := subtractRanges(s.fwTCP, usedTCP)
		freeUDP := subtractRanges(s.fwUDP, usedUDP)
		resp["maxSelfPorts"] = effectiveMaxSelfPorts(cur)
		resp["freeTcpPorts"] = formatPortRanges(freeTCP)
		resp["freeUdpPorts"] = formatPortRanges(freeUDP)
		resp["suggestedTcpPort"] = firstNonReservedPort(freeTCP)
		resp["suggestedUdpPort"] = firstNonReservedPort(freeUDP)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleMeConfig(w http.ResponseWriter, _ *http.Request, app App) {
	writeJSON(w, http.StatusOK, s.renderClientConfig(app, "<YOUR_SECRET>"))
}

func (s *Server) handleMeEvents(w http.ResponseWriter, r *http.Request, app App) {
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			limit = n
		}
	}
	events := s.audit.query(app.ID, strings.TrimSpace(r.URL.Query().Get("action")), limit)
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *Server) handleMePatch(w http.ResponseWriter, r *http.Request, app App) {
	var in struct {
		Name     *string   `json:"name"`
		Domains  []string  `json:"domains"`
		TCPPorts []string  `json:"tcpPorts"`
		UDPPorts []string  `json:"udpPorts"`
		TLSRules []TLSRule `json:"tlsRoutes"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if in.Domains != nil && !app.AllowSelfDomains {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "self-service domain updates are disabled for this app"})
		return
	}
	if (in.TCPPorts != nil || in.UDPPorts != nil) && !app.AllowSelfPorts {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "self-service port updates are disabled for this app"})
		return
	}

	s.mu.Lock()
	cur, ok := s.apps[app.ID]
	if !ok {
		s.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "app not found"})
		return
	}
	if in.Name != nil && strings.TrimSpace(*in.Name) != "" {
		cur.Name = strings.TrimSpace(*in.Name)
	}
	if in.Domains != nil {
		domains, err := normalizeDomains(in.Domains, s.reservedHost)
		if err != nil {
			s.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		cur.Domains = domains
	}
	if in.TCPPorts != nil {
		tcpPorts, err := parsePortSpecs(in.TCPPorts)
		if err != nil {
			s.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "tcpPorts: " + err.Error()})
			return
		}
		if len(tcpPorts) > 0 && len(s.fwTCP) == 0 {
			s.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "no firewallTcpPorts pool is configured on this gateway"})
			return
		}
		if outside := subtractRanges(tcpPorts, s.fwTCP); len(outside) > 0 {
			s.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error": fmt.Sprintf("tcp port(s) %s outside allowed firewallTcpPorts (%s)",
					strings.Join(formatPortRanges(outside), ","), strings.Join(formatPortRanges(s.fwTCP), ",")),
			})
			return
		}
		if !cur.AllowSpecificPorts {
			for _, r := range tcpPorts {
				for p := r.Start; p <= r.End; p++ {
					if isReservedPublicPort(p) {
						s.mu.Unlock()
						writeJSON(w, http.StatusForbidden, map[string]any{"error": fmt.Sprintf("tcp port %d is reserved/standardized; use POST /api/me/ports for auto-assignment", p)})
						return
					}
				}
			}
		}
		cur.TCPPorts = mergeRanges(tcpPorts)
	}
	if in.UDPPorts != nil {
		udpPorts, err := parsePortSpecs(in.UDPPorts)
		if err != nil {
			s.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "udpPorts: " + err.Error()})
			return
		}
		if len(udpPorts) > 0 && len(s.fwUDP) == 0 {
			s.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "no firewallUdpPorts pool is configured on this gateway"})
			return
		}
		if outside := subtractRanges(udpPorts, s.fwUDP); len(outside) > 0 {
			s.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error": fmt.Sprintf("udp port(s) %s outside allowed firewallUdpPorts (%s)",
					strings.Join(formatPortRanges(outside), ","), strings.Join(formatPortRanges(s.fwUDP), ",")),
			})
			return
		}
		if !cur.AllowSpecificPorts {
			for _, r := range udpPorts {
				for p := r.Start; p <= r.End; p++ {
					if isReservedPublicPort(p) {
						s.mu.Unlock()
						writeJSON(w, http.StatusForbidden, map[string]any{"error": fmt.Sprintf("udp port %d is reserved/standardized; use POST /api/me/ports for auto-assignment", p)})
						return
					}
				}
			}
		}
		cur.UDPPorts = mergeRanges(udpPorts)
	}
	if in.TCPPorts != nil || in.UDPPorts != nil {
		limit := effectiveMaxSelfPorts(cur)
		total := countPorts(cur.TCPPorts) + countPorts(cur.UDPPorts)
		if total > limit {
			s.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error": fmt.Sprintf("requested %d total ports exceeds maxSelfPorts limit (%d)", total, limit),
			})
			return
		}
	}
	if in.TLSRules != nil {
		rules, rerr := normalizeTLSRules(in.TLSRules)
		if rerr != nil {
			s.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": rerr.Error()})
			return
		}
		for _, rule := range rules {
			if !domainListAllows(cur.Domains, rule.Domain) {
				s.mu.Unlock()
				writeJSON(w, http.StatusBadRequest, map[string]any{
					"error": fmt.Sprintf("tlsRoutes domain %q must be covered by app domains", rule.Domain),
				})
				return
			}
		}
		for oid, other := range s.apps {
			if oid == app.ID {
				continue
			}
			for _, nr := range rules {
				for _, or := range other.TLSRules {
					if strings.EqualFold(nr.Domain, or.Domain) && strings.EqualFold(nr.ALPN, or.ALPN) {
						s.mu.Unlock()
						writeJSON(w, http.StatusConflict, map[string]any{
							"error": fmt.Sprintf("tls route %s (alpn=%s) is already assigned to %s", nr.Domain, nr.ALPN, other.Name),
						})
						return
					}
				}
			}
		}
		cur.TLSRules = rules
	}
	if err := s.checkConflictsLocked(app.ID, cur.Domains, cur.TCPPorts, cur.UDPPorts); err != nil {
		s.mu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	cur.UpdatedAt = time.Now().Unix()
	s.apps[app.ID] = cur
	saveErr := s.saveAppLocked(cur)
	v := s.appViewLocked(cur)
	s.mu.Unlock()
	if saveErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": saveErr.Error()})
		return
	}
	s.audit.record(AuditEvent{
		Action:  "app.self_update",
		Actor:   "app:" + app.ID,
		AppID:   cur.ID,
		AppName: cur.Name,
		Remote:  clientIP(r),
		Detail:  fmt.Sprintf("domains=%v tcp=%v udp=%v tls=%d", cur.Domains, formatPortRanges(cur.TCPPorts), formatPortRanges(cur.UDPPorts), len(cur.TLSRules)),
	})
	writeJSON(w, http.StatusOK, map[string]any{"app": v})
}

func effectiveMaxSelfPorts(app App) int {
	if app.MaxSelfPorts > 0 {
		return app.MaxSelfPorts
	}
	return defaultFreeMaxPorts
}

func countPorts(rs []PortRange) int {
	total := 0
	for _, r := range mergeRanges(rs) {
		if r.End >= r.Start && r.Start > 0 {
			total += r.End - r.Start + 1
		}
	}
	return total
}

func (s *Server) handleMeDomains(w http.ResponseWriter, r *http.Request, app App) {
	if !app.AllowSelfDomains {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "self-service domain updates are disabled for this app"})
		return
	}
	var body struct {
		Domains []string `json:"domains"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	domains, err := normalizeDomains(body.Domains, s.reservedHost)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.mu.Lock()
	cur, ok := s.apps[app.ID]
	if !ok {
		s.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "app not found"})
		return
	}
	if err := s.checkConflictsLocked(app.ID, domains, cur.TCPPorts, cur.UDPPorts); err != nil {
		s.mu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	cur.Domains = domains
	cur.UpdatedAt = time.Now().Unix()
	s.apps[app.ID] = cur
	saveErr := s.saveAppLocked(cur)
	v := s.appViewLocked(cur)
	s.mu.Unlock()
	if saveErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": saveErr.Error()})
		return
	}
	s.audit.record(AuditEvent{
		Action:  "app.self_domains",
		Actor:   "app:" + app.ID,
		AppID:   app.ID,
		AppName: app.Name,
		Remote:  clientIP(r),
		Detail:  strings.Join(domains, ","),
	})
	writeJSON(w, http.StatusOK, map[string]any{"app": v})
}

func (s *Server) handleMeDelete(w http.ResponseWriter, r *http.Request, app App) {
	s.mu.Lock()
	cur, ok := s.apps[app.ID]
	if !ok {
		s.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "app not found"})
		return
	}
	delete(s.apps, app.ID)
	drop := s.sessions[app.ID]
	saveErr := s.removeAppLocked(app.ID)
	s.mu.Unlock()
	if drop != nil {
		s.dropSession(drop)
	}
	if saveErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": saveErr.Error()})
		return
	}
	s.audit.record(AuditEvent{
		Action:  "app.self_delete",
		Actor:   "app:" + cur.ID,
		AppID:   cur.ID,
		AppName: cur.Name,
		Remote:  clientIP(r),
		Detail:  "client unregistered itself",
	})
	s.log.Info("app self-unregistered", "id", cur.ID, "name", cur.Name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": cur.ID})
}

func (s *Server) handleRotateSecret(w http.ResponseWriter, r *http.Request, c caller) {
	id := r.PathValue("id")
	newSecret, err := randomHex(24)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.mu.Lock()
	app, ok := s.apps[id]
	if !ok || !c.canAccessApp(app) {
		s.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "app not found"})
		return
	}
	app.SecretHash = hashSecret(newSecret)
	app.UpdatedAt = time.Now().Unix()
	s.apps[id] = app
	drop := s.sessions[id]
	saveErr := s.saveAppLocked(app)
	v := s.appViewLocked(app)
	s.mu.Unlock()
	if drop != nil {
		s.dropSession(drop)
	}
	if saveErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": saveErr.Error()})
		return
	}
	s.audit.record(AuditEvent{
		Action:  "secret.rotate",
		Actor:   c.Actor,
		AppID:   app.ID,
		AppName: app.Name,
		Remote:  clientIP(r),
		Detail:  "secret rotated; live session dropped",
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"app":          v,
		"secret":       newSecret,
		"clientConfig": s.renderClientConfig(app, newSecret),
	})
}

func (s *Server) handleDisconnectApp(w http.ResponseWriter, r *http.Request, c caller) {
	id := r.PathValue("id")
	s.mu.RLock()
	app, ok := s.apps[id]
	drop := s.sessions[id]
	s.mu.RUnlock()
	if !ok || !c.canAccessApp(app) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "app not found"})
		return
	}
	if drop != nil {
		s.dropSession(drop)
	}
	s.audit.record(AuditEvent{
		Action:  "session.kick",
		Actor:   c.Actor,
		AppID:   app.ID,
		AppName: app.Name,
		Remote:  clientIP(r),
		Detail:  fmt.Sprintf("disconnected=%t", drop != nil),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "disconnected": drop != nil})
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	nApps := len(s.apps)
	nOnline := len(s.sessions)
	s.mu.RUnlock()
	up := max(0, time.Now().Unix()-s.startedAt)
	var b strings.Builder
	fmt.Fprintf(&b, "# TYPE tunnelgate_uptime_seconds gauge\ntunnelgate_uptime_seconds %d\n", up)
	fmt.Fprintf(&b, "# TYPE tunnelgate_apps_total gauge\ntunnelgate_apps_total %d\n", nApps)
	fmt.Fprintf(&b, "# TYPE tunnelgate_sessions_online gauge\ntunnelgate_sessions_online %d\n", nOnline)
	fmt.Fprintf(&b, "# TYPE tunnelgate_http_requests_total counter\ntunnelgate_http_requests_total %d\n", s.totalHTTPReqs.Load())
	fmt.Fprintf(&b, "# TYPE tunnelgate_tcp_conns_total counter\ntunnelgate_tcp_conns_total %d\n", s.totalTCPConns.Load())
	fmt.Fprintf(&b, "# TYPE tunnelgate_udp_packets_total counter\ntunnelgate_udp_packets_total %d\n", s.totalUDPPkts.Load())
	fmt.Fprintf(&b, "# TYPE tunnelgate_bytes_in_total counter\ntunnelgate_bytes_in_total %d\n", s.totalBytesIn.Load())
	fmt.Fprintf(&b, "# TYPE tunnelgate_bytes_out_total counter\ntunnelgate_bytes_out_total %d\n", s.totalBytesOut.Load())
	fmt.Fprintf(&b, "# TYPE tunnelgate_errors_total counter\ntunnelgate_errors_total %d\n", s.totalErrors.Load())
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}

func parseRangeListFlag(spec string) ([]PortRange, error) {
	if strings.TrimSpace(spec) == "" {
		return nil, nil
	}
	parts := strings.Split(spec, ",")
	return parsePortSpecs(parts)
}

func formatPortRanges(rs []PortRange) []string {
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		p := strconv.Itoa(r.Start)
		if r.Start != r.End {
			p = fmt.Sprintf("%d-%d", r.Start, r.End)
		}
		if r.BindIP != "" {
			out = append(out, net.JoinHostPort(r.BindIP, p))
		} else {
			out = append(out, p)
		}
	}
	return out
}

func mergeRanges(in []PortRange) []PortRange {
	if len(in) == 0 {
		return nil
	}
	rs := append([]PortRange(nil), in...)
	sort.Slice(rs, func(i, j int) bool {
		if rs[i].BindIP != rs[j].BindIP {
			return rs[i].BindIP < rs[j].BindIP
		}
		if rs[i].Start != rs[j].Start {
			return rs[i].Start < rs[j].Start
		}
		return rs[i].End < rs[j].End
	})
	out := []PortRange{rs[0]}
	for _, cur := range rs[1:] {
		last := &out[len(out)-1]
		if cur.BindIP == last.BindIP && cur.Start <= last.End+1 {
			if cur.End > last.End {
				last.End = cur.End
			}
		} else {
			out = append(out, cur)
		}
	}
	return out
}

func subtractRanges(pool, used []PortRange) []PortRange {
	if len(pool) == 0 {
		return nil
	}
	p := mergeRanges(pool)
	u := mergeRanges(used)
	// Sort used ranges by Start so BindIP-scoped low ports (e.g. 0.0.0.0:53)
	// are checked before wildcard high ports (e.g. 15400-15401).
	sort.Slice(u, func(i, j int) bool {
		if u[i].Start != u[j].Start {
			return u[i].Start < u[j].Start
		}
		if u[i].End != u[j].End {
			return u[i].End < u[j].End
		}
		return u[i].BindIP < u[j].BindIP
	})
	var out []PortRange
	for _, pr := range p {
		cur := pr.Start
		for _, ur := range u {
			if ur.End < cur {
				continue
			}
			if ur.BindIP != "" && pr.BindIP != "" && ur.BindIP != pr.BindIP {
				continue
			}
			if ur.Start > pr.End {
				break
			}
			if ur.Start > cur {
				out = append(out, PortRange{Start: cur, End: ur.Start - 1, BindIP: pr.BindIP})
			}
			if ur.End >= pr.End {
				cur = pr.End + 1
				break
			}
			cur = ur.End + 1
		}
		if cur <= pr.End {
			out = append(out, PortRange{Start: cur, End: pr.End, BindIP: pr.BindIP})
		}
	}
	return out
}

func firstPort(rs []PortRange) int {
	if len(rs) == 0 {
		return 0
	}
	return rs[0].Start
}

func firstNonReservedPort(rs []PortRange) int {
	for _, r := range rs {
		for p := r.Start; p <= r.End; p++ {
			if !isReservedPublicPort(p) {
				return p
			}
		}
	}
	return 0
}

func (s *Server) firewallWarnings(tcpPorts, udpPorts []PortRange) []string {
	var warns []string
	if len(s.fwTCP) > 0 {
		outside := subtractRanges(tcpPorts, s.fwTCP)
		if len(outside) > 0 {
			warns = append(warns, fmt.Sprintf("tcp port(s) %s outside firewallTcpPorts (%s); open them in firewalld + cloud NSG or pick from freeTcpPorts",
				strings.Join(formatPortRanges(outside), ","), strings.Join(formatPortRanges(s.fwTCP), ",")))
		}
	}
	if len(s.fwUDP) > 0 {
		outside := subtractRanges(udpPorts, s.fwUDP)
		if len(outside) > 0 {
			warns = append(warns, fmt.Sprintf("udp port(s) %s outside firewallUdpPorts (%s); open them in firewalld + cloud NSG or pick from freeUdpPorts",
				strings.Join(formatPortRanges(outside), ","), strings.Join(formatPortRanges(s.fwUDP), ",")))
		}
	}
	return warns
}

func clientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		if i := strings.IndexByte(xff, ','); i >= 0 {
			xff = xff[:i]
		}
		return strings.TrimSpace(xff)
	}
	if h, _, err := splitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return r.RemoteAddr
}

func splitHostPort(addr string) (string, string, error) {
	i := strings.LastIndexByte(addr, ':')
	if i < 0 {
		return addr, "", fmt.Errorf("missing port")
	}
	return strings.Trim(addr[:i], "[]"), addr[i+1:], nil
}
