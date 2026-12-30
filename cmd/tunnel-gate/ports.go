package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const defaultFreeMaxPorts = 3

var reservedAppNames = map[string]bool{
	"www": true, "api": true, "admin": true, "app": true, "login": true,
	"signup": true, "register": true, "docs": true, "mail": true, "smtp": true,
	"imap": true, "pop": true, "dns": true, "ns1": true, "ns2": true,
	"status": true, "tunnel": true, "connect": true, "health": true,
	"healthz": true, "metrics": true, "dashboard": true, "static": true,
	"assets": true, "auth": true, "oauth": true, "root": true, "system": true,
}

// Non-admin auto-allocations never hand out privileged or commonly reserved ports.
var reservedServicePorts = map[int]bool{
	1433: true, 1521: true, 2049: true, 2375: true, 2376: true,
	3000: true, 3306: true, 3389: true, 5060: true, 5432: true,
	5900: true, 6379: true, 6443: true, 7501: true, 8080: true,
	8443: true, 11211: true, 18080: true, 27017: true,
}

var nonLabelCharRe = regexp.MustCompile(`[^a-z0-9-]+`)
var multiDashRe = regexp.MustCompile(`-+`)

func sanitizeSlug(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.NewReplacer(" ", "-", "_", "-", ".", "-").Replace(s)
	s = nonLabelCharRe.ReplaceAllString(s, "")
	s = multiDashRe.ReplaceAllString(s, "-")
	return strings.Trim(s, "-")
}

func sanitizeAppName(raw string) (string, error) {
	s := sanitizeSlug(raw)
	if len(s) < 3 || len(s) > 40 {
		return "", fmt.Errorf("name must be 3-40 DNS-safe characters (got %q)", s)
	}
	if reservedAppNames[s] {
		return "", fmt.Errorf("name %q is reserved", s)
	}
	return s, nil
}

// buildNamespacedServiceName applies the single-level wildcard-safe naming
// convention "<owner>-<service>" (RFC 1035 <= 63 chars), avoiding double
// prefixing when raw already begins with "<owner>-".
func buildNamespacedServiceName(ownerUsername, raw string) (string, error) {
	owner := sanitizeSlug(ownerUsername)
	if owner == "" {
		return sanitizeAppName(raw)
	}
	if len(owner) > 24 {
		owner = strings.TrimRight(owner[:24], "-")
	}
	svc := sanitizeSlug(raw)
	if svc == "" {
		return "", errors.New("service name must contain alphanumeric characters")
	}
	if strings.HasPrefix(svc, owner+"-") {
		svc = strings.TrimPrefix(svc, owner+"-")
	}
	if len(svc) < 2 {
		return "", fmt.Errorf("service name must be at least 2 DNS-safe characters (got %q)", svc)
	}
	maxSvc := 63 - len(owner) - 1
	if maxSvc > 40 {
		maxSvc = 40
	}
	if len(svc) > maxSvc {
		svc = strings.TrimRight(svc[:maxSvc], "-")
	}
	full := owner + "-" + svc
	if reservedAppNames[full] {
		return "", fmt.Errorf("name %q is reserved", full)
	}
	return full, nil
}

func isReservedPublicPort(p int) bool {
	return p < 1024 || p > 65535 || reservedServicePorts[p]
}

func isBlockedGatewayHost(domain, reservedHost string) bool {
	if reservedHost == "" {
		return false
	}
	d := normalizeHost(domain)
	r := normalizeHost(reservedHost)
	return d == r || strings.HasSuffix(d, "."+r)
}

func countEligiblePorts(free []PortRange, excludeReserved bool) int {
	total := 0
	for _, r := range free {
		for p := r.Start; p <= r.End; p++ {
			if excludeReserved && isReservedPublicPort(p) {
				continue
			}
			total++
		}
	}
	return total
}

// allocateRandomFreePort chooses a cryptographically random unused port from pool.
// When excludeReserved is true, well-known/standardized ports are skipped.
func allocateRandomFreePort(pool, used []PortRange, excludeReserved bool) (int, error) {
	free := subtractRanges(pool, used)
	n := countEligiblePorts(free, excludeReserved)
	if n == 0 {
		return 0, errors.New("no free ports available in pool")
	}
	pickBig, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0, err
	}
	target := int(pickBig.Int64())
	idx := 0
	for _, r := range free {
		for p := r.Start; p <= r.End; p++ {
			if excludeReserved && isReservedPublicPort(p) {
				continue
			}
			if idx == target {
				return p, nil
			}
			idx++
		}
	}
	return 0, errors.New("no free ports available in pool")
}

func removePortFromRanges(in []PortRange, port int) ([]PortRange, bool) {
	var out []PortRange
	removed := false
	for _, r := range mergeRanges(in) {
		if !r.Contains(port) {
			out = append(out, r)
			continue
		}
		removed = true
		if port > r.Start {
			out = append(out, PortRange{Start: r.Start, End: port - 1})
		}
		if port < r.End {
			out = append(out, PortRange{Start: port + 1, End: r.End})
		}
	}
	return out, removed
}

func (s *Server) usedPortsLocked(proto string) []PortRange {
	var used []PortRange
	for _, a := range s.apps {
		if proto == "udp" {
			used = append(used, a.UDPPorts...)
		} else {
			used = append(used, a.TCPPorts...)
		}
	}
	return used
}

func (s *Server) poolForProto(proto string) []PortRange {
	if proto == "udp" {
		return s.fwUDP
	}
	return s.fwTCP
}

func (s *Server) handleMeAllocatePort(w http.ResponseWriter, r *http.Request, app App) {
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
	if in.Port > 0 && !app.AllowSpecificPorts {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "requesting a specific port is admin-only; omit port for auto-assignment"})
		return
	}
	if in.Port == 0 && !app.AllowSelfPorts {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "self-service port allocation is disabled for this app"})
		return
	}

	s.mu.Lock()
	cur, ok := s.apps[app.ID]
	if !ok {
		s.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "app not found"})
		return
	}
	limit := effectiveMaxSelfPorts(cur)
	currentTotal := countPorts(cur.TCPPorts) + countPorts(cur.UDPPorts)
	if !cur.AllowSpecificPorts && currentTotal+1 > limit {
		s.mu.Unlock()
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error": fmt.Sprintf("port quota reached (%d/%d total ports)", currentTotal, limit),
		})
		return
	}
	if cur.AllowSpecificPorts && cur.MaxSelfPorts > 0 && currentTotal+1 > cur.MaxSelfPorts {
		s.mu.Unlock()
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error": fmt.Sprintf("port quota reached (%d/%d total ports)", currentTotal, cur.MaxSelfPorts),
		})
		return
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
		Actor:   "app:" + cur.ID,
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

func (s *Server) handleMeReleasePort(w http.ResponseWriter, r *http.Request, app App) {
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
	cur, ok := s.apps[app.ID]
	if !ok {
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
		Actor:   "app:" + cur.ID,
		AppID:   cur.ID,
		AppName: cur.Name,
		Remote:  clientIP(r),
		Detail:  fmt.Sprintf("%s:%d", proto, port),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "app": v})
}
