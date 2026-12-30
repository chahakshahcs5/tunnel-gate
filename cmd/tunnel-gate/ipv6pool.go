package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"sort"
	"strings"
	"time"
)

// listHostGlobalIPv6s returns sorted global unicast IPv6 addresses currently
// assigned to up, non-loopback interfaces on this host.
func listHostGlobalIPv6s() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if !addr.Is6() || !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLoopback() {
				continue
			}
			s := addr.String()
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	sort.Strings(out)
	return out
}

func pickFreeIPv6(candidates []string, used []PortRange, port int, exclude map[string]bool) string {
	for _, ip := range candidates {
		if exclude[ip] {
			continue
		}
		conflict := false
		for _, r := range used {
			if r.Contains(port) && bindIPsConflict(r.BindIP, ip) {
				conflict = true
				break
			}
		}
		if !conflict {
			return ip
		}
	}
	return ""
}

// provisionHostIPv6 invokes the optional operator-configured script to attach
// a new secondary IPv6 address to the host NIC (e.g. via OCI/cloud API + nmcli)
// and returns the validated IPv6 string printed to stdout.
func provisionHostIPv6(ctx context.Context, cmdPath string) (string, error) {
	if strings.TrimSpace(cmdPath) == "" {
		return "", errors.New("no free host IPv6 addresses left and -ipv6-provision-cmd is not configured")
	}
	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(runCtx, cmdPath).Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && len(ee.Stderr) > 0 {
			return "", fmt.Errorf("ipv6 provisioner failed: %s", strings.TrimSpace(string(ee.Stderr)))
		}
		return "", fmt.Errorf("ipv6 provisioner failed: %w", err)
	}
	raw := ""
	for _, line := range strings.Split(string(out), "\n") {
		if t := strings.TrimSpace(line); t != "" {
			raw = t
		}
	}
	addr, perr := netip.ParseAddr(strings.TrimPrefix(strings.TrimSuffix(raw, "]"), "["))
	if perr != nil || !addr.Is6() || !addr.IsGlobalUnicast() {
		return "", fmt.Errorf("ipv6 provisioner returned invalid IPv6 %q", raw)
	}
	ipStr := addr.Unmap().String()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for _, cur := range listHostGlobalIPv6s() {
			if cur == ipStr {
				return ipStr, nil
			}
		}
		time.Sleep(400 * time.Millisecond)
	}
	return ipStr, nil
}

func (s *Server) allocateBindIP(ctx context.Context, appID, proto string, port int, excludeList []string) (string, error) {
	exclude := map[string]bool{}
	for _, raw := range excludeList {
		if canon, err := normalizeBindIP(raw); err == nil && canon != "" {
			exclude[canon] = true
		}
	}

	s.ipv6Mu.Lock()
	defer s.ipv6Mu.Unlock()

	usedOther := func() []PortRange {
		s.mu.RLock()
		defer s.mu.RUnlock()
		var out []PortRange
		for id, a := range s.apps {
			if id == appID {
				continue
			}
			if proto == "udp" {
				out = append(out, a.UDPPorts...)
			} else {
				out = append(out, a.TCPPorts...)
			}
		}
		return out
	}

	// Prefer an already-attached host IPv6 that is free on this port.
	candidates := s.hostIPv6List()
	if ip := pickFreeIPv6(candidates, usedOther(), port, exclude); ip != "" {
		return ip, nil
	}
	// None free: ask optional cloud provisioner hook for a brand-new secondary IPv6.
	newIP, err := provisionHostIPv6(ctx, s.ipv6ProvisionCmd)
	if err != nil {
		return "", err
	}
	s.audit.record(AuditEvent{
		Action: "ipv6.provision",
		Actor:  "system",
		AppID:  appID,
		Detail: fmt.Sprintf("ip=%s for %s:%d", newIP, proto, port),
	})
	return newIP, nil
}

func (s *Server) hostIPv6List() []string {
	if s.hostIPv6Fn != nil {
		return s.hostIPv6Fn()
	}
	return listHostGlobalIPv6s()
}

// handleMeAllocateBindIP returns a free global IPv6 on the gateway for binding
// a shared port (e.g. :53, :22, :5432), provisioning a new secondary IPv6 via
// -ipv6-provision-cmd when all existing addresses are already occupied.
func (s *Server) handleMeAllocateBindIP(w http.ResponseWriter, r *http.Request, app App) {
	if !app.AllowSpecificPorts {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "automatic IPv6 binding requires allowSpecificPorts"})
		return
	}
	var in struct {
		Protocol     string   `json:"protocol"`
		Port         int      `json:"port"`
		InUseBindIPs []string `json:"inUseBindIps"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	proto := strings.ToLower(strings.TrimSpace(in.Protocol))
	if proto == "" {
		proto = "tcp"
	}
	if proto != "tcp" && proto != "udp" && proto != "both" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "protocol must be tcp, udp, or both"})
		return
	}
	if in.Port < 1 || in.Port > 65535 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "port must be 1-65535"})
		return
	}
	checkProto := proto
	if checkProto == "both" {
		checkProto = "tcp"
	}
	ip, err := s.allocateBindIP(r.Context(), app.ID, checkProto, in.Port, in.InUseBindIPs)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"bindIP":   ip,
		"protocol": proto,
		"port":     in.Port,
	})
}

func (s *Server) handleAdminListIPv6(w http.ResponseWriter, _ *http.Request, _ caller) {
	addrs := s.hostIPv6List()
	type binding struct {
		AppID   string `json:"appId"`
		AppName string `json:"appName"`
		Proto   string `json:"proto"`
		Port    int    `json:"port"`
		BindIP  string `json:"bindIP"`
	}
	s.mu.RLock()
	var bindings []binding
	for _, a := range s.apps {
		for _, r := range a.TCPPorts {
			if r.BindIP != "" {
				bindings = append(bindings, binding{AppID: a.ID, AppName: a.Name, Proto: "tcp", Port: r.Start, BindIP: r.BindIP})
			}
		}
		for _, r := range a.UDPPorts {
			if r.BindIP != "" {
				bindings = append(bindings, binding{AppID: a.ID, AppName: a.Name, Proto: "udp", Port: r.Start, BindIP: r.BindIP})
			}
		}
	}
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"addresses":          addrs,
		"provisionerEnabled": s.ipv6ProvisionCmd != "",
		"bindings":           bindings,
	})
}

func (s *Server) handleAdminProvisionIPv6(w http.ResponseWriter, r *http.Request, c caller) {
	s.ipv6Mu.Lock()
	ip, err := provisionHostIPv6(r.Context(), s.ipv6ProvisionCmd)
	s.ipv6Mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	s.audit.record(AuditEvent{
		Action: "ipv6.provision",
		Actor:  c.Actor,
		Remote: clientIP(r),
		Detail: "manual ip=" + ip,
	})
	writeJSON(w, http.StatusCreated, map[string]any{"ip": ip, "addresses": s.hostIPv6List()})
}
