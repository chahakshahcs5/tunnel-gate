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
	"net/url"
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

type ipv6Binding struct {
	AppID   string `json:"appId"`
	AppName string `json:"appName"`
	Proto   string `json:"proto"`
	Port    int    `json:"port"`
	BindIP  string `json:"bindIP"`
}

// collectBindingsLocked gathers explicit BindIP port assignments from both
// persisted app configs and live WebSocket session listeners (deduplicated).
func (s *Server) collectBindingsLocked() []ipv6Binding {
	seen := map[string]bool{}
	var out []ipv6Binding
	add := func(appID, appName, proto string, port int, rawIP string) {
		canon, err := normalizeBindIP(rawIP)
		if err != nil || canon == "" {
			return
		}
		key := fmt.Sprintf("%s|%s|%d|%s", appID, proto, port, canon)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, ipv6Binding{
			AppID:   appID,
			AppName: appName,
			Proto:   proto,
			Port:    port,
			BindIP:  canon,
		})
	}
	for _, a := range s.apps {
		for _, r := range a.TCPPorts {
			add(a.ID, a.Name, "tcp", r.Start, r.BindIP)
		}
		for _, r := range a.UDPPorts {
			add(a.ID, a.Name, "udp", r.Start, r.BindIP)
		}
	}
	for _, as := range s.sessions {
		for _, b := range as.tcpBinds {
			add(as.appID, as.appName, "tcp", b.Port, b.BindIP)
		}
		for _, b := range as.udpBinds {
			add(as.appID, as.appName, "udp", b.Port, b.BindIP)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].BindIP != out[j].BindIP {
			return out[i].BindIP < out[j].BindIP
		}
		if out[i].AppName != out[j].AppName {
			return out[i].AppName < out[j].AppName
		}
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Proto < out[j].Proto
	})
	return out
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
		for id, as := range s.sessions {
			if id == appID {
				continue
			}
			binds := as.tcpBinds
			if proto == "udp" {
				binds = as.udpBinds
			}
			for _, b := range binds {
				if b.BindIP != "" {
					out = append(out, PortRange{Start: b.Port, End: b.Port, BindIP: b.BindIP})
				}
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

// detectDynamicHostIPv6s returns global unicast IPv6 addresses marked as DHCPv6
// dynamic by the Linux kernel (never safe to remove as secondary addresses).
func detectDynamicHostIPv6s() map[string]bool {
	out := map[string]bool{}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	raw, err := exec.CommandContext(ctx, "ip", "-6", "-j", "addr", "show", "scope", "global").Output()
	if err != nil {
		return out
	}
	var ifaces []struct {
		AddrInfo []struct {
			Family  string `json:"family"`
			Local   string `json:"local"`
			Dynamic bool   `json:"dynamic"`
		} `json:"addr_info"`
	}
	if err := json.Unmarshal(raw, &ifaces); err != nil {
		return out
	}
	for _, iface := range ifaces {
		for _, a := range iface.AddrInfo {
			if a.Family != "inet6" || !a.Dynamic {
				continue
			}
			addr, perr := netip.ParseAddr(a.Local)
			if perr != nil {
				continue
			}
			addr = addr.Unmap()
			if addr.Is6() && addr.IsGlobalUnicast() && !addr.IsPrivate() && !addr.IsLinkLocalUnicast() && !addr.IsLoopback() {
				out[addr.String()] = true
			}
		}
	}
	return out
}

func (s *Server) primaryIPv6Set() map[string]bool {
	out := map[string]bool{}
	if s.primaryIPv6Fn != nil {
		for k, v := range s.primaryIPv6Fn() {
			if v {
				out[k] = true
			}
		}
	} else {
		for k, v := range detectDynamicHostIPv6s() {
			if v {
				out[k] = true
			}
		}
	}
	for _, ip := range s.ipv6PrimaryIPs {
		out[ip] = true
	}
	return out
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

func sortIPv6PrimaryFirst(addrs []string, pset map[string]bool) []string {
	out := append([]string(nil), addrs...)
	sort.Slice(out, func(i, j int) bool {
		pi, pj := pset[out[i]], pset[out[j]]
		if pi != pj {
			return pi
		}
		return out[i] < out[j]
	})
	return out
}

func (s *Server) handleAdminListIPv6(w http.ResponseWriter, _ *http.Request, _ caller) {
	rawAddrs := s.hostIPv6List()
	pset := s.primaryIPv6Set()
	addrs := sortIPv6PrimaryFirst(rawAddrs, pset)
	var primary []string
	for _, ip := range addrs {
		if pset[ip] {
			primary = append(primary, ip)
		}
	}
	s.mu.RLock()
	bindings := s.collectBindingsLocked()
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"addresses":          addrs,
		"primaryAddresses":   primary,
		"provisionerEnabled": s.ipv6ProvisionCmd != "",
		"releaseEnabled":     s.ipv6ReleaseCmd != "" || s.ipv6ReleaseFn != nil,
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
	writeJSON(w, http.StatusCreated, map[string]any{"ip": ip, "addresses": sortIPv6PrimaryFirst(s.hostIPv6List(), s.primaryIPv6Set())})
}

func releaseHostIPv6(ctx context.Context, cmdPath, ipStr string) error {
	if strings.TrimSpace(cmdPath) == "" {
		return errors.New("-ipv6-release-cmd is not configured")
	}
	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	_, err := exec.CommandContext(runCtx, cmdPath, ipStr).Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && len(ee.Stderr) > 0 {
			return fmt.Errorf("ipv6 release failed: %s", strings.TrimSpace(string(ee.Stderr)))
		}
		return fmt.Errorf("ipv6 release failed: %w", err)
	}
	return nil
}

func (s *Server) handleAdminReleaseIPv6(w http.ResponseWriter, r *http.Request, c caller) {
	raw := r.PathValue("ip")
	if unesc, err := url.PathUnescape(raw); err == nil {
		raw = unesc
	}
	addr, perr := netip.ParseAddr(strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(raw), "]"), "["))
	if perr != nil || !addr.Unmap().Is6() || !addr.Unmap().IsGlobalUnicast() || addr.Unmap().IsPrivate() || addr.Unmap().IsLinkLocalUnicast() || addr.Unmap().IsLoopback() {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid global IPv6 address"})
		return
	}
	ipStr := addr.Unmap().String()

	s.ipv6Mu.Lock()
	defer s.ipv6Mu.Unlock()

	s.mu.RLock()
	for _, b := range s.collectBindingsLocked() {
		if b.BindIP == ipStr {
			s.mu.RUnlock()
			writeJSON(w, http.StatusConflict, map[string]any{"error": fmt.Sprintf("IPv6 %s is currently bound by %s (%s:%d)", ipStr, b.AppName, b.Proto, b.Port)})
			return
		}
	}
	s.mu.RUnlock()

	curAddrs := s.hostIPv6List()
	attached := false
	for _, cur := range curAddrs {
		if cur == ipStr {
			attached = true
			break
		}
	}
	if !attached {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": fmt.Sprintf("IPv6 %s is not attached to host", ipStr)})
		return
	}
	if s.primaryIPv6Set()[ipStr] {
		writeJSON(w, http.StatusConflict, map[string]any{"error": fmt.Sprintf("cannot release primary host IPv6 address (%s)", ipStr)})
		return
	}
	if len(curAddrs) <= 1 {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "cannot release the last remaining host IPv6 address"})
		return
	}

	var err error
	if s.ipv6ReleaseFn != nil {
		err = s.ipv6ReleaseFn(r.Context(), ipStr)
	} else {
		err = releaseHostIPv6(r.Context(), s.ipv6ReleaseCmd, ipStr)
	}
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		still := false
		for _, cur := range s.hostIPv6List() {
			if cur == ipStr {
				still = true
				break
			}
		}
		if !still {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	s.audit.record(AuditEvent{
		Action: "ipv6.release",
		Actor:  c.Actor,
		Remote: clientIP(r),
		Detail: "ip=" + ipStr,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ip": ipStr, "addresses": sortIPv6PrimaryFirst(s.hostIPv6List(), s.primaryIPv6Set())})
}
