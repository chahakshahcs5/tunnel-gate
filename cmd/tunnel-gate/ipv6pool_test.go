package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestAutoBindIPAllocator(t *testing.T) {
	s := newServer("127.0.0.1:0", "127.0.0.1:0", "", "adm", "panel.example.com", slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.hostIPv6Fn = func() []string {
		return []string{"2603:db8::1", "2603:db8::2"}
	}
	created := App{
		ID:                 "phleet-1",
		Name:               "phleet",
		SecretHash:         hashSecret("sec"),
		AllowSpecificPorts: true,
		TCPPorts:           []PortRange{{Start: 53, End: 53}},
	}
	s.apps[created.ID] = created
	s.apps["other"] = App{
		ID:       "other",
		Name:     "other",
		TCPPorts: []PortRange{{Start: 53, End: 53, BindIP: "2603:db8::1"}},
	}

	h := s.controlRoutes()
	req := httptest.NewRequest(http.MethodPost, "/api/me/bind-ip", bytes.NewBufferString(`{"protocol":"both","port":53,"inUseBindIps":[]}`))
	req.Header.Set("X-Tunnel-App", created.ID)
	req.Header.Set("Authorization", "Bearer sec")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		BindIP string `json:"bindIP"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out.BindIP != "2603:db8::2" {
		t.Fatalf("expected free IP 2603:db8::2, got %q", out.BindIP)
	}

	// Exhaust both IPs by passing 2603:db8::2 as already in use -> 409 when no provisioner set.
	req2 := httptest.NewRequest(http.MethodPost, "/api/me/bind-ip", bytes.NewBufferString(`{"protocol":"both","port":53,"inUseBindIps":["2603:db8::2"]}`))
	req2.Header.Set("X-Tunnel-App", created.ID)
	req2.Header.Set("Authorization", "Bearer sec")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusConflict {
		t.Fatalf("expected 409 when pool exhausted without provisioner, got %d %s", rec2.Code, rec2.Body.String())
	}
}

func TestAdminReleaseIPv6(t *testing.T) {
	s := newServer("127.0.0.1:0", "127.0.0.1:0", "", "adm", "panel.example.com", slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.audit = newAuditLog("")
	addrs := []string{"2603:db8::1", "2603:db8::2"}
	s.hostIPv6Fn = func() []string { return append([]string(nil), addrs...) }
	var released []string
	s.ipv6ReleaseFn = func(_ context.Context, ip string) error {
		released = append(released, ip)
		var next []string
		for _, a := range addrs {
			if a != ip {
				next = append(next, a)
			}
		}
		addrs = next
		return nil
	}
	s.apps["phleet-1"] = App{
		ID:       "phleet-1",
		Name:     "phleet",
		TCPPorts: []PortRange{{Start: 53, End: 53, BindIP: "2603:db8::1"}},
	}

	h := s.controlRoutes()
	do := func(method, target string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, nil)
		req.Header.Set("Authorization", "Bearer adm")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// GET reports releaseEnabled: true.
	if r := do(http.MethodGet, "/api/admin/ipv6"); r.Code != http.StatusOK || !bytes.Contains(r.Body.Bytes(), []byte(`"releaseEnabled":true`)) {
		t.Fatalf("GET /api/admin/ipv6 unexpected: %d %s", r.Code, r.Body.String())
	}
	// Reject invalid IP with 400.
	if r := do(http.MethodDelete, "/api/admin/ipv6/not-an-ip"); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid ip, got %d %s", r.Code, r.Body.String())
	}
	// Reject in-use IP with 409.
	if r := do(http.MethodDelete, "/api/admin/ipv6/"+url.PathEscape("2603:db8::1")); r.Code != http.StatusConflict {
		t.Fatalf("expected 409 for in-use ip, got %d %s", r.Code, r.Body.String())
	}
	// Reject unattached IP with 404.
	if r := do(http.MethodDelete, "/api/admin/ipv6/"+url.PathEscape("2603:db8::9")); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing ip, got %d %s", r.Code, r.Body.String())
	}
	// Release unused attached IP -> 200 and hook invoked.
	if r := do(http.MethodDelete, "/api/admin/ipv6/"+url.PathEscape("2603:db8::2")); r.Code != http.StatusOK {
		t.Fatalf("expected 200 releasing unused ip, got %d %s", r.Code, r.Body.String())
	}
	if len(released) != 1 || released[0] != "2603:db8::2" || len(addrs) != 1 {
		t.Fatalf("unexpected release state: released=%v addrs=%v", released, addrs)
	}
	// Refuse releasing the last remaining host IPv6 address (even if unbound).
	delete(s.apps, "phleet-1")
	if r := do(http.MethodDelete, "/api/admin/ipv6/"+url.PathEscape("2603:db8::1")); r.Code != http.StatusConflict {
		t.Fatalf("expected 409 refusing last remaining ipv6, got %d %s", r.Code, r.Body.String())
	}

	// Live WebSocket session tcpBinds are reported in bindings and block release.
	addrs = []string{"2603:db8::0", "2603:db8::1"}
	s.primaryIPv6Fn = func() map[string]bool { return map[string]bool{"2603:db8::1": true} }
	s.sessions["sess-1"] = &activeSession{
		appID:    "sess-1",
		appName:  "live-dns",
		tcpBinds: []portBind{{Port: 53, BindIP: "2603:db8::0"}},
	}
	if r := do(http.MethodGet, "/api/admin/ipv6"); r.Code != http.StatusOK ||
		!bytes.Contains(r.Body.Bytes(), []byte(`"appName":"live-dns"`)) ||
		!bytes.Contains(r.Body.Bytes(), []byte(`"primaryAddresses":["2603:db8::1"]`)) ||
		!bytes.Contains(r.Body.Bytes(), []byte(`"addresses":["2603:db8::1","2603:db8::0"]`)) {
		t.Fatalf("expected primary sorted first and live session binding in GET /api/admin/ipv6, got %d %s", r.Code, r.Body.String())
	}
	if r := do(http.MethodDelete, "/api/admin/ipv6/"+url.PathEscape("2603:db8::0")); r.Code != http.StatusConflict {
		t.Fatalf("expected 409 for live-session-bound ipv6, got %d %s", r.Code, r.Body.String())
	}
	// Primary IPv6 is blocked even when another secondary IPv6 exists and nothing is bound.
	if r := do(http.MethodDelete, "/api/admin/ipv6/"+url.PathEscape("2603:db8::1")); r.Code != http.StatusConflict || !bytes.Contains(r.Body.Bytes(), []byte("primary")) {
		t.Fatalf("expected 409 refusing primary ipv6, got %d %s", r.Code, r.Body.String())
	}
}
