package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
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
