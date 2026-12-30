package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultDomainUniqueNameAndDynamicPortLeasing(t *testing.T) {
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := newServer("127.0.0.1:0", "127.0.0.1:0", filepath.Join(dir, "apps.json"), "admin-tok", "tunnelgate.example.com", log)
	s.defaultDomain = "trytunnelgate.example.com"
	s.fwTCP = []PortRange{{Start: 10000, End: 10020}}
	s.fwUDP = []PortRange{{Start: 10000, End: 10020}}
	s.audit = newAuditLog(filepath.Join(dir, "audit.jsonl"))
	h := s.controlRoutes()

	do := func(method, target, body string, hdrs map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = bytes.NewBufferString(body)
		}
		req := httptest.NewRequest(method, target, rdr)
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	admin := map[string]string{"Authorization": "Bearer admin-tok", "Content-Type": "application/json"}

	// Auto-assign <name>.<defaultDomain> when domains omitted, and block *.tunnelgate.example.com.
	r := do("POST", "/api/apps", `{"name":"AIStudio_App","allowSelfPorts":true}`, admin)
	if r.Code != http.StatusCreated {
		t.Fatalf("create aistudio-app: %d %s", r.Code, r.Body.String())
	}
	var c struct {
		App    appView `json:"app"`
		Secret string  `json:"secret"`
	}
	_ = json.Unmarshal(r.Body.Bytes(), &c)
	if c.App.Name != "aistudio-app" || len(c.App.Domains) != 1 || c.App.Domains[0] != "aistudio-app.trytunnelgate.example.com" {
		t.Fatalf("unexpected auto-domain/name: %+v", c.App)
	}

	// Duplicate name rejected (case-insensitive).
	if dup := do("POST", "/api/apps", `{"name":"AISTUDIO-APP"}`, admin); dup.Code != http.StatusConflict {
		t.Fatalf("expected 409 duplicate name, got %d: %s", dup.Code, dup.Body.String())
	}

	// Subdomain of gateway panel host rejected.
	if bad := do("POST", "/api/apps", `{"name":"evil-app","domains":["evil.tunnelgate.example.com"]}`, admin); bad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 blocking gateway subdomain, got %d: %s", bad.Code, bad.Body.String())
	}

	// Auto-allocate 3 ports (defaultFreeMaxPorts = 3), reject 4th, reject explicit port.
	auth := map[string]string{"X-Tunnel-App": c.App.ID, "Authorization": "Bearer " + c.Secret, "Content-Type": "application/json"}
	if r := do("POST", "/api/me/ports", `{"protocol":"tcp","port":10005}`, auth); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for explicit port by normal app, got %d: %s", r.Code, r.Body.String())
	}
	var allocated []int
	for i := 0; i < 3; i++ {
		pr := do("POST", "/api/me/ports", `{"protocol":"tcp"}`, auth)
		if pr.Code != http.StatusCreated {
			t.Fatalf("alloc %d failed: %d %s", i, pr.Code, pr.Body.String())
		}
		var out struct {
			Port int `json:"port"`
		}
		_ = json.Unmarshal(pr.Body.Bytes(), &out)
		if out.Port < 10000 || out.Port > 10020 || isReservedPublicPort(out.Port) {
			t.Fatalf("bad allocated port %d", out.Port)
		}
		allocated = append(allocated, out.Port)
	}
	if r := do("POST", "/api/me/ports", `{"protocol":"tcp"}`, auth); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 quota exceeded on 4th port, got %d: %s", r.Code, r.Body.String())
	}

	// Release one port, then allocate succeeds again.
	relPath := "/api/me/ports/tcp/" + jsonNumber(allocated[0])
	if r := do("DELETE", relPath, "", auth); r.Code != http.StatusOK {
		t.Fatalf("release port failed: %d %s", r.Code, r.Body.String())
	}
	if r := do("POST", "/api/me/ports", `{"protocol":"udp"}`, auth); r.Code != http.StatusCreated {
		t.Fatalf("alloc udp after release failed: %d %s", r.Code, r.Body.String())
	}

	// Privileged app with allowSpecificPorts=true can request standardized port 53.
	rPriv := do("POST", "/api/apps", `{"name":"system-dns","allowSpecificPorts":true,"maxSelfPorts":10}`, admin)
	if rPriv.Code != http.StatusCreated {
		t.Fatalf("create system-dns: %d %s", rPriv.Code, rPriv.Body.String())
	}
	var pC struct {
		App    appView `json:"app"`
		Secret string  `json:"secret"`
	}
	_ = json.Unmarshal(rPriv.Body.Bytes(), &pC)
	authPriv := map[string]string{"X-Tunnel-App": pC.App.ID, "Authorization": "Bearer " + pC.Secret, "Content-Type": "application/json"}
	if r := do("POST", "/api/me/ports", `{"protocol":"udp","port":53}`, authPriv); r.Code != http.StatusCreated {
		t.Fatalf("expected privileged app to allocate UDP 53, got %d: %s", r.Code, r.Body.String())
	}

	// Verify allocateTcp on admin POST /api/apps.
	rAuto := do("POST", "/api/apps", `{"name":"auto-tcp-app","allocateTcp":1}`, admin)
	if rAuto.Code != http.StatusCreated || !strings.Contains(rAuto.Body.String(), `"publicPort"`) {
		t.Fatalf("admin allocateTcp failed: %d %s", rAuto.Code, rAuto.Body.String())
	}
}

func jsonNumber(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
