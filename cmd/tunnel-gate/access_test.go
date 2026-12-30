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

func TestAccessGateOfflinePageAndEphemeralCreate(t *testing.T) {
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := newServer("127.0.0.1:0", "127.0.0.1:0", filepath.Join(dir, "apps.json"), "admin-tok", "panel.example.com", log)
	s.defaultDomain = "trytunnelgate.example.com"
	s.audit = newAuditLog("")
	ctrl := s.controlRoutes()

	// Create ephemeral tunnel without supplying name; set IP allowlist + Basic Auth + Token.
	body := `{"ephemeral":true,"access":{"ipAllowlist":"203.0.113.5/32","basicUser":"alice","basicPass":"s3cr3tpass","token":"tok-12345678"}}`
	req := httptest.NewRequest(http.MethodPost, "/api/apps", bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer admin-tok")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	ctrl.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create ephemeral = %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		App appView `json:"app"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if !out.App.Ephemeral || !strings.HasPrefix(out.App.Name, "quick-") {
		t.Fatalf("unexpected ephemeral app: %+v", out.App)
	}
	if out.App.Access == nil || !out.App.Access.HasBasicAuth || !out.App.Access.HasToken {
		t.Fatalf("expected access view flags, got %+v", out.App.Access)
	}
	if strings.Contains(rec.Body.String(), "s3cr3tpass") || strings.Contains(rec.Body.String(), "tok-12345678") {
		t.Fatal("API leaked access secret or password")
	}

	host := out.App.Domains[0]
	ph := s.httpProxyHandler()
	hit := func(ip, accept, tok, user, pass string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
		r.Host = host
		r.RemoteAddr = ip + ":4444"
		if accept != "" {
			r.Header.Set("Accept", accept)
		}
		if tok != "" {
			r.Header.Set("X-TunnelGate-Token", tok)
		}
		if user != "" {
			r.SetBasicAuth(user, pass)
		}
		rr := httptest.NewRecorder()
		ph.ServeHTTP(rr, r)
		return rr
	}

	// Wrong IP -> 403.
	if r := hit("198.51.100.1", "text/html", "tok-12345678", "", ""); r.Code != http.StatusForbidden {
		t.Fatalf("wrong IP = %d, want 403", r.Code)
	}
	// Right IP, no creds -> 401.
	if r := hit("203.0.113.5", "text/html", "", "", ""); r.Code != http.StatusUnauthorized {
		t.Fatalf("missing creds = %d, want 401", r.Code)
	}
	// Right IP + Basic Auth -> passes gate and hits friendly offline HTML page (502).
	rHTML := hit("203.0.113.5", "text/html", "", "alice", "s3cr3tpass")
	if rHTML.Code != http.StatusBadGateway || !strings.Contains(rHTML.Body.String(), "Tunnel Offline") {
		t.Fatalf("expected friendly offline HTML, got %d %s", rHTML.Code, rHTML.Body.String())
	}
	// Right IP + header token + JSON accept -> plain 502 text.
	rPlain := hit("203.0.113.5", "application/json", "tok-12345678", "", "")
	if rPlain.Code != http.StatusBadGateway || strings.Contains(rPlain.Body.String(), "<!doctype html>") {
		t.Fatalf("expected non-HTML 502, got %d %s", rPlain.Code, rPlain.Body.String())
	}
}
