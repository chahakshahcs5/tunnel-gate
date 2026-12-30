package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestSelfServiceTLSRoutes(t *testing.T) {
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := newServer("127.0.0.1:0", "127.0.0.1:0", filepath.Join(dir, "apps.json"), "admin-tok", "tunnel.example.com", log)
	s.audit = newAuditLog(filepath.Join(dir, "audit.jsonl"))
	h := s.controlRoutes()

	do := func(method, target, body string, hdrs map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, target, bytes.NewBufferString(body))
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	admin := map[string]string{"Authorization": "Bearer admin-tok", "Content-Type": "application/json"}

	createApp := func(body string) (appView, string) {
		t.Helper()
		rec := do("POST", "/api/apps", body, admin)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create app: %d %s", rec.Code, rec.Body.String())
		}
		var out struct {
			App    appView `json:"app"`
			Secret string  `json:"secret"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out.App, out.Secret
	}
	appA, secretA := createApp(`{"name":"app-a","domains":["*.example.com"]}`)
	authA := map[string]string{"X-Tunnel-App": appA.ID, "Authorization": "Bearer " + secretA, "Content-Type": "application/json"}

	// Valid self-service TLS route.
	rec := do("PATCH", "/api/me", `{"tlsRoutes":[{"domain":"pg.example.com","alpn":"postgresql","mode":"terminate"}]}`, authA)
	if rec.Code != http.StatusOK {
		t.Fatalf("self-service tls route: %d %s", rec.Code, rec.Body.String())
	}
	r := do("GET", "/api/me", "", authA)
	if r.Code != http.StatusOK {
		t.Fatalf("GET /api/me: %d", r.Code)
	}
	var me struct {
		App App `json:"app"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &me); err != nil {
		t.Fatal(err)
	}
	if len(me.App.TLSRules) != 1 || me.App.TLSRules[0].Domain != "pg.example.com" || me.App.TLSRules[0].ALPN != "postgresql" {
		t.Fatalf("tls rules = %+v", me.App.TLSRules)
	}

	// Replacing with a different route removes the old one.
	rec = do("PATCH", "/api/me", `{"tlsRoutes":[{"domain":"redis.example.com","alpn":"redis","mode":"passthrough"}]}`, authA)
	if rec.Code != http.StatusOK {
		t.Fatalf("replace tls route: %d %s", rec.Code, rec.Body.String())
	}
	r = do("GET", "/api/me", "", authA)
	_ = json.Unmarshal(r.Body.Bytes(), &me)
	if len(me.App.TLSRules) != 1 || me.App.TLSRules[0].Domain != "redis.example.com" || me.App.TLSRules[0].Mode != "passthrough" {
		t.Fatalf("replaced tls rules = %+v", me.App.TLSRules)
	}

	// Uncovered domain, reserved ALPN and conflicting route with another app.
	if rec := do("PATCH", "/api/me", `{"tlsRoutes":[{"domain":"evil.other.com","alpn":"postgresql"}]}`, authA); rec.Code != http.StatusBadRequest {
		t.Fatalf("uncovered domain: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("PATCH", "/api/me", `{"tlsRoutes":[{"domain":"pg.example.com","alpn":"http/1.1"}]}`, authA); rec.Code != http.StatusBadRequest {
		t.Fatalf("reserved alpn: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("PATCH", "/api/me", `{"tlsRoutes":[]}`, authA); rec.Code != http.StatusOK {
		t.Fatalf("clear tls routes: %d %s", rec.Code, rec.Body.String())
	}
	appB, secretB := createApp(`{"name":"app-b","domains":["shared.example.com"]}`)
	_ = appB
	authB := map[string]string{"X-Tunnel-App": appB.ID, "Authorization": "Bearer " + secretB, "Content-Type": "application/json"}
	if rec := do("PATCH", "/api/me", `{"tlsRoutes":[{"domain":"shared.example.com","alpn":"tg-tcp"}]}`, authA); rec.Code != http.StatusOK {
		t.Fatalf("first shared route: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("PATCH", "/api/me", `{"tlsRoutes":[{"domain":"shared.example.com","alpn":"tg-tcp"}]}`, authB); rec.Code != http.StatusConflict {
		t.Fatalf("expected conflict for duplicate tls route, got %d %s", rec.Code, rec.Body.String())
	}
}
