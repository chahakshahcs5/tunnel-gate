package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSQLiteAuthMigrationRBACAndQuotas(t *testing.T) {
	dir := t.TempDir()
	appsJSON := filepath.Join(dir, "apps.json")
	dbPath := filepath.Join(dir, "tunnel-gate.db")

	// Seed a legacy apps.json with 1 existing app to test auto-migration.
	legacy := stateFile{
		Apps: []App{{
			ID:         "legacy-1",
			Name:       "legacy-app",
			SecretHash: hashSecret("legacy-secret"),
			Domains:    []string{"legacy.example.org"},
			TCPPorts:   []PortRange{{15400, 15400}},
			CreatedAt:  1000,
			UpdatedAt:  1000,
		}},
	}
	b, _ := json.Marshal(legacy)
	if err := os.WriteFile(appsJSON, b, 0o600); err != nil {
		t.Fatal(err)
	}

	db, err := openDB(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := newServer("127.0.0.1:0", "127.0.0.1:0", appsJSON, "break-glass-tok", "tunnelgate.example.com", log)
	s.defaultDomain = "trytunnelgate.example.com"
	s.fwTCP = []PortRange{{10000, 10050}}
	s.fwUDP = []PortRange{{10000, 10050}}
	s.audit = newAuditLog("")
	if err := s.attachDB(db, appsJSON, false); err != nil {
		t.Fatal(err)
	}
	h := s.controlRoutes()

	do := func(method, target, body string, hdrs map[string]string, ck *http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = bytes.NewBufferString(body)
		}
		req := httptest.NewRequest(method, target, rdr)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		if ck != nil {
			req.AddCookie(ck)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Setup required on empty users table.
	r := do("GET", "/api/auth/me", "", nil, nil)
	if r.Code != 200 || !strings.Contains(r.Body.String(), `"setupRequired":true`) {
		t.Fatalf("expected setupRequired=true, got %d %s", r.Code, r.Body.String())
	}

	// First admin setup adopts legacy-app.
	csrf := map[string]string{"X-Requested-With": "tunnel-gate"}
	r = do("POST", "/api/auth/setup", `{"username":"admin","email":"a@example.com","password":"password123"}`, csrf, nil)
	if r.Code != 201 {
		t.Fatalf("setup failed: %d %s", r.Code, r.Body.String())
	}
	var adminCookie *http.Cookie
	for _, c := range r.Result().Cookies() {
		if c.Name == sessionCookieName {
			adminCookie = c
		}
	}
	if adminCookie == nil {
		t.Fatal("missing session cookie after setup")
	}

	// Second setup must fail.
	if r := do("POST", "/api/auth/setup", `{"username":"evil","password":"password123"}`, csrf, nil); r.Code != 403 {
		t.Fatalf("expected 403 on second setup, got %d", r.Code)
	}

	// Cookie mutation without CSRF header must fail.
	if r := do("POST", "/api/admin/invites", `{"label":"x"}`, nil, adminCookie); r.Code != 403 {
		t.Fatalf("expected 403 without CSRF header, got %d", r.Code)
	}

	// Verify legacy app migrated & still authenticates via app secret.
	r = do("GET", "/api/apps", "", csrf, adminCookie)
	if r.Code != 200 || !strings.Contains(r.Body.String(), "legacy-app") {
		t.Fatalf("expected legacy-app in admin list, got %d %s", r.Code, r.Body.String())
	}
	r = do("GET", "/api/me", "", map[string]string{"X-Tunnel-App": "legacy-1", "Authorization": "Bearer legacy-secret"}, nil)
	if r.Code != 200 {
		t.Fatalf("migrated legacy app auth failed: %d %s", r.Code, r.Body.String())
	}

	// Create single-use invite; signup without invite fails, with invite succeeds, reuse fails.
	r = do("POST", "/api/admin/invites", `{"label":"alice","maxUses":1}`, csrf, adminCookie)
	if r.Code != 201 {
		t.Fatalf("create invite failed: %d %s", r.Code, r.Body.String())
	}
	var invResp struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(r.Body.Bytes(), &invResp)
	if invResp.Code == "" {
		t.Fatal("empty invite code")
	}
	if r := do("POST", "/api/auth/signup", `{"username":"alice","password":"password123"}`, csrf, nil); r.Code != 403 {
		t.Fatalf("expected 403 signup without invite, got %d", r.Code)
	}
	r = do("POST", "/api/auth/signup", `{"username":"alice","password":"password123","inviteCode":"`+invResp.Code+`"}`, csrf, nil)
	if r.Code != 201 {
		t.Fatalf("alice signup failed: %d %s", r.Code, r.Body.String())
	}
	var aliceCookie *http.Cookie
	for _, c := range r.Result().Cookies() {
		if c.Name == sessionCookieName {
			aliceCookie = c
		}
	}
	if r := do("POST", "/api/auth/signup", `{"username":"bob","password":"password123","inviteCode":"`+invResp.Code+`"}`, csrf, nil); r.Code != 403 {
		t.Fatalf("expected 403 on exhausted invite, got %d", r.Code)
	}

	// Alice cannot access admin endpoints or legacy-app.
	if r := do("GET", "/api/admin/users", "", csrf, aliceCookie); r.Code != 403 {
		t.Fatalf("expected 403 for alice on /api/admin/users, got %d", r.Code)
	}
	if r := do("GET", "/api/apps/legacy-1", "", csrf, aliceCookie); r.Code != 404 {
		t.Fatalf("expected 404 for alice reading legacy-app, got %d", r.Code)
	}

	// Alice cannot request explicit ports, CAN auto-allocate up to quota (3).
	if r := do("POST", "/api/apps", `{"name":"alice-bad","tcpPorts":["10005"]}`, csrf, aliceCookie); r.Code != 403 {
		t.Fatalf("expected 403 for alice explicit port, got %d", r.Code)
	}
	r = do("POST", "/api/apps", `{"name":"alice-web","allocateTcp":2,"allocateUdp":1}`, csrf, aliceCookie)
	if r.Code != 201 {
		t.Fatalf("alice create app failed: %d %s", r.Code, r.Body.String())
	}
	var aliceApp struct {
		App appView `json:"app"`
	}
	_ = json.Unmarshal(r.Body.Bytes(), &aliceApp)
	if len(aliceApp.App.Domains) != 1 || aliceApp.App.Domains[0] != "alice-web.trytunnelgate.example.com" {
		t.Fatalf("unexpected alice domain: %+v", aliceApp.App.Domains)
	}
	// 4th port rejected.
	if r := do("POST", "/api/apps/"+aliceApp.App.ID+"/ports", `{"protocol":"tcp"}`, csrf, aliceCookie); r.Code != 403 {
		t.Fatalf("expected 403 on alice 4th port, got %d %s", r.Code, r.Body.String())
	}

	// Personal API token works without CSRF header and revokes cleanly.
	r = do("POST", "/api/tokens", `{"name":"cli"}`, csrf, aliceCookie)
	if r.Code != 201 {
		t.Fatalf("create PAT failed: %d %s", r.Code, r.Body.String())
	}
	var patResp struct {
		Token  string       `json:"token"`
		Record APITokenView `json:"record"`
	}
	_ = json.Unmarshal(r.Body.Bytes(), &patResp)
	patHdr := map[string]string{"Authorization": "Bearer " + patResp.Token}
	if r := do("GET", "/api/apps", "", patHdr, nil); r.Code != 200 || strings.Contains(r.Body.String(), "legacy-app") || !strings.Contains(r.Body.String(), "alice-web") {
		t.Fatalf("PAT scoping failed: %d %s", r.Code, r.Body.String())
	}
	if r := do("DELETE", "/api/tokens/"+patResp.Record.ID, "", patHdr, nil); r.Code != 200 {
		t.Fatalf("PAT delete failed: %d %s", r.Code, r.Body.String())
	}
	if r := do("GET", "/api/apps", "", patHdr, nil); r.Code != 401 {
		t.Fatalf("expected 401 after PAT revoke, got %d", r.Code)
	}

	// Break-glass admin token still works on admin endpoints.
	bg := map[string]string{"Authorization": "Bearer break-glass-tok"}
	if r := do("GET", "/api/info", "", bg, nil); r.Code != 200 {
		t.Fatalf("break-glass /api/info failed: %d %s", r.Code, r.Body.String())
	}

	// Admin cannot suspend or demote themselves (or the last enabled admin).
	if r := do("PATCH", "/api/admin/users/"+createdAdminID(t, s), `{"disabled":true}`, csrf, adminCookie); r.Code != 400 {
		t.Fatalf("expected 400 preventing admin self-suspend, got %d: %s", r.Code, r.Body.String())
	}

	// Audit log stored in SQLite supports filter, search, sort, and pagination with zero leaked secrets.
	page1 := s.audit.queryFiltered(auditFilter{Limit: 2, Offset: 0, Sort: "oldest"})
	page2 := s.audit.queryFiltered(auditFilter{Limit: 2, Offset: 2, Sort: "oldest"})
	if page1.Total < 4 || len(page1.Events) != 2 || len(page2.Events) != 2 || len(page1.Actions) == 0 {
		t.Fatalf("unexpected paginated audit result: total=%d p1=%d p2=%d actions=%v", page1.Total, len(page1.Events), len(page2.Events), page1.Actions)
	}
	searched := s.audit.queryFiltered(auditFilter{Query: "alice", Limit: 50})
	if len(searched.Events) == 0 {
		t.Fatalf("expected search for alice to match audit events")
	}
	evs := s.audit.query("", "", 50)
	rawEvs, _ := json.Marshal(evs)
	if len(evs) < 4 || strings.Contains(string(rawEvs), "password123") || strings.Contains(string(rawEvs), patResp.Token) {
		t.Fatalf("unexpected audit events: %d %s", len(evs), string(rawEvs))
	}
}

func createdAdminID(t *testing.T, s *Server) string {
	t.Helper()
	u, err := s.getUserByLogin("admin")
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}
