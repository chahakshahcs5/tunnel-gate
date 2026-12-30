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
			TCPPorts:   []PortRange{{Start: 15400, End: 15400}},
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
	s.fwTCP = []PortRange{{Start: 10000, End: 10050}}
	s.fwUDP = []PortRange{{Start: 10000, End: 10050}}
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

	// Invite filtering, pagination, counts, and stale purge.
	r = do("POST", "/api/admin/invites", `{"label":"team-beta","maxUses":5,"maxApps":2,"maxPorts":0}`, csrf, adminCookie)
	if r.Code != 201 {
		t.Fatalf("create beta invite failed: %d %s", r.Code, r.Body.String())
	}
	var betaInv struct {
		Code   string     `json:"code"`
		Invite InviteView `json:"invite"`
	}
	_ = json.Unmarshal(r.Body.Bytes(), &betaInv)
	if betaInv.Invite.MaxApps == nil || *betaInv.Invite.MaxApps != 2 || betaInv.Invite.MaxPorts == nil || *betaInv.Invite.MaxPorts != 0 {
		t.Fatalf("expected beta invite maxApps=2 maxPorts=0, got %+v", betaInv.Invite)
	}
	r = do("GET", "/api/admin/invites?limit=1&offset=0", "", csrf, adminCookie)
	if r.Code != 200 {
		t.Fatalf("list invites failed: %d %s", r.Code, r.Body.String())
	}
	var invList struct {
		Invites []InviteView   `json:"invites"`
		Total   int            `json:"total"`
		Counts  map[string]int `json:"counts"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &invList); err != nil {
		t.Fatalf("parse invites: %v", err)
	}
	if len(invList.Invites) != 1 || invList.Total != 2 || invList.Counts["active"] != 1 || invList.Counts["used"] != 1 {
		t.Fatalf("unexpected invite list/counts: %+v", invList)
	}
	r = do("GET", "/api/admin/invites?status=active&q=beta", "", csrf, adminCookie)
	if r.Code != 200 || !strings.Contains(r.Body.String(), "team-beta") || strings.Contains(r.Body.String(), `"alice"`) || !strings.Contains(r.Body.String(), `"maxPorts":0`) {
		t.Fatalf("filtered invites unexpected: %d %s", r.Code, r.Body.String())
	}
	// Sign up with the 2-service / 0-port invite -> user inherits maxApps=2, maxPorts=0 (HTTPS/TLS only).
	r = do("POST", "/api/auth/signup", `{"username":"carol","password":"password123","inviteCode":"`+betaInv.Code+`"}`, csrf, nil)
	if r.Code != 201 {
		t.Fatalf("carol signup failed: %d %s", r.Code, r.Body.String())
	}
	var carolResp struct {
		User User `json:"user"`
	}
	_ = json.Unmarshal(r.Body.Bytes(), &carolResp)
	if carolResp.User.MaxApps != 2 || carolResp.User.MaxPorts != 0 {
		t.Fatalf("expected carol to inherit maxApps=2 maxPorts=0, got %d/%d", carolResp.User.MaxApps, carolResp.User.MaxPorts)
	}
	var carolCookie *http.Cookie
	for _, c := range r.Result().Cookies() {
		if c.Name == sessionCookieName {
			carolCookie = c
		}
	}
	if r := do("POST", "/api/apps", `{"name":"carol-tcp","allocateTcp":1}`, csrf, carolCookie); r.Code != 403 {
		t.Fatalf("expected 403 for 0-port carol allocating tcp, got %d %s", r.Code, r.Body.String())
	}
	// Two different users can both create a service named "api" and get unique <owner>-api.<defaultDomain> hostnames.
	r = do("POST", "/api/apps", `{"name":"api"}`, csrf, aliceCookie)
	if r.Code != 201 || !strings.Contains(r.Body.String(), `"alice-api.trytunnelgate.example.com"`) {
		t.Fatalf("expected alice-api domain, got %d %s", r.Code, r.Body.String())
	}
	r = do("POST", "/api/apps", `{"name":"api"}`, csrf, carolCookie)
	if r.Code != 201 || !strings.Contains(r.Body.String(), `"carol-api.trytunnelgate.example.com"`) {
		t.Fatalf("expected carol-api domain, got %d %s", r.Code, r.Body.String())
	}
	if r := do("DELETE", "/api/admin/invites", "", csrf, adminCookie); r.Code != 400 {
		t.Fatalf("expected 400 on purge without stale=true, got %d", r.Code)
	}
	if r := do("DELETE", "/api/admin/invites?stale=true", "", csrf, adminCookie); r.Code != 200 || !strings.Contains(r.Body.String(), `"deleted":1`) {
		t.Fatalf("expected stale purge deleted=1, got %d %s", r.Code, r.Body.String())
	}

	// Unlimited services (-1) with 0 raw TCP/UDP ports invite.
	r = do("POST", "/api/admin/invites", `{"label":"unlimited-tls","maxUses":1,"maxApps":-1,"maxPorts":0}`, csrf, adminCookie)
	if r.Code != 201 {
		t.Fatalf("create unlimited invite failed: %d %s", r.Code, r.Body.String())
	}
	var unlInv struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(r.Body.Bytes(), &unlInv)
	r = do("POST", "/api/auth/signup", `{"username":"dave","password":"password123","inviteCode":"`+unlInv.Code+`"}`, csrf, nil)
	if r.Code != 201 {
		t.Fatalf("dave signup failed: %d %s", r.Code, r.Body.String())
	}
	var daveCookie *http.Cookie
	for _, c := range r.Result().Cookies() {
		if c.Name == sessionCookieName {
			daveCookie = c
		}
	}
	for _, svc := range []string{"svc1", "svc2", "svc3", "svc4"} {
		if r := do("POST", "/api/apps", `{"name":"`+svc+`"}`, csrf, daveCookie); r.Code != 201 {
			t.Fatalf("expected unlimited user to create %s, got %d %s", svc, r.Code, r.Body.String())
		}
	}
	if r := do("POST", "/api/apps", `{"name":"svc5","allocateTcp":1}`, csrf, daveCookie); r.Code != 403 {
		t.Fatalf("expected 403 for 0-port unlimited user allocating tcp, got %d %s", r.Code, r.Body.String())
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
