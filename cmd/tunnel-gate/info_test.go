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

func TestSubtractRanges(t *testing.T) {
	pool := []PortRange{{Start: 15400, End: 15410}, {Start: 20000, End: 20005}}
	used := []PortRange{{Start: 15400, End: 15401}, {Start: 15405, End: 15405}, {Start: 20002, End: 20005}}
	got := formatPortRanges(subtractRanges(pool, used))
	want := []string{"15402-15404", "15406-15410", "20000-20001"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, want %v", got, want)
	}
	if p := firstPort(subtractRanges(pool, used)); p != 15402 {
		t.Fatalf("firstPort = %d, want 15402", p)
	}

	// Ensure BindIP-scoped low ports are subtracted before wildcard high ports.
	mixedPool := []PortRange{{Start: 53, End: 53}, {Start: 853, End: 853}, {Start: 10000, End: 10010}}
	mixedUsed := []PortRange{{Start: 10002, End: 10003}, {Start: 53, End: 53, BindIP: "0.0.0.0"}, {Start: 53, End: 53, BindIP: "2001:db8::1"}}
	mixedFree := subtractRanges(mixedPool, mixedUsed)
	if got := strings.Join(formatPortRanges(mixedFree), ","); got != "853,10000-10001,10004-10010" {
		t.Fatalf("mixedFree = %s, want 853,10000-10001,10004-10010", got)
	}
	if p := firstNonReservedPort(mixedFree); p != 10000 {
		t.Fatalf("firstNonReservedPort = %d, want 10000", p)
	}
	if ex, exRange := examplePortAndRange(mixedPool, 20000); ex != 10000 || exRange != "10000-10005" {
		t.Fatalf("examplePortAndRange = (%d, %q), want (10000, \"10000-10005\")", ex, exRange)
	}
	var srv Server
	srv.fwTCP = mixedPool
	if ws := srv.firewallWarnings([]PortRange{{Start: 53, End: 53, BindIP: "0.0.0.0"}, {Start: 53, End: 53, BindIP: "2001:db8::1"}}, nil); len(ws) != 0 {
		t.Fatalf("expected no firewall warning for bound port 53 inside pool, got %v", ws)
	}
}

func TestDocsInfoSelfServiceRotateAndAuditIsolation(t *testing.T) {
	dir := t.TempDir()
	dataPath := filepath.Join(dir, "apps.json")
	auditPath := filepath.Join(dir, "audit.jsonl")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := newServer("127.0.0.1:0", "127.0.0.1:0", dataPath, "admin-tok", "tunnel.example.com", log)
	s.fwTCP = []PortRange{{Start: 15400, End: 15410}, {Start: 20000, End: 20010}}
	s.fwUDP = []PortRange{{Start: 20500, End: 20505}}
	s.audit = newAuditLog(auditPath)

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

	// Create app A with port 3000 (outside firewall pool) -> warning returned.
	rec := do("POST", "/api/apps", `{"name":"app-a","domains":["a.example.com"],"tcpPorts":["3000","15400-15401"]}`, admin)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create app-a: %d %s", rec.Code, rec.Body.String())
	}
	var createdA struct {
		App      appView  `json:"app"`
		Secret   string   `json:"secret"`
		Warnings []string `json:"warnings"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &createdA)
	if len(createdA.Warnings) == 0 || !strings.Contains(createdA.Warnings[0], "3000") {
		t.Fatalf("expected firewall warning for port 3000, got %v", createdA.Warnings)
	}

	// Create app B with self-service domains enabled.
	rec = do("POST", "/api/apps", `{"name":"app-b","domains":["b.example.com"],"allowSelfDomains":true}`, admin)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create app-b: %d %s", rec.Code, rec.Body.String())
	}
	var createdB struct {
		App    appView `json:"app"`
		Secret string  `json:"secret"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &createdB)

	// Public docs must succeed without auth and never leak tenant domains/names.
	for _, p := range []string{"/llms.txt", "/docs", "/openapi.json"} {
		r := do("GET", p, "", nil)
		if r.Code != http.StatusOK {
			t.Fatalf("%s returned %d", p, r.Code)
		}
		if strings.Contains(r.Body.String(), "a.example.com") || strings.Contains(r.Body.String(), "app-a") {
			t.Fatalf("%s leaked tenant data", p)
		}
		if strings.Contains(r.Body.String(), "21000") || strings.Contains(r.Body.String(), "22000") {
			t.Fatalf("%s contained out-of-pool hardcoded example ports", p)
		}
		if !strings.Contains(r.Body.String(), "15400-15405") {
			t.Fatalf("%s missing dynamic in-pool TCP example range", p)
		}
	}

	// Verify /openapi.json covers auth, token, overview, app-port/events, admin paths, security schemes, and access/ephemeral fields.
	specRec := do("GET", "/openapi.json", "", nil)
	var spec struct {
		Components struct {
			SecuritySchemes map[string]any `json:"securitySchemes"`
			Schemas         map[string]any `json:"schemas"`
		} `json:"components"`
		Paths map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(specRec.Body.Bytes(), &spec); err != nil {
		t.Fatalf("parse /openapi.json: %v", err)
	}
	for _, wantPath := range []string{
		"/api/auth/me", "/api/auth/setup", "/api/auth/login", "/api/auth/logout", "/api/auth/signup",
		"/api/overview", "/api/tokens", "/api/tokens/{id}",
		"/api/apps/{id}/events", "/api/apps/{id}/ports", "/api/apps/{id}/ports/{proto}/{port}",
		"/api/admin/users", "/api/admin/users/{id}", "/api/admin/invites", "/api/admin/invites/{id}", "/api/admin/settings",
	} {
		if _, ok := spec.Paths[wantPath]; !ok {
			t.Fatalf("/openapi.json missing path %s", wantPath)
		}
	}
	for _, wantScheme := range []string{"SessionCookie", "UserPAT", "AdminBearer", "AppSecret", "AppID"} {
		if _, ok := spec.Components.SecuritySchemes[wantScheme]; !ok {
			t.Fatalf("/openapi.json missing security scheme %s", wantScheme)
		}
	}
	for _, wantSchema := range []string{"AccessInput", "AccessView", "AuthMeResponse", "UserWithUsage", "Invite", "GatewaySettings", "PortAllocateInput", "OverviewResponse"} {
		if _, ok := spec.Components.Schemas[wantSchema]; !ok {
			t.Fatalf("/openapi.json missing schema %s", wantSchema)
		}
	}
	if !strings.Contains(specRec.Body.String(), `"ephemeral"`) {
		t.Fatal("/openapi.json missing ephemeral field")
	}

	// /api/info requires admin and computes free/suggested ports + warnings.
	if r := do("GET", "/api/info", "", nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauth /api/info, got %d", r.Code)
	}
	r := do("GET", "/api/info", "", admin)
	if r.Code != http.StatusOK {
		t.Fatalf("/api/info: %d %s", r.Code, r.Body.String())
	}
	var info struct {
		SuggestedTCPPort int      `json:"suggestedTcpPort"`
		SuggestedUDPPort int      `json:"suggestedUdpPort"`
		Warnings         []string `json:"warnings"`
	}
	_ = json.Unmarshal(r.Body.Bytes(), &info)
	if info.SuggestedTCPPort != 15402 || info.SuggestedUDPPort != 20500 {
		t.Fatalf("unexpected suggested ports: %+v", info)
	}
	if len(info.Warnings) == 0 {
		t.Fatal("expected warning in /api/info")
	}

	// Client self-service isolation.
	authA := map[string]string{"X-Tunnel-App": createdA.App.ID, "Authorization": "Bearer " + createdA.Secret}
	authB := map[string]string{"X-Tunnel-App": createdB.App.ID, "Authorization": "Bearer " + createdB.Secret, "Content-Type": "application/json"}

	r = do("GET", "/api/me", "", authA)
	if r.Code != http.StatusOK || strings.Contains(r.Body.String(), createdA.Secret) {
		t.Fatalf("/api/me bad response or leaked secret: %d %s", r.Code, r.Body.String())
	}
	r = do("GET", "/api/me/config", "", authA)
	if r.Code != http.StatusOK || !strings.Contains(r.Body.String(), "<YOUR_SECRET>") {
		t.Fatalf("/api/me/config: %d %s", r.Code, r.Body.String())
	}
	// app-a does not have allowSelfDomains -> 403.
	if r := do("PATCH", "/api/me/domains", `{"domains":["x.example.com"]}`, authA); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for app-a self domains, got %d", r.Code)
	}
	// app-b has allowSelfDomains -> 200 for new domain, 409 for app-a's domain.
	if r := do("PATCH", "/api/me/domains", `{"domains":["a.example.com"]}`, authB); r.Code != http.StatusConflict {
		t.Fatalf("expected 409 conflict on app-a domain, got %d", r.Code)
	}
	if r := do("PATCH", "/api/me/domains", `{"domains":["b.example.com","b2.example.com"]}`, authB); r.Code != http.StatusOK {
		t.Fatalf("expected 200 updating app-b domains, got %d: %s", r.Code, r.Body.String())
	}

	// /api/me/events for app-a must not include app-b events.
	r = do("GET", "/api/me/events", "", authA)
	if r.Code != http.StatusOK || strings.Contains(r.Body.String(), createdB.App.ID) {
		t.Fatalf("app-a events leaked app-b: %d %s", r.Code, r.Body.String())
	}

	// Rotate app-a secret -> old secret immediately stops working.
	r = do("POST", "/api/apps/"+createdA.App.ID+"/rotate-secret", "", admin)
	if r.Code != http.StatusOK {
		t.Fatalf("rotate-secret: %d %s", r.Code, r.Body.String())
	}
	var rot struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(r.Body.Bytes(), &rot)
	if rot.Secret == "" || rot.Secret == createdA.Secret {
		t.Fatal("expected a new rotated secret")
	}
	if r := do("GET", "/api/me", "", authA); r.Code != http.StatusUnauthorized {
		t.Fatalf("expected old secret rejected with 401, got %d", r.Code)
	}
	authA2 := map[string]string{"X-Tunnel-App": createdA.App.ID, "Authorization": "Bearer " + rot.Secret}
	if r := do("GET", "/api/me", "", authA2); r.Code != http.StatusOK {
		t.Fatalf("expected new secret accepted, got %d", r.Code)
	}

	// /api/audit reloads from JSONL and never contains raw secrets.
	reloaded := newAuditLog(auditPath)
	evs := reloaded.query("", "", 100)
	if len(evs) < 4 {
		t.Fatalf("expected >=4 persisted audit events, got %d", len(evs))
	}
	rawAudit, _ := json.Marshal(evs)
	if strings.Contains(string(rawAudit), createdA.Secret) || strings.Contains(string(rawAudit), rot.Secret) || strings.Contains(string(rawAudit), "admin-tok") {
		t.Fatal("audit log leaked a secret")
	}

	// /metrics requires admin.
	if r := do("GET", "/metrics", "", nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on /metrics, got %d", r.Code)
	}
	if r := do("GET", "/metrics", "", admin); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), "tunnelgate_apps_total 2") {
		t.Fatalf("unexpected /metrics: %d %s", r.Code, r.Body.String())
	}

	// Self-unregister app-b -> deletes only app-b, frees its domains, leaves app-a intact.
	if r := do("DELETE", "/api/me", "", authB); r.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE /api/me, got %d: %s", r.Code, r.Body.String())
	}
	if r := do("GET", "/api/me", "", authB); r.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after self-unregister, got %d", r.Code)
	}
	if r := do("GET", "/api/me", "", authA2); r.Code != http.StatusOK {
		t.Fatalf("app-a should remain intact after app-b unregisters, got %d", r.Code)
	}

	// Self-service port updates via PATCH /api/me.
	authA2JSON := map[string]string{"X-Tunnel-App": createdA.App.ID, "Authorization": "Bearer " + rot.Secret, "Content-Type": "application/json"}
	// app-a does not have allowSelfPorts -> 403.
	if r := do("PATCH", "/api/me", `{"tcpPorts":["20000"]}`, authA2JSON); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on PATCH /api/me tcpPorts without allowSelfPorts, got %d", r.Code)
	}
	// Enable allowSelfPorts with maxSelfPorts=3 on app-c.
	recC := do("POST", "/api/apps", `{"name":"app-c","domains":["c.example.com"],"allowSelfPorts":true,"maxSelfPorts":3}`, admin)
	if recC.Code != http.StatusCreated {
		t.Fatalf("create app-c: %d %s", recC.Code, recC.Body.String())
	}
	var createdC struct {
		App    appView `json:"app"`
		Secret string  `json:"secret"`
	}
	_ = json.Unmarshal(recC.Body.Bytes(), &createdC)
	authC := map[string]string{"X-Tunnel-App": createdC.App.ID, "Authorization": "Bearer " + createdC.Secret, "Content-Type": "application/json"}

	// /api/me reveals free/suggested ports when allowSelfPorts=true (without leaking app-a name).
	rMeC := do("GET", "/api/me", "", authC)
	if rMeC.Code != http.StatusOK || !strings.Contains(rMeC.Body.String(), `"suggestedTcpPort":15402`) || strings.Contains(rMeC.Body.String(), "app-a") {
		t.Fatalf("unexpected /api/me for app-c: %d %s", rMeC.Code, rMeC.Body.String())
	}
	// Reject out-of-pool port 3000.
	if r := do("PATCH", "/api/me", `{"tcpPorts":["3000"]}`, authC); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for out-of-pool port 3000, got %d: %s", r.Code, r.Body.String())
	}
	// Reject exceeding maxSelfPorts (4 > 3).
	if r := do("PATCH", "/api/me", `{"tcpPorts":["20000-20003"]}`, authC); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 exceeding maxSelfPorts, got %d: %s", r.Code, r.Body.String())
	}
	// Reject overlapping app-a port 15400.
	if r := do("PATCH", "/api/me", `{"tcpPorts":["15400"]}`, authC); r.Code != http.StatusConflict {
		t.Fatalf("expected 409 conflict on app-a port 15400, got %d: %s", r.Code, r.Body.String())
	}
	// Succeed with valid in-pool ports within cap (2 TCP + 1 UDP = 3).
	if r := do("PATCH", "/api/me", `{"tcpPorts":["20000-20001"],"udpPorts":["20500"]}`, authC); r.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid PATCH /api/me ports, got %d: %s", r.Code, r.Body.String())
	}
	// Domains still blocked because allowSelfDomains is false on app-c.
	if r := do("PATCH", "/api/me", `{"domains":["evil.example.com"]}`, authC); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on PATCH /api/me domains without allowSelfDomains, got %d", r.Code)
	}
}
