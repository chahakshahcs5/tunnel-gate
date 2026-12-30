package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"

	"tunnel-gate/internal/transport"
)

func TestAnonymousQuickShareGuardsAndLifecycle(t *testing.T) {
	dir := t.TempDir()
	db, err := openDB(filepath.Join(dir, "tunnel-gate.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := newServer("127.0.0.1:0", "127.0.0.1:0", filepath.Join(dir, "apps.json"), "adm-tok", "panel.example.com", log)
	s.defaultDomain = "share.example.com"
	s.audit = newAuditLog("")
	if err := s.attachDB(db, "", false); err != nil {
		t.Fatal(err)
	}

	ctrl := httptest.NewServer(s.controlRoutes())
	defer ctrl.Close()

	postShare := func(ip, body string) (int, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, ctrl.URL+"/api/public/share", bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", ip)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	// Disabled by default -> 403.
	if code, _ := postShare("203.0.113.10", `{}`); code != http.StatusForbidden {
		t.Fatalf("expected 403 when allowAnonShare=false, got %d", code)
	}

	// Enable via admin settings API (maxGlobal=1 to verify capacity guard too).
	req, _ := http.NewRequest(http.MethodPatch, ctrl.URL+"/api/admin/settings", bytes.NewBufferString(`{"allowAnonShare":true,"anonMaxGlobal":1,"anonMaxTtlMinutes":30}`))
	req.Header.Set("Authorization", "Bearer adm-tok")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("enable anon settings failed: %v", err)
	}
	_ = resp.Body.Close()

	// Create first anonymous tunnel (attempts to smuggle custom domain/ports must be ignored).
	code, created := postShare("203.0.113.10", `{"domains":["evil.com"],"tcpPorts":["22"],"access":{"token":"secret1234"}}`)
	if code != http.StatusCreated {
		t.Fatalf("expected 201, got %d %v", code, created)
	}
	appMap := created["app"].(map[string]any)
	doms := appMap["domains"].([]any)
	if len(doms) != 1 || !strings.HasSuffix(doms[0].(string), ".share.example.com") || !strings.HasPrefix(doms[0].(string), "quick-") {
		t.Fatalf("unexpected anon domain: %v", doms)
	}
	if _, leaked := appMap["anonIp"]; leaked {
		t.Fatal("anonIp must never be serialized in API responses")
	}
	if appMap["ephemeral"] != true || created["maxTtlMinutes"].(float64) != 30 {
		t.Fatalf("unexpected anon metadata: %v", created)
	}
	appID := appMap["id"].(string)
	secret := created["secret"].(string)

	// Connect WS session so the IP has an ACTIVE tunnel.
	wsURL := "ws" + strings.TrimPrefix(ctrl.URL, "http") + "/connect"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{
			"X-Tunnel-App":  []string{appID},
			"Authorization": []string{"Bearer " + secret},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close(websocket.StatusNormalClosure, "done")
	sess, _ := yamux.Client(transport.NewWSConn(ws), transport.YamuxConfig())
	defer sess.Close()
	reg, _ := sess.OpenStream()
	_ = transport.WriteFrame(reg, transport.ClientHello{HTTP: []transport.HTTPRoute{{Domains: []string{doms[0].(string)}, Target: "127.0.0.1:3000"}}})
	var ack transport.ServerAck
	if err := transport.ReadFrame(reg, &ack); err != nil || !ack.OK {
		t.Fatalf("expected ok ack, got ok=%v ackErr=%q err=%v", ack.OK, ack.Error, err)
	}
	_ = reg.Close()

	// Same IP while active -> 429.
	if code, _ := postShare("203.0.113.10", `{}`); code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for second active anon tunnel from same IP, got %d", code)
	}
	// Different IP while anonMaxGlobal=1 -> 429.
	if code, _ := postShare("203.0.113.11", `{}`); code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 when global anon cap reached, got %d", code)
	}

	// Self-delete via DELETE /api/me clears the slot immediately.
	delReq, _ := http.NewRequest(http.MethodDelete, ctrl.URL+"/api/me", nil)
	delReq.Header.Set("X-Tunnel-App", appID)
	delReq.Header.Set("Authorization", "Bearer "+secret)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil || delResp.StatusCode != 200 {
		t.Fatalf("DELETE /api/me failed: %v", err)
	}
	_ = delResp.Body.Close()

	// New IP can now create a tunnel.
	if code, _ := postShare("203.0.113.11", `{}`); code != http.StatusCreated {
		t.Fatalf("expected 201 after previous anon tunnel removed, got %d", code)
	}
}
