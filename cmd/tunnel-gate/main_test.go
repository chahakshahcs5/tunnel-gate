package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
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

func testGate(t *testing.T) *Server {
	t.Helper()
	return newServer(
		"127.0.0.1:0",
		"127.0.0.1:0",
		filepath.Join(t.TempDir(), "apps.json"),
		"admin-secret",
		"tunnel.example.com",
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
}

func TestMultiDomainTLSAskAndEndToEndHTTPAndIsolation(t *testing.T) {
	s := testGate(t)
	ctrl := httptest.NewServer(s.controlRoutes())
	defer ctrl.Close()

	postApp := func(body string) (int, map[string]any) {
		req, _ := http.NewRequest(http.MethodPost, ctrl.URL+"/api/apps", bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer admin-secret")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	code, helloResp := postApp(`{"name":"hello","domains":["hello.com","*.hello.com"],"tcpPorts":["20001"],"udpPorts":["20520"]}`)
	if code != 201 {
		t.Fatalf("create hello = %d %v", code, helloResp)
	}
	helloID := helloResp["app"].(map[string]any)["id"].(string)
	helloSecret := helloResp["secret"].(string)

	if code, _ := postApp(`{"name":"dup","domains":["hello.com"]}`); code != 409 {
		t.Fatalf("duplicate domain = %d, want 409", code)
	}

	ask := func(remote, xff, domain string) int {
		r := httptest.NewRequest(http.MethodGet, "/tls-ask?domain="+domain, nil)
		r.RemoteAddr = remote
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		rr := httptest.NewRecorder()
		s.controlRoutes().ServeHTTP(rr, r)
		return rr.Code
	}
	if got := ask("203.0.113.5:1", "", "hello.com"); got != 403 {
		t.Fatalf("non-loopback ask = %d, want 403", got)
	}
	if got := ask("127.0.0.1:1", "", "api.hello.com"); got != 200 {
		t.Fatalf("wildcard ask = %d, want 200", got)
	}
	if got := ask("127.0.0.1:1", "", "a.b.hello.com"); got != 404 {
		t.Fatalf("two-level ask = %d, want 404", got)
	}

	wsURL := "ws" + strings.TrimPrefix(ctrl.URL, "http") + "/connect"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Hijack attempt must fail.
	ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{
			"X-Tunnel-App":  []string{helloID},
			"Authorization": []string{"Bearer " + helloSecret},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sess, _ := yamux.Client(transport.NewWSConn(ws), transport.YamuxConfig())
	badReg, _ := sess.OpenStream()
	_ = transport.WriteFrame(badReg, transport.ClientHello{HTTP: []transport.HTTPRoute{{Domains: []string{"other.example.org"}, Target: "127.0.0.1:8080"}}})
	var badAck transport.ServerAck
	if err := transport.ReadFrame(badReg, &badAck); err != nil || badAck.OK {
		t.Fatalf("expected hijack rejection, got ok=%v err=%v", badAck.OK, err)
	}
	_ = badReg.Close()
	_ = sess.Close()

	// Authorized route connects and proxies HTTP.
	ws2, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{
			"X-Tunnel-App":  []string{helloID},
			"Authorization": []string{"Bearer " + helloSecret},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ws2.Close(websocket.StatusNormalClosure, "done")
	sess2, _ := yamux.Client(transport.NewWSConn(ws2), transport.YamuxConfig())
	defer sess2.Close()

	reg, _ := sess2.OpenStream()
	_ = transport.WriteFrame(reg, transport.ClientHello{HTTP: []transport.HTTPRoute{{Domains: []string{"hello.com", "*.hello.com"}, Target: "127.0.0.1:8080"}}})
	var ack transport.ServerAck
	if err := transport.ReadFrame(reg, &ack); err != nil || !ack.OK {
		t.Fatalf("expected ok ack, got ok=%v ackErr=%q err=%v", ack.OK, ack.Error, err)
	}
	_ = reg.Close()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello-from:"+r.Host)
	}))
	defer backend.Close()
	backendAddr := strings.TrimPrefix(backend.URL, "http://")

	go func() {
		st, err := sess2.AcceptStream()
		if err != nil {
			return
		}
		defer st.Close()
		var hdr transport.StreamHeader
		if err := transport.ReadFrame(st, &hdr); err != nil {
			return
		}
		up, err := net.Dial("tcp", backendAddr)
		if err != nil {
			return
		}
		transport.Bridge(st, up)
	}()

	req := httptest.NewRequest(http.MethodGet, "http://api.hello.com/ping", nil)
	req.Host = "api.hello.com"
	rr := httptest.NewRecorder()
	s.proxy.ServeHTTP(rr, req)
	if rr.Code != 200 || rr.Body.String() != "hello-from:api.hello.com" {
		t.Fatalf("proxy = %d %q", rr.Code, rr.Body.String())
	}

	meReq := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	meReq.Header.Set("X-Tunnel-App", helloID)
	meReq.Header.Set("Authorization", "Bearer "+helloSecret)
	meRec := httptest.NewRecorder()
	s.controlRoutes().ServeHTTP(meRec, meReq)
	if meRec.Code != 200 {
		t.Fatalf("/api/me = %d %s", meRec.Code, meRec.Body.String())
	}
	var me struct {
		Session sessionView `json:"session"`
	}
	if err := json.Unmarshal(meRec.Body.Bytes(), &me); err != nil {
		t.Fatalf("parse /api/me: %v", err)
	}
	if me.Session.HTTPRequests != 1 || me.Session.BytesIn <= 0 || me.Session.BytesOut <= 0 {
		t.Fatalf("expected non-zero http counters in /api/me, got reqs=%d bytesIn=%d bytesOut=%d",
			me.Session.HTTPRequests, me.Session.BytesIn, me.Session.BytesOut)
	}
	if s.totalBytesIn.Load() != me.Session.BytesIn || s.totalBytesOut.Load() != me.Session.BytesOut {
		t.Fatalf("server totals mismatch: in=%d/%d out=%d/%d",
			s.totalBytesIn.Load(), me.Session.BytesIn, s.totalBytesOut.Load(), me.Session.BytesOut)
	}
}
