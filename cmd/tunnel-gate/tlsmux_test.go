package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"

	"tunnel-gate/internal/transport"
)

func writeTestSelfSignedCert(t *testing.T, dir, name, dnsName string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(priv)
	sub := filepath.Join(dir, name)
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(sub, name+".crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(filepath.Join(sub, name+".key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
}

func TestTLSMuxTerminateAndCaddyFallbackWithProxyProtocol(t *testing.T) {
	certDir := t.TempDir()
	writeTestSelfSignedCert(t, certDir, "wildcard_.example.com", "*.example.com")

	// Mock Caddy listener captures raw bytes including PROXY protocol v1 line.
	caddyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer caddyLn.Close()
	caddyGot := make(chan string, 1)
	go func() {
		c, aerr := caddyLn.Accept()
		if aerr != nil {
			return
		}
		defer c.Close()
		all, _ := io.ReadAll(c)
		caddyGot <- string(all)
	}()

	s := newServer("127.0.0.1:0", "127.0.0.1:0", filepath.Join(t.TempDir(), "apps.json"), "admin-tok", "panel.example.com", slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.caddyHTTPSAddr = caddyLn.Addr().String()
	s.caddyProxyProtocol = true
	s.certs = newCertStore(certDir)
	ctrl := httptest.NewServer(s.controlRoutes())
	defer ctrl.Close()

	// Create app allowed to use db-alice.example.com with ALPN postgresql.
	req, _ := http.NewRequest(http.MethodPost, ctrl.URL+"/api/apps", bytes.NewBufferString(`{"name":"alice-db","domains":["db-alice.example.com"],"tlsRoutes":[{"domain":"db-alice.example.com","alpn":"postgresql","mode":"terminate"}]}`))
	req.Header.Set("Authorization", "Bearer admin-tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("create app failed: err=%v resp=%v", err, resp)
	}
	var created struct {
		App    appView `json:"app"`
		Secret string  `json:"secret"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&created)
	_ = resp.Body.Close()

	// Connect mock tunnel-client over WSS + yamux advertising TLS route.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	wsURL := "ws" + strings.TrimPrefix(ctrl.URL, "http") + "/connect"
	ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"X-Tunnel-App": []string{created.App.ID}, "Authorization": []string{"Bearer " + created.Secret}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close(websocket.StatusNormalClosure, "done")
	sess, _ := yamux.Client(transport.NewWSConn(ws), transport.YamuxConfig())
	defer sess.Close()
	reg, _ := sess.OpenStream()
	_ = transport.WriteFrame(reg, transport.ClientHello{
		TLS: []transport.TLSRoute{{Domains: []string{"db-alice.example.com"}, ALPN: "postgresql", Mode: "terminate", Target: "127.0.0.1:5432"}},
	})
	var ack transport.ServerAck
	if err := transport.ReadFrame(reg, &ack); err != nil || !ack.OK {
		t.Fatalf("tls route rejected: ok=%v err=%q %v", ack.OK, ack.Error, err)
	}
	_ = reg.Close()

	// Echo server for decrypted TLS stream.
	go func() {
		st, aerr := sess.AcceptStream()
		if aerr != nil {
			return
		}
		defer st.Close()
		var hdr transport.StreamHeader
		if rerr := transport.ReadFrame(st, &hdr); rerr != nil {
			return
		}
		buf := make([]byte, 64)
		n, _ := st.Read(buf)
		_, _ = st.Write([]byte(hdr.Kind + ":" + hdr.Host + ":" + hdr.ALPN + ":" + string(buf[:n])))
	}()

	muxLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer muxLn.Close()
	go s.serveTLSMux(muxLn)

	// 1. ALPN postgresql to db-alice.example.com -> terminated and routed to tunnel-client.
	tc, err := tls.Dial("tcp", muxLn.Addr().String(), &tls.Config{
		ServerName:         "db-alice.example.com",
		NextProtos:         []string{"postgresql"},
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("tls mux dial failed: %v", err)
	}
	_, _ = tc.Write([]byte("PING"))
	out, _ := io.ReadAll(tc)
	_ = tc.Close()
	if string(out) != "tls:db-alice.example.com:postgresql:PING" {
		t.Fatalf("unexpected terminated TLS reply: %q", string(out))
	}

	// 2. Non-matching HTTPS ClientHello -> spliced to mock Caddy with PROXY TCP4 header.
	raw, err := net.Dial("tcp", muxLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = raw.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	_ = raw.Close()
	select {
	case got := <-caddyGot:
		if !strings.HasPrefix(got, "PROXY TCP4 127.0.0.1 ") || !strings.Contains(got, "GET / HTTP/1.1") {
			t.Fatalf("unexpected caddy splice: %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for caddy splice")
	}
}
