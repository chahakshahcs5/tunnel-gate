package tlsmux

import (
	"bytes"
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"
)

func TestPeekClientHelloSNIAndALPN(t *testing.T) {
	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	go func() {
		tc := tls.Client(cConn, &tls.Config{
			ServerName:         "DB-Alice.TryTunnelGate.Example.com",
			NextProtos:         []string{"postgresql", "h2"},
			InsecureSkipVerify: true,
		})
		_ = tc.Handshake()
		_ = tc.Close()
	}()

	info, peeked, isTLS, err := PeekClientHello(sConn, 0, 2*time.Second)
	if err != nil || !isTLS {
		t.Fatalf("PeekClientHello failed: isTLS=%v err=%v", isTLS, err)
	}
	if info.ServerName != "db-alice.trytunnelgate.example.com" {
		t.Fatalf("ServerName = %q", info.ServerName)
	}
	if !info.HasALPN("postgresql") || !info.HasALPN("h2") {
		t.Fatalf("ALPN = %v", info.ALPN)
	}
	if len(peeked) < 50 {
		t.Fatalf("expected >=50 peeked bytes, got %d", len(peeked))
	}
}

func TestPeekFragmentedAndNonTLS(t *testing.T) {
	// Fragment a raw HTTP GET -> isTLS=false and replay returns exact bytes.
	c1, s1 := net.Pipe()
	go func() {
		_, _ = c1.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
		_ = c1.Close()
	}()
	_, peeked, isTLS, err := PeekClientHello(s1, 0, time.Second)
	if err != nil || isTLS {
		t.Fatalf("expected non-TLS, got isTLS=%v err=%v", isTLS, err)
	}
	rc := NewReplayConn(s1, peeked)
	buf := make([]byte, 5)
	if _, err := rc.Read(buf); err != nil || string(buf) != "GET /" {
		t.Fatalf("replay mismatch: %q err=%v", buf, err)
	}
	_ = s1.Close()

	// Construct a tiny ClientHello split across 2 TLS records.
	c2, s2 := net.Pipe()
	defer s2.Close()
	c3, s3 := net.Pipe()
	go func() {
		tc := tls.Client(c3, &tls.Config{
			ServerName:         "ssh-bob.example.com",
			NextProtos:         []string{"tg-tcp"},
			InsecureSkipVerify: true,
		})
		_ = tc.Handshake()
		_ = tc.Close()
	}()
	_, rawHello, ok, err := PeekClientHello(s3, 0, time.Second)
	_ = s3.Close()
	_ = c3.Close()
	if err != nil || !ok {
		t.Fatalf("capture failed: ok=%v err=%v", ok, err)
	}
	hsBody := rawHello[5:]
	mid := len(hsBody) / 2
	var frag bytes.Buffer
	rec := func(part []byte) {
		frag.Write([]byte{0x16, 0x03, 0x01, byte(len(part) >> 8), byte(len(part))})
		frag.Write(part)
	}
	rec(hsBody[:mid])
	rec(hsBody[mid:])
	go func() {
		_, _ = c2.Write(frag.Bytes())
		_ = c2.Close()
	}()
	info, _, isTLS, err := PeekClientHello(s2, 0, time.Second)
	if err != nil || !isTLS || info.ServerName != "ssh-bob.example.com" || !info.HasALPN("tg-tcp") {
		t.Fatalf("fragmented peek failed: isTLS=%v info=%+v err=%v", isTLS, info, err)
	}
}

func TestFormatProxyProtocolV1(t *testing.T) {
	v4 := string(FormatProxyProtocolV1(
		&net.TCPAddr{IP: net.ParseIP("::ffff:203.0.113.7"), Port: 54321},
		&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 443},
	))
	if v4 != "PROXY TCP4 203.0.113.7 127.0.0.1 54321 443\r\n" {
		t.Fatalf("v4 = %q", v4)
	}
	v6 := string(FormatProxyProtocolV1(
		&net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 12345},
		&net.TCPAddr{IP: net.ParseIP("2001:db8::2"), Port: 443},
	))
	if !strings.HasPrefix(v6, "PROXY TCP6 2001:db8::1 2001:db8::2 12345 443\r\n") {
		t.Fatalf("v6 = %q", v6)
	}
}
