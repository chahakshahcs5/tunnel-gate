package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"tunnel-gate/internal/tlsmux"
	"tunnel-gate/internal/transport"
)

// DefaultALPNForTCP is used by `tunnel-client connect` when wrapping legacy
// plaintext TCP protocols (SSH, Postgres <17, MySQL, etc.) over port 443.
const DefaultALPNForTCP = "tg-tcp"

var reservedHTTPALPNs = map[string]bool{
	"h2":         true,
	"h3":         true,
	"http/1.1":   true,
	"http/1.0":   true,
	"acme-tls/1": true,
}

type cachedCert struct {
	cert    tls.Certificate
	modTime time.Time
}

type certStore struct {
	dir string

	mu    sync.Mutex
	cache map[string]cachedCert
}

func newCertStore(dir string) *certStore {
	return &certStore{dir: strings.TrimSpace(dir), cache: map[string]cachedCert{}}
}

func (cs *certStore) loadForHost(host string) (tls.Certificate, error) {
	if cs == nil || cs.dir == "" {
		return tls.Certificate{}, errors.New("caddy cert directory not configured")
	}
	h := normalizeHost(host)
	candidates := []string{h}
	if i := strings.IndexByte(h, '.'); i > 0 && strings.Contains(h[i+1:], ".") {
		candidates = append(candidates, "wildcard_."+h[i+1:])
	}
	for _, name := range candidates {
		crt := filepath.Join(cs.dir, name, name+".crt")
		key := filepath.Join(cs.dir, name, name+".key")
		st, err := os.Stat(crt)
		if err != nil {
			continue
		}
		cs.mu.Lock()
		if entry, ok := cs.cache[crt]; ok && entry.modTime.Equal(st.ModTime()) {
			cs.mu.Unlock()
			return entry.cert, nil
		}
		cs.mu.Unlock()
		cert, err := tls.LoadX509KeyPair(crt, key)
		if err != nil {
			return tls.Certificate{}, err
		}
		cs.mu.Lock()
		cs.cache[crt] = cachedCert{cert: cert, modTime: st.ModTime()}
		cs.mu.Unlock()
		return cert, nil
	}
	return tls.Certificate{}, fmt.Errorf("no certificate found for %s in %s", h, cs.dir)
}

func normalizeTLSRules(in []TLSRule) ([]TLSRule, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make([]TLSRule, 0, len(in))
	seen := map[string]bool{}
	for _, raw := range in {
		alpn := strings.ToLower(strings.TrimSpace(raw.ALPN))
		if alpn == "" {
			return nil, errors.New("tlsRoutes: alpn is required (e.g. postgresql, redis, tg-tcp)")
		}
		if reservedHTTPALPNs[alpn] {
			return nil, fmt.Errorf("tlsRoutes: alpn %q is reserved for HTTPS/ACME", alpn)
		}
		mode := strings.ToLower(strings.TrimSpace(raw.Mode))
		if mode == "" {
			mode = "terminate"
		}
		if mode != "terminate" && mode != "passthrough" {
			return nil, fmt.Errorf("tlsRoutes: mode must be terminate or passthrough (got %q)", raw.Mode)
		}
		dom := normalizeHost(raw.Domain)
		if dom == "" {
			return nil, errors.New("tlsRoutes: domain is required")
		}
		key := dom + "|" + alpn
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, TLSRule{Domain: dom, ALPN: alpn, Mode: mode})
	}
	return out, nil
}

func (s *Server) findTLSSession(sni string, alpns []string) (*activeSession, transport.TLSRoute, string, bool) {
	h := normalizeHost(sni)
	if h == "" || len(alpns) == 0 {
		return nil, transport.TLSRoute{}, "", false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	// Exact match pass, then single-level wildcard match pass.
	for pass := 0; pass < 2; pass++ {
		for _, as := range s.sessions {
			for _, rt := range as.tlsRoutes {
				alpnMatch := ""
				for _, offered := range alpns {
					if strings.EqualFold(offered, rt.ALPN) {
						alpnMatch = offered
						break
					}
				}
				if alpnMatch == "" {
					continue
				}
				for _, pat := range rt.Domains {
					p := normalizeHost(pat)
					if pass == 0 && p == h {
						return as, rt, alpnMatch, true
					}
					if pass == 1 && strings.HasPrefix(p, "*.") && domainListAllows([]string{p}, h) {
						return as, rt, alpnMatch, true
					}
				}
			}
		}
	}
	return nil, transport.TLSRoute{}, "", false
}

func (s *Server) serveTLSMux(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go s.handleTLSMuxConn(conn)
	}
}

func (s *Server) handleTLSMuxConn(conn net.Conn) {
	defer conn.Close()
	info, peeked, isTLS, err := tlsmux.PeekClientHello(conn, tlsmux.DefaultMaxHelloBytes, tlsmux.DefaultPeekTimeout)
	if isTLS && err == nil {
		if as, rt, matchedALPN, ok := s.findTLSSession(info.ServerName, info.ALPN); ok {
			s.proxyTLSMuxToSession(conn, peeked, info.ServerName, matchedALPN, rt, as)
			return
		}
	}
	// Default path: splice untouched bytes (plus PROXY protocol v1) to Caddy HTTPS.
	s.spliceToCaddy(conn, peeked)
}

func (s *Server) proxyTLSMuxToSession(conn net.Conn, peeked []byte, sni, alpn string, rt transport.TLSRoute, as *activeSession) {
	replay := tlsmux.NewReplayConn(conn, peeked)
	mode := strings.ToLower(strings.TrimSpace(rt.Mode))
	if mode == "" {
		mode = "terminate"
	}

	var clientStream net.Conn = replay
	if mode == "terminate" {
		cert, err := s.certs.loadForHost(sni)
		if err != nil {
			as.recordError("tls terminate cert: " + err.Error())
			s.totalErrors.Add(1)
			s.log.Warn("tls mux cert lookup failed", "sni", sni, "app", as.appName, "err", err)
			return
		}
		tlsConn := tls.Server(replay, &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{alpn},
			MinVersion:   tls.VersionTLS12,
		})
		_ = tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
		if err := tlsConn.Handshake(); err != nil {
			as.recordError("tls handshake: " + err.Error())
			s.totalErrors.Add(1)
			_ = tlsConn.Close()
			return
		}
		_ = tlsConn.SetDeadline(time.Time{})
		clientStream = tlsConn
	}

	stream, err := as.sess.OpenStream()
	if err != nil {
		as.recordError("tls open stream: " + err.Error())
		s.totalErrors.Add(1)
		_ = clientStream.Close()
		return
	}
	if err := transport.WriteFrame(stream, transport.StreamHeader{Kind: "tls", Host: sni, ALPN: alpn}); err != nil {
		_ = stream.Close()
		_ = clientStream.Close()
		as.recordError("tls header: " + err.Error())
		s.totalErrors.Add(1)
		return
	}
	as.tlsConns.Add(1)
	s.totalTCPConns.Add(1)
	transport.BridgeCount(clientStream, &countingConn{Conn: stream, sess: as, srv: s}, nil, nil)
}

func (s *Server) spliceToCaddy(conn net.Conn, peeked []byte) {
	if s.caddyHTTPSAddr == "" {
		return
	}
	up, err := net.DialTimeout("tcp", s.caddyHTTPSAddr, 5*time.Second)
	if err != nil {
		s.totalErrors.Add(1)
		s.log.Warn("dial caddy https failed", "addr", s.caddyHTTPSAddr, "err", err)
		return
	}
	if s.caddyProxyProtocol {
		hdr := tlsmux.FormatProxyProtocolV1(conn.RemoteAddr(), conn.LocalAddr())
		if _, err := up.Write(hdr); err != nil {
			_ = up.Close()
			return
		}
	}
	if len(peeked) > 0 {
		if _, err := up.Write(peeked); err != nil {
			_ = up.Close()
			return
		}
	}
	transport.Bridge(conn, up)
}
