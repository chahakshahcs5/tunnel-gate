package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// runConnectCommand implements `tunnel-client connect`: dials a TLS SNI+ALPN
// tunnel route on port 443 and exposes it either over stdin/stdout (OpenSSH
// ProxyCommand) or a local TCP listener (psql, DBeaver, MySQL, Redis, etc.).
func runConnectCommand(args []string) error {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	host := fs.String("host", "", "target tunnel hostname (e.g. ssh-alice.trytunnelgate.example.com)")
	port := fs.Int("port", 443, "gateway TLS port")
	alpn := fs.String("alpn", "tg-tcp", "ALPN protocol name registered on the route")
	listen := fs.String("listen", "", "local TCP listen address (e.g. 127.0.0.1:5432); omit for stdin/stdout ProxyCommand")
	insecure := fs.Bool("insecure", false, "skip TLS certificate verification (for self-signed passthrough backends)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	h := strings.TrimSpace(*host)
	if h == "" {
		return fmt.Errorf("connect requires --host <domain>")
	}
	addr := net.JoinHostPort(h, strconv.Itoa(*port))
	dial := func() (*tls.Conn, error) {
		return tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", addr, &tls.Config{
			ServerName:         h,
			NextProtos:         []string{strings.TrimSpace(*alpn)},
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: *insecure,
		})
	}

	if strings.TrimSpace(*listen) == "" {
		conn, err := dial()
		if err != nil {
			return err
		}
		defer conn.Close()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(conn, os.Stdin)
			_ = conn.CloseWrite()
		}()
		go func() {
			defer wg.Done()
			_, _ = io.Copy(os.Stdout, conn)
			_ = conn.Close()
		}()
		wg.Wait()
		return nil
	}

	ln, err := net.Listen("tcp", strings.TrimSpace(*listen))
	if err != nil {
		return err
	}
	defer ln.Close()
	fmt.Fprintf(os.Stderr, "tunnel-client connect listening on %s -> %s (alpn=%s)\n", ln.Addr(), addr, *alpn)
	for {
		localConn, err := ln.Accept()
		if err != nil {
			return err
		}
		go func(lc net.Conn) {
			defer lc.Close()
			remoteConn, derr := dial()
			if derr != nil {
				fmt.Fprintf(os.Stderr, "dial %s failed: %v\n", addr, derr)
				return
			}
			defer remoteConn.Close()
			done := make(chan struct{}, 2)
			go func() { _, _ = io.Copy(remoteConn, lc); done <- struct{}{} }()
			go func() { _, _ = io.Copy(lc, remoteConn); done <- struct{}{} }()
			<-done
			_ = remoteConn.Close()
			_ = lc.Close()
			<-done
		}(localConn)
	}
}
