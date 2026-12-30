// Command tunnel-client connects any local app or host (Windows, Linux,
// macOS, Android/Termux) outbound to tunnel-gate over WSS + yamux, exposing
// HTTP/WS domains, raw TCP ports, and UDP ports without open inbound ports.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"

	"tunnel-gate/internal/transport"
)

type Config struct {
	Server string                `json:"server"`
	AppID  string                `json:"appId"`
	Secret string                `json:"secret"`
	HTTP   []transport.HTTPRoute `json:"http,omitempty"`
	TCP    []transport.PortRoute `json:"tcp,omitempty"`
	UDP    []transport.PortRoute `json:"udp,omitempty"`
	TLS    []transport.TLSRoute  `json:"tls,omitempty"`
}

func loadConfigFile(path string) (Config, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, "", err
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Config{}, "", err
	}
	if cfg.Server == "" || cfg.AppID == "" || cfg.Secret == "" {
		return Config{}, "", errors.New("config requires server, appId, and secret")
	}
	return cfg, canonicalConfigKey(cfg), nil
}

func canonicalConfigKey(cfg Config) string {
	httpRoutes := make([]transport.HTTPRoute, len(cfg.HTTP))
	for i, rt := range cfg.HTTP {
		domains := append([]string(nil), rt.Domains...)
		sort.Strings(domains)
		httpRoutes[i] = transport.HTTPRoute{Domains: domains, Target: rt.Target}
	}
	sort.Slice(httpRoutes, func(i, j int) bool {
		di := strings.Join(httpRoutes[i].Domains, ",")
		dj := strings.Join(httpRoutes[j].Domains, ",")
		if di != dj {
			return di < dj
		}
		return httpRoutes[i].Target < httpRoutes[j].Target
	})
	tcpRoutes := sortedPortRoutes(cfg.TCP)
	udpRoutes := sortedPortRoutes(cfg.UDP)
	b, _ := json.Marshal(Config{
		Server: cfg.Server,
		AppID:  cfg.AppID,
		Secret: cfg.Secret,
		HTTP:   httpRoutes,
		TCP:    tcpRoutes,
		UDP:    udpRoutes,
		TLS:    cfg.TLS,
	})
	return string(b)
}

func sortedPortRoutes(in []transport.PortRoute) []transport.PortRoute {
	if len(in) == 0 {
		return nil
	}
	out := append([]transport.PortRoute(nil), in...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].PublicPort != out[j].PublicPort {
			return out[i].PublicPort < out[j].PublicPort
		}
		if out[i].BindIP != out[j].BindIP {
			return out[i].BindIP < out[j].BindIP
		}
		return out[i].Target < out[j].Target
	})
	return out
}

func watchConfig(ctx context.Context, path string, interval time.Duration, initialKey string, onChange func(Config, string)) {
	if interval <= 0 {
		return
	}
	curKey := initialKey
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			next, key, err := loadConfigFile(path)
			if err != nil {
				continue
			}
			if key != curKey {
				curKey = key
				onChange(next, key)
			}
		}
	}
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "connect" {
		if err := runConnectCommand(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "tunnel-client connect: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "share" {
		if err := runShareCommand(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "tunnel-client share: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && isShorthandShareArg(os.Args[1]) {
		shorthand := append([]string{strings.TrimLeft(os.Args[1], "-")}, os.Args[2:]...)
		if err := runShareCommand(shorthand); err != nil {
			fmt.Fprintf(os.Stderr, "tunnel-client share: %v\n", err)
			os.Exit(1)
		}
		return
	}
	cfgPath := flag.String("config", "tunnel-client.json", "path to JSON config file")
	reloadInterval := flag.Duration("reload-interval", 2*time.Second, "poll interval to reload config changes (0 disables)")
	whoami := flag.Bool("whoami", false, "print this client's registered config, live session stats, and firewall pool from /api/me and exit")
	unregister := flag.Bool("unregister", false, "unregister this client via DELETE /api/me (removes app, drops session, frees domains/ports) and exit")
	flag.Parse()

	log := slog.New(slog.NewTextHandler(os.Stdout, nil))
	cfg, cfgKey, err := loadConfigFile(*cfgPath)
	if err != nil {
		log.Error("load config", "path", *cfgPath, "err", err)
		os.Exit(1)
	}
	if *whoami {
		if err := runClientAPI(cfg, http.MethodGet, "/api/me"); err != nil {
			log.Error("whoami failed", "err", err)
			os.Exit(1)
		}
		return
	}
	if *unregister {
		if err := runClientAPI(cfg, http.MethodDelete, "/api/me"); err != nil {
			log.Error("unregister failed", "err", err)
			os.Exit(1)
		}
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var (
		mu       sync.Mutex
		curCfg   = cfg
		cancelFn context.CancelFunc
		reloaded bool
	)
	if *reloadInterval > 0 {
		go watchConfig(ctx, *cfgPath, *reloadInterval, cfgKey, func(next Config, _ string) {
			mu.Lock()
			curCfg = next
			reloaded = true
			fn := cancelFn
			mu.Unlock()
			log.Info("config changed; reloading tunnel", "http", len(next.HTTP), "tcp", len(next.TCP), "udp", len(next.UDP))
			if fn != nil {
				fn()
			}
		})
	}

	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		sessCtx, cancelSess := context.WithCancel(ctx)
		mu.Lock()
		activeCfg := curCfg
		reloaded = false
		cancelFn = cancelSess
		mu.Unlock()

		start := time.Now()
		err := runOnce(sessCtx, activeCfg, log)
		cancelSess()
		if ctx.Err() != nil {
			return
		}
		mu.Lock()
		didReload := reloaded
		cancelFn = nil
		mu.Unlock()
		if didReload {
			backoff = time.Second
			continue
		}
		if time.Since(start) > 60*time.Second {
			backoff = time.Second
		}
		log.Warn("tunnel disconnected; reconnecting", "err", err, "in", backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
	}
}

func runOnce(ctx context.Context, cfg Config, log *slog.Logger) error {
	dialCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	ws, resp, err := websocket.Dial(dialCtx, cfg.Server, &websocket.DialOptions{
		HTTPHeader: http.Header{
			"X-Tunnel-App":  []string{cfg.AppID},
			"Authorization": []string{"Bearer " + cfg.Secret},
		},
	})
	cancel()
	if err != nil {
		if resp != nil {
			return fmt.Errorf("dial %s: %w (http %d)", cfg.Server, err, resp.StatusCode)
		}
		return fmt.Errorf("dial %s: %w", cfg.Server, err)
	}
	ws.SetReadLimit(4 << 20)
	sess, err := yamux.Client(transport.NewWSConn(ws), transport.YamuxConfig())
	if err != nil {
		_ = ws.Close(websocket.StatusInternalError, "yamux")
		return err
	}
	defer sess.Close()
	go func() {
		<-ctx.Done()
		_ = sess.Close()
	}()

	reg, err := sess.OpenStream()
	if err != nil {
		return err
	}
	if err := transport.WriteFrame(reg, transport.ClientHello{HTTP: cfg.HTTP, TCP: cfg.TCP, UDP: cfg.UDP, TLS: cfg.TLS}); err != nil {
		_ = reg.Close()
		return err
	}
	var ack transport.ServerAck
	if err := transport.ReadFrame(reg, &ack); err != nil {
		_ = reg.Close()
		return err
	}
	_ = reg.Close()
	if !ack.OK {
		return errors.New("rejected: " + ack.Error)
	}
	log.Info("tunnel connected", "server", cfg.Server, "appId", cfg.AppID, "http", len(cfg.HTTP), "tcp", len(cfg.TCP), "udp", len(cfg.UDP), "tls", len(cfg.TLS))

	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			return err
		}
		go handleStream(cfg, stream, log)
	}
}

func handleStream(cfg Config, stream *yamux.Stream, log *slog.Logger) {
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(15 * time.Second))
	var hdr transport.StreamHeader
	if err := transport.ReadFrame(stream, &hdr); err != nil {
		return
	}
	_ = stream.SetDeadline(time.Time{})

	switch hdr.Kind {
	case "http":
		target := matchHTTPTarget(cfg.HTTP, hdr.Host)
		if target == "" {
			return
		}
		up, err := net.DialTimeout("tcp", target, 5*time.Second)
		if err != nil {
			log.Debug("http dial failed", "host", hdr.Host, "target", target, "err", err)
			return
		}
		transport.Bridge(stream, up)
	case "tcp":
		target := matchPortTarget(cfg.TCP, hdr.Port, hdr.BindIP)
		if target == "" {
			return
		}
		up, err := net.DialTimeout("tcp", target, 5*time.Second)
		if err != nil {
			log.Debug("tcp dial failed", "port", hdr.Port, "target", target, "err", err)
			return
		}
		transport.Bridge(stream, up)
	case "tls":
		target := matchTLSTarget(cfg.TLS, hdr.Host, hdr.ALPN)
		if target == "" {
			return
		}
		up, err := net.DialTimeout("tcp", target, 5*time.Second)
		if err != nil {
			log.Debug("tls dial failed", "host", hdr.Host, "alpn", hdr.ALPN, "target", target, "err", err)
			return
		}
		transport.Bridge(stream, up)
	case "udp":
		target := matchPortTarget(cfg.UDP, hdr.Port, hdr.BindIP)
		if target == "" {
			return
		}
		up, err := net.DialTimeout("udp", target, 5*time.Second)
		if err != nil {
			log.Debug("udp dial failed", "port", hdr.Port, "target", target, "err", err)
			return
		}
		defer up.Close()
		done := make(chan struct{}, 2)
		go func() {
			buf := make([]byte, 65535)
			for {
				n, err := transport.ReadPacket(stream, buf)
				if err != nil {
					break
				}
				if _, err := up.Write(buf[:n]); err != nil {
					break
				}
			}
			done <- struct{}{}
		}()
		go func() {
			buf := make([]byte, 65535)
			for {
				_ = up.SetReadDeadline(time.Now().Add(60 * time.Second))
				n, err := up.Read(buf)
				if err != nil {
					break
				}
				if err := transport.WritePacket(stream, buf[:n]); err != nil {
					break
				}
			}
			done <- struct{}{}
		}()
		<-done
		_ = up.Close()
		_ = stream.Close()
		<-done
	}
}

func matchHTTPTarget(routes []transport.HTTPRoute, host string) string {
	h := normalizeHost(host)
	for _, rt := range routes {
		for _, d := range rt.Domains {
			if normalizeHost(d) == h {
				return rt.Target
			}
		}
	}
	for _, rt := range routes {
		for _, pattern := range rt.Domains {
			p := normalizeHost(pattern)
			if strings.HasPrefix(p, "*.") {
				suffix := p[1:]
				if strings.HasSuffix(h, suffix) {
					sub := strings.TrimSuffix(h, suffix)
					if sub != "" && !strings.Contains(sub, ".") {
						return rt.Target
					}
				}
			}
		}
	}
	return ""
}

func matchPortTarget(routes []transport.PortRoute, port int, bindIP string) string {
	for _, rt := range routes {
		if rt.PublicPort == port && rt.BindIP == bindIP {
			return rt.Target
		}
	}
	for _, rt := range routes {
		if rt.PublicPort == port && rt.BindIP == "" {
			return rt.Target
		}
	}
	return ""
}

func matchTLSTarget(routes []transport.TLSRoute, host, alpn string) string {
	h := normalizeHost(host)
	a := strings.ToLower(strings.TrimSpace(alpn))
	for pass := 0; pass < 2; pass++ {
		for _, rt := range routes {
			if a != "" && !strings.EqualFold(rt.ALPN, a) {
				continue
			}
			for _, pat := range rt.Domains {
				p := normalizeHost(pat)
				if pass == 0 && p == h {
					return rt.Target
				}
				if pass == 1 && strings.HasPrefix(p, "*.") {
					suffix := p[1:]
					if strings.HasSuffix(h, suffix) {
						sub := strings.TrimSuffix(h, suffix)
						if sub != "" && !strings.Contains(sub, ".") {
							return rt.Target
						}
					}
				}
			}
		}
	}
	return ""
}

func normalizeHost(raw string) string {
	h := strings.TrimSpace(strings.ToLower(raw))
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.TrimSuffix(h, ".")
}

func runClientAPI(cfg Config, method, path string) error {
	u, err := url.Parse(cfg.Server)
	if err != nil {
		return err
	}
	switch u.Scheme {
	case "wss":
		u.Scheme = "https"
	case "ws":
		u.Scheme = "http"
	}
	u.Path = strings.TrimSuffix(u.Path, "/connect") + path
	u.RawQuery = ""
	req, err := http.NewRequest(method, u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Tunnel-App", cfg.AppID)
	req.Header.Set("Authorization", "Bearer "+cfg.Secret)
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var pretty any
	if err := json.Unmarshal(body, &pretty); err == nil {
		if b, err := json.MarshalIndent(pretty, "", "  "); err == nil {
			fmt.Println(string(b))
			return nil
		}
	}
	fmt.Println(strings.TrimSpace(string(body)))
	return nil
}
