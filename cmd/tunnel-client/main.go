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
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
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
}

func main() {
	cfgPath := flag.String("config", "tunnel-client.json", "path to JSON config file")
	flag.Parse()

	log := slog.New(slog.NewTextHandler(os.Stdout, nil))
	raw, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Error("read config", "path", *cfgPath, "err", err)
		os.Exit(1)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		log.Error("parse config", "err", err)
		os.Exit(1)
	}
	if cfg.Server == "" || cfg.AppID == "" || cfg.Secret == "" {
		log.Error("config requires server, appId, and secret")
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		start := time.Now()
		err := runOnce(ctx, cfg, log)
		if ctx.Err() != nil {
			return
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
	if err := transport.WriteFrame(reg, transport.ClientHello{HTTP: cfg.HTTP, TCP: cfg.TCP, UDP: cfg.UDP}); err != nil {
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
	log.Info("tunnel connected", "server", cfg.Server, "appId", cfg.AppID, "http", len(cfg.HTTP), "tcp", len(cfg.TCP), "udp", len(cfg.UDP))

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
		target := matchPortTarget(cfg.TCP, hdr.Port)
		if target == "" {
			return
		}
		up, err := net.DialTimeout("tcp", target, 5*time.Second)
		if err != nil {
			log.Debug("tcp dial failed", "port", hdr.Port, "target", target, "err", err)
			return
		}
		transport.Bridge(stream, up)
	case "udp":
		target := matchPortTarget(cfg.UDP, hdr.Port)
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

func matchPortTarget(routes []transport.PortRoute, port int) string {
	for _, rt := range routes {
		if rt.PublicPort == port {
			return rt.Target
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
