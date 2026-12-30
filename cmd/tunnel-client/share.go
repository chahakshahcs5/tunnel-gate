package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"tunnel-gate/internal/transport"
)

// runShareCommand implements `tunnel-client share <port|target>`: registers a
// temporary ephemeral tunnel with TunnelGate using a personal API token, prints
// the live HTTPS URL, forwards traffic until Ctrl+C, and deletes the tunnel on exit.
func runShareCommand(args []string) error {
	fs := flag.NewFlagSet("share", flag.ContinueOnError)
	server := fs.String("server", os.Getenv("TUNNELGATE_SERVER"), "TunnelGate base URL (e.g. https://tunnelgate.example.com)")
	token := fs.String("token", os.Getenv("TUNNELGATE_TOKEN"), "Personal API token (tg_pat_...) or admin token")
	name := fs.String("name", "", "optional custom subdomain label (auto-generated if omitted)")
	ipAllow := fs.String("ip-allow", "", "optional comma-separated IP/CIDR allowlist")
	basicUser := fs.String("basic-user", "", "optional HTTP Basic Auth username")
	basicPass := fs.String("basic-pass", "", "optional HTTP Basic Auth password")
	accessToken := fs.String("access-token", "", "optional header/query access token (X-TunnelGate-Token)")
	// Allow flags both before AND after the positional target (e.g. `share 3000 --server ... --token ...`).
	var targetRaw string
	var flagArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
			if !strings.Contains(a, "=") && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		if targetRaw == "" {
			targetRaw = a
		} else {
			flagArgs = append(flagArgs, a)
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if targetRaw == "" {
		return errors.New("usage: tunnel-client share <port|host:port|http://...> [--server URL] [--token tg_pat_...]")
	}
	target := normalizeShareTarget(targetRaw)
	srv := strings.TrimRight(strings.TrimSpace(*server), "/")
	if srv == "" {
		return errors.New("missing --server (or TUNNELGATE_SERVER env var)")
	}
	tok := strings.TrimSpace(*token)
	if tok == "" {
		return errors.New("missing --token (or TUNNELGATE_TOKEN env var)")
	}

	payload := map[string]any{"ephemeral": true}
	if strings.TrimSpace(*name) != "" {
		payload["name"] = strings.TrimSpace(*name)
	}
	access := map[string]any{}
	if strings.TrimSpace(*ipAllow) != "" {
		access["ipAllowlist"] = strings.TrimSpace(*ipAllow)
	}
	if strings.TrimSpace(*basicUser) != "" && *basicPass != "" {
		access["basicUser"] = strings.TrimSpace(*basicUser)
		access["basicPass"] = *basicPass
	}
	if strings.TrimSpace(*accessToken) != "" {
		access["token"] = strings.TrimSpace(*accessToken)
	}
	if len(access) > 0 {
		payload["access"] = access
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequest(http.MethodPost, srv+"/api/apps", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("register quick tunnel: %w", err)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("register failed HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var created struct {
		App struct {
			ID      string   `json:"id"`
			Name    string   `json:"name"`
			Domains []string `json:"domains"`
		} `json:"app"`
		Secret       string `json:"secret"`
		ClientConfig struct {
			Server string `json:"server"`
		} `json:"clientConfig"`
	}
	if err := json.Unmarshal(raw, &created); err != nil {
		return err
	}
	if len(created.App.Domains) == 0 || created.Secret == "" {
		return errors.New("server did not return a domain or secret")
	}

	cfg := Config{
		Server: created.ClientConfig.Server,
		AppID:  created.App.ID,
		Secret: created.Secret,
		HTTP:   []transport.HTTPRoute{{Domains: created.App.Domains, Target: target}},
	}
	// Always unregister on exit so ephemeral tunnel disappears right away.
	defer func() {
		_ = runClientAPI(cfg, http.MethodDelete, "/api/me")
		fmt.Fprintln(os.Stderr, "\nQuick tunnel removed.")
	}()

	urlStr := "https://" + created.App.Domains[0]
	fmt.Println("┌──────────────────────────────────────────────────────────")
	fmt.Printf("│  TunnelGate Quick Share (ephemeral)\n")
	fmt.Printf("│  Public URL : %s\n", urlStr)
	fmt.Printf("│  Target     : %s\n", target)
	if len(access) > 0 {
		fmt.Printf("│  Access Gate: enabled\n")
	}
	fmt.Printf("│  Press Ctrl+C to stop and delete this tunnel.\n")
	fmt.Println("└──────────────────────────────────────────────────────────")

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	return runOnce(ctx, cfg, log)
}

func normalizeShareTarget(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimSuffix(s, "/")
	if n, err := strconv.Atoi(s); err == nil && n > 0 && n <= 65535 {
		return fmt.Sprintf("127.0.0.1:%d", n)
	}
	return s
}
