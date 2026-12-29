package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tunnel-gate/internal/transport"
)

func TestCanonicalConfigKeyIgnoresOrder(t *testing.T) {
	a := Config{
		Server: "wss://tunnel.example.com/connect",
		AppID:  "app1",
		Secret: "sec",
		HTTP:   []transport.HTTPRoute{{Domains: []string{"b.example.com", "a.example.com"}, Target: "127.0.0.1:8080"}},
		TCP:    []transport.PortRoute{{PublicPort: 15401, Target: "127.0.0.1:15401"}, {PublicPort: 15400, Target: "127.0.0.1:15400"}},
		UDP:    []transport.PortRoute{{PublicPort: 20501, Target: "127.0.0.1:20501"}, {PublicPort: 20500, Target: "127.0.0.1:20500"}},
	}
	b := Config{
		Server: "wss://tunnel.example.com/connect",
		AppID:  "app1",
		Secret: "sec",
		HTTP:   []transport.HTTPRoute{{Domains: []string{"a.example.com", "b.example.com"}, Target: "127.0.0.1:8080"}},
		TCP:    []transport.PortRoute{{PublicPort: 15400, Target: "127.0.0.1:15400"}, {PublicPort: 15401, Target: "127.0.0.1:15401"}},
		UDP:    []transport.PortRoute{{PublicPort: 20500, Target: "127.0.0.1:20500"}, {PublicPort: 20501, Target: "127.0.0.1:20501"}},
	}
	if canonicalConfigKey(a) != canonicalConfigKey(b) {
		t.Fatal("expected canonical config keys to match regardless of slice order")
	}
	b.TCP = b.TCP[:1]
	if canonicalConfigKey(a) == canonicalConfigKey(b) {
		t.Fatal("expected canonical config keys to differ when TCP route is removed")
	}
}

func TestWatchConfigDetectsRouteUpdatesAndIgnoresBrokenJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tunnel-client.json")
	writeCfg := func(c Config) {
		t.Helper()
		b, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	initial := Config{
		Server: "wss://tunnel.example.com/connect",
		AppID:  "app1",
		Secret: "sec",
		TCP:    []transport.PortRoute{{PublicPort: 15400, Target: "127.0.0.1:15400"}},
	}
	writeCfg(initial)
	_, key, err := loadConfigFile(path)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	updates := make(chan Config, 4)
	go watchConfig(ctx, path, 25*time.Millisecond, key, func(next Config, _ string) {
		updates <- next
	})

	// Write temporarily broken JSON — watcher must ignore it.
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case u := <-updates:
		t.Fatalf("unexpected reload on invalid JSON: %+v", u)
	case <-time.After(90 * time.Millisecond):
	}

	// Write valid update with an added UDP route.
	updated := initial
	updated.TCP = append(updated.TCP, transport.PortRoute{PublicPort: 15401, Target: "127.0.0.1:15401"})
	updated.UDP = []transport.PortRoute{{PublicPort: 20500, Target: "127.0.0.1:20500"}}
	writeCfg(updated)

	select {
	case got := <-updates:
		if len(got.TCP) != 2 || len(got.UDP) != 1 || got.UDP[0].PublicPort != 20500 {
			t.Fatalf("unexpected reloaded config: %+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for config reload")
	}
}
