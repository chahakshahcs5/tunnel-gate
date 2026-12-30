# TunnelGate (`tunnel-gate`)

Standalone, pure-Go multi-domain reverse tunnel gateway (HTTP, HTTPS, WebSockets, TLS SNI+ALPN on `:443`, raw TCP, and UDP) built on `WebSocket + yamux` and paired with Caddy for automatic wildcard and on-demand Let's Encrypt TLS.

Includes a crisp light-theme **embedded Web UI** (React + Tailwind compiled into the Go binary), **SQLite** state storage with automatic `apps.json` migration, **bcrypt** user accounts with invite-only signup, **personal API tokens** (`tg_pat_...`), per-user quotas, separate gateway vs. default app domains (`-default-domain`), **zero-port TLS SNI+ALPN multiplexing on `:443`**, **dual-stack IPv4 + IPv6**, and **dynamic random non-standardized port leasing** (`10000-32767`).

Register any app from the Web UI or API, get an isolated `appId` + `secret`, and expose its domains and ports outbound via `tunnel-client` — no inbound home ports, no third-party tunnel SaaS, and zero manual Caddy edits when adding new domains.

## Documentation

- **[Architecture](docs/architecture.md)** — dual-stack IPv4/IPv6 Mermaid topology, TLS SNI+ALPN sequence diagram, wire protocol, security model
- **[Usage Guide](docs/usage.md)** — step-by-step setup, HTTP/WS, Postgres 17 `:443`, `tunnel-client connect` (SSH / Postgres `<17` / MySQL), legacy ports, tokens, troubleshooting
- **[Limitations & Trade-Offs](docs/limitations.md)** — IPv4 vs IPv6, verified OCI Free Tier `/80` limit, STARTTLS vs direct TLS, UDP-over-TCP, backups & operations
- **Live LLM / Agent Docs:** `GET /llms.txt` (alias `/docs`) and `GET /openapi.json`

## Architecture

See [docs/architecture.md](docs/architecture.md) for the full dual-stack IPv4/IPv6 topology, TLS SNI+ALPN sequence diagrams, wire protocol, OCI IPv6 limits, security model, and operational notes.

```mermaid
flowchart LR
  C["Client (IPv4 / IPv6)"] -->|"TCP :443"| M["tunnel-gate TLS Mux\n(SNI + ALPN Peek)"]
  M -->|"Matched tlsRoutes\n(Postgres 17, Redis TLS, tg-tcp)"| T["tunnel-client\n(Windows / Linux / macOS / Termux)"]
  M -->|"HTTP / h2 / other + PROXY v1"| K["Caddy (:8443)\nDNS-01 + On-Demand TLS"]
  K -->|"panel host"| A["tunnel-gate Control & UI (:7501)"]
  K -->|"app domains"| P["tunnel-gate HTTP Proxy (:18080)"]
  P -->|"yamux http"| T
  C -->|"TCP/UDP :10000-32767"| R["Dual-Stack Raw Pool"]
  R -->|"yamux tcp/udp"| T
```

## Server endpoints

### Public (no auth)
- `GET /healthz` — health + registered/online counts
- `GET /llms.txt` (alias `GET /docs`) — Markdown guide for humans and AI agents (no tenant data)
- `GET /openapi.json` — OpenAPI 3.1 schema
- `GET /` — JSON discovery index

### Tunnel & TLS
- `GET /connect` — WSS tunnel endpoint (`X-Tunnel-App`, `Authorization: Bearer <secret>`)
- `GET /tls-ask?domain=<host>` — loopback-only Caddy `on_demand_tls` gate

### Client self-service (`X-Tunnel-App` + `Authorization: Bearer <app-secret>`)
- `GET /api/me` — own app config, live session stats, gateway firewall pool, warnings (plus free/suggested ports when `allowSelfPorts: true`)
- `PATCH /api/me` — self-update `name`, `domains` (requires `allowSelfDomains: true`), and in-pool non-standardized `tcpPorts`/`udpPorts` (requires `allowSelfPorts: true`, capped by `maxSelfPorts`, default `3`)
- `POST /api/me/ports` — auto-assign 1 random non-standardized TCP/UDP port from the shared firewall pool (explicit `port` is `403` unless `allowSpecificPorts: true`)
- `DELETE /api/me/ports/{proto}/{port}` — release an assigned port back to the shared pool
- `GET /api/me/config` — ready-to-save `tunnel-client.json` template (secret redacted)
- `GET /api/me/events?limit=50` — caller's own recent audit/error events
- `PATCH /api/me/domains` — update own domains (only if admin enabled `allowSelfDomains: true`)
- `DELETE /api/me` — unregister self (deletes app, drops live session, frees domains/ports)

### Web UI, Auth & Personal Tokens (`tg_session` cookie or `Bearer tg_pat_...`)
- `GET /` — embedded React SPA (returns JSON discovery when `Accept: application/json`)
- `GET /api/auth/me`, `POST /api/auth/setup`, `POST /api/auth/login`, `POST /api/auth/logout`, `POST /api/auth/signup`
- `GET /api/overview` — scoped summary counters, quotas, and active sessions
- `GET/POST/DELETE /api/tokens[/{id}]` — create/list/revoke personal `tg_pat_...` API tokens
- `GET/POST/PATCH/DELETE /api/apps[/{id}]` — user-scoped tunnel management (auto-assigned `<name>.<defaultDomain>` when `domains` is omitted; normal users use `allocateTcp`/`allocateUdp` within quotas)
- `POST /api/apps/{id}/ports`, `DELETE /api/apps/{id}/ports/{proto}/{port}`, `GET /api/apps/{id}/events`
- `POST /api/apps/{id}/rotate-secret`, `POST /api/apps/{id}/disconnect`

### Admin (`role: admin` or break-glass `Authorization: Bearer <admin_token>`)
- `GET /api/info` — gateway metadata, firewall pool, used/free/suggested ports, warnings
- `GET /api/sessions` — live tunnels with request/connection/packet/byte/error counters
- `GET /api/audit?app=<id>&action=<name>&limit=100` — filtered audit log (SQLite-backed when `-db` is enabled, rotating `audit.jsonl` otherwise)
- `GET /metrics` — Prometheus text metrics
- `GET/POST/PATCH/DELETE /api/admin/users[/{id}]` — user accounts, roles, quotas, disable/enable
- `GET/POST/DELETE /api/admin/invites[/{id}]` — single- or multi-use invite codes
- `GET/PATCH /api/admin/settings` — toggle open signup and default quotas

### Key server flags
- `-db` — SQLite database path (default `/var/lib/tunnel-gate/tunnel-gate.db`; auto-imports `-data` `apps.json` on first boot; pass empty string for JSON-only mode)
- `-default-domain` — default wildcard domain for auto-assigned app subdomains (separate from `-panel-host`, e.g. `trytunnelgate.example.com`)
- `-allow-signup` — initial default for open signup without invite codes (`false` by default; toggleable in Admin UI)
- `-firewall-tcp-ports` / `-firewall-udp-ports` — comma-separated pre-opened firewall port ranges (recommended: `10000-32767`, safely below Linux's `32768-60999` ephemeral range)
- `-tls-mux-addr` — optional TLS SNI+ALPN mux listen address (e.g. `:443` or staging `:9443`; empty disables mux)
- `-caddy-https-addr` — upstream Caddy HTTPS address for unmatched TLS traffic (default `127.0.0.1:8443`)
- `-caddy-cert-dir` — read-only Caddy certificate directory for TLS `terminate` mode
- `-caddy-proxy-protocol` — prepend HAProxy PROXY protocol v1 header when splicing to Caddy (default `true`, preserves real client IP)
- `-audit-log` — fallback JSONL audit log path when `-db` is empty (rotates at 5 MiB)

## Client CLI flags & subcommands
- `-config <path>` — path to `tunnel-client.json`
- `-reload-interval <dur>` — auto-reload polling interval (default `2s`; `0` disables)
- `-whoami` — print this client's `/api/me` config, live stats, and firewall pool and exit
- `-unregister` — call `DELETE /api/me` to remove this client's registration and exit
- `tunnel-client connect --host <domain> [--port 443] [--alpn tg-tcp] [--listen 127.0.0.1:5432] [--insecure]` — wrap any legacy plaintext TCP client (SSH `ProxyCommand`, Postgres `<17`, MySQL) over port `443` via TLS SNI + ALPN
- `tunnel-client share <port|target> [--server URL] [--token tg_pat_...] [--name my-demo] [--ip-allow CIDR] [--basic-user u --basic-pass p] [--access-token tok]` — quick ephemeral HTTPS tunnel that auto-deletes on `Ctrl+C`

### Zero-port TCP examples (`:443`)

```bash
# PostgreSQL 17+ directly (zero wrapper, zero random port!)
psql "postgresql://USER:PASS@db-alice.example.com:443/DB?sslmode=require&sslnegotiation=direct"

# OpenSSH over port 443 (works behind corporate firewalls)
ssh -o ProxyCommand="tunnel-client connect --host ssh-alice.example.com --alpn tg-tcp" user@ssh-alice.example.com

# Postgres <17 / MySQL / DBeaver local forward over port 443
tunnel-client connect --host db-alice.example.com --alpn tg-tcp --listen 127.0.0.1:5432
```

## Register an app

```bash
curl -sS -X POST https://tunnel.example.com/api/apps \
  -H "Authorization: Bearer $TUNNEL_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "hello",
    "domains": ["hello.com", "www.hello.com"],
    "tcpPorts": ["20001"],
    "udpPorts": ["20501"]
  }' | jq '.clientConfig' > tunnel-client.json

./tunnel-client -config tunnel-client.json
```

Point a DNS-only (unproxied) `A` record for `hello.com` (and `www.hello.com`) to your gateway VPS IP; Caddy automatically issues and renews Let's Encrypt TLS on first request.

## Build & test

```bash
cd web && npm install && npm run typecheck && npm run build && cd ..
go test ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o dist/tunnel-gate-linux-amd64 ./cmd/tunnel-gate
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o dist/tunnel-client-linux-amd64 ./cmd/tunnel-client
go build -trimpath -o dist/tunnel-client.exe ./cmd/tunnel-client
```

## Security notes
- Clients authenticate per app with a SHA-256-hashed secret and can only bind their explicitly registered domains and port ranges.
- `/tls-ask` rejects non-loopback callers and forwarded headers so Caddy only issues certs for registered domains.
- UDP is length-prefixed over the yamux WebSocket session (works through strict TCP-only firewalls; high-PPS gaming/VoIP workloads may prefer a native UDP/QUIC transport).
- Caddy strips `CF-Connecting-IP` before proxying upstream.

## License
MIT
