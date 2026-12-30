# TunnelGate

Self-hosted, pure-Go multi-domain reverse tunnel gateway (`HTTP`/`HTTPS`/WebSockets, zero-port TLS SNI+ALPN on `:443`, TCP, and UDP) with an embedded React Web UI, SQLite storage, and automatic Caddy Let's Encrypt TLS.

Expose local apps, databases, SSH, and TCP/UDP services behind NAT or firewalls outbound via `tunnel-client` — no open home router ports, no third-party tunnel SaaS, and no manual Caddy reloads.

---

## Key Features

- **One-command quick tunnels:** `tunnel-client --3000` (anonymous mode when enabled by admin) or `tunnel-client share 3000 --token tg_pat_...` with auto-cleanup on `Ctrl+C`.
- **Zero-port `:443` multiplexing:** Share port `443` across unlimited HTTPS apps **and** TLS-capable services (PostgreSQL 17+, Redis TLS, SSH/legacy DBs via `tunnel-client connect`).
- **Dual-stack IPv4 + IPv6:** Raw TCP/UDP listeners bind `:port` for both IPv4 (`A`) and IPv6 (`AAAA`).
- **Multi-user Web UI (Light & Dark):** SQLite-backed accounts (`bcrypt`), invite-only signup with per-invite quotas (**Tunnels**, **TCP/UDP Ports**, **Custom Domains**), personal API tokens (`tg_pat_...`), searchable/paginated Audit Log, and styled modals.
- **Unique default domains:** Auto-assigns `<owner>-<name>.<defaultDomain>` (single-level wildcard-TLS safe, RFC 1035 ≤ 63 chars) so multiple users can use the same name without colliding.
- **Per-tunnel Access Gate & Offline page:** Optional IP/CIDR allowlist, Basic Auth, or access token, plus an auto-retrying light/dark **Tunnel Offline** page for browsers.
- **LLM & automation ready:** Live `/llms.txt` (alias `/docs`) and OpenAPI 3.1 `/openapi.json` endpoints.

---

## Documentation

- **[Architecture](docs/architecture.md)** — dual-stack Mermaid topology, TLS SNI+ALPN sequence diagram, wire protocol, security model
- **[Usage Guide](docs/usage.md)** — step-by-step setup, Postgres 17 `:443`, `tunnel-client connect`, Access Gate, troubleshooting
- **[Limitations & Trade-Offs](docs/limitations.md)** — IPv4 vs IPv6, OCI Free Tier `/80` limit, STARTTLS vs direct TLS, UDP-over-TCP, backups

---

## Getting Started — Client

### 1. Install `tunnel-client`

**Option A — One-line installer from your gateway (recommended):**  
Downloads the matching binary from [GitHub Releases](https://github.com/chahakshahcs5/tunnel-gate/releases/latest) and saves your gateway URL automatically so you never have to pass `--server`.

- **Linux / macOS:**
  ```bash
  curl -fsSL https://tunnel.example.com/install.sh | sh
  ```
- **Windows (PowerShell):**
  ```powershell
  irm https://tunnel.example.com/install.ps1 | iex
  ```

**Option B — Manual download:**  
Grab the binary for your OS/arch from [Releases](https://github.com/chahakshahcs5/tunnel-gate/releases/latest) and verify against `SHA256SUMS.txt`.

> **Server URL priority order:** `--server` flag → `TUNNELGATE_SERVER` env var → saved config file (`~/.config/tunnel-gate/server`, `~/Library/Application Support/tunnel-gate/server`, or `%APPDATA%\tunnel-gate\server`) → optional build-time `defaultServerURL`.

### 2. Expose a local app

#### Quick anonymous HTTPS tunnel (when enabled by admin)
```bash
tunnel-client --3000
# Equivalents: tunnel-client 3000  |  tunnel-client share 3000
# Override gateway anytime: tunnel-client --3000 --server https://tunnel.example.com
```
- HTTP/HTTPS only on `quick-<hex>.<defaultDomain>`
- Rate-limited, `1` active tunnel per IP, auto-deletes on `Ctrl+C` (or `15s` after disconnect) and expires after the gateway's max TTL

#### Authenticated quick HTTPS tunnel + Access Gate
```bash
tunnel-client share 3000 --token tg_pat_... --name demo
tunnel-client share 3000 --token tg_pat_... --ip-allow 203.0.113.10/32 --basic-user dev --basic-pass s3cr3t
```
*(Or create a `tg_pat_...` personal API token in **Web UI → API & Docs** and set `TUNNELGATE_TOKEN`.)*

#### Persistent tunnel (Web UI or config file)
1. Sign in to `https://tunnel.example.com` and click **New tunnel**.
2. Enter a name (e.g. `my-api`) → gets `https://<username>-my-api.<defaultDomain>` automatically.
3. Download `my-api-tunnel-client.json` (secret is hashed on the server and shown once).
4. Run:
   ```bash
   tunnel-client -config my-api-tunnel-client.json
   ```
   `tunnel-client` auto-reloads edits every `2s` (`-reload-interval`).

### 3. Choose the right exposure mode

| Use case | Best mode | Random port needed? |
| --- | --- | --- |
| Websites, APIs, WebSockets | **HTTPS on `:443`** | No |
| PostgreSQL 17+, Redis TLS (`rediss://`), direct TLS | **TLS SNI+ALPN on `:443`** | No |
| SSH, Postgres `<17`, MySQL, legacy plaintext TCP | **`tunnel-client connect` on `:443`** | No |
| Raw direct TCP clients, UDP (DNS, games, VoIP) | **Auto-assigned TCP/UDP port** (`10000-32767`) | Yes |

### 4. Zero-port `:443` examples

```bash
# PostgreSQL 17+ directly (native direct TLS, zero wrapper)
psql "postgresql://USER:PASS@db-alice.example.com:443/DB?sslmode=require&sslnegotiation=direct"

# OpenSSH over port 443 (works behind strict corporate firewalls)
ssh -o ProxyCommand="tunnel-client connect --host ssh-alice.example.com --alpn tg-tcp" user@ssh-alice.example.com

# Postgres <17 / MySQL / DBeaver local forward over port 443
tunnel-client connect --host db-alice.example.com --alpn tg-tcp --listen 127.0.0.1:5432
```

### 5. Useful client flags
- `-config <path>` — path to `tunnel-client.json` (default `tunnel-client.json`)
- `-reload-interval <dur>` — live config reload interval (default `2s`; `0` disables)
- `-whoami` — print registered config, live session stats, and firewall pool from `/api/me`
- `-unregister` — call `DELETE /api/me` to remove registration and free domains/ports

---

## Getting Started — Self-Hosting the Server

1. Download `tunnel-gate-linux-amd64` (or `tunnel-gate-linux-arm64`) from [Releases](https://github.com/chahakshahcs5/tunnel-gate/releases/latest).
2. Create a break-glass admin token file (`chmod 640`):
   ```bash
   openssl rand -hex 32 | sudo tee /etc/tunnel-gate/admin_token >/dev/null
   ```
3. Point DNS records to your VPS IP (IPv4 `A` **and** IPv6 `AAAA`, DNS-only / unproxied):
   - `tunnel.example.com` → panel, API, WSS `/connect`, `/install.sh`, `/install.ps1`
   - `apps.example.com` and `*.apps.example.com` → default wildcard domain for user tunnels
   - Configure Caddy with DNS-01 wildcard certs for `*.apps.example.com` + On-Demand TLS pointing at `http://127.0.0.1:7501/tls-ask` (with `https_port 8443`, `protocols h1 h2`, and `proxy_protocol` when running `-tls-mux-addr :443`).
4. Run `tunnel-gate` (as a non-root user with `AmbientCapabilities=CAP_NET_BIND_SERVICE` when binding `:443`):
   ```bash
   tunnel-gate \
     -addr 127.0.0.1:7501 \
     -http-addr 127.0.0.1:18080 \
     -db /var/lib/tunnel-gate/tunnel-gate.db \
     -panel-host tunnel.example.com \
     -default-domain apps.example.com \
     -firewall-tcp-ports 10000-32767 \
     -firewall-udp-ports 10000-32767 \
     -tls-mux-addr :443
   ```
5. Open `https://tunnel.example.com` and complete the one-time **Create admin account** form. Once created, `/api/auth/setup` is permanently disabled.
6. Manage signup mode, **anonymous quick tunnels**, default quotas (**Tunnels**, **TCP/UDP Ports**, **Custom Domains**), **anon max concurrent / TTL**, users, and **Invite Codes** from **Admin**.

> **Optional CI tip:** Set a GitHub Actions Repository Variable named `DEFAULT_SERVER_URL` to bake your gateway URL into `tunnel-client-*` binaries built by [`.github/workflows/release.yml`](.github/workflows/release.yml) without hardcoding any domain in source. Self-hosters can still override it with `install.sh` / `install.ps1`, `TUNNELGATE_SERVER`, or `--server`.

### Key server flags

| Flag | Default | Purpose |
| --- | --- | --- |
| `-addr` | `127.0.0.1:7501` | Control API, Web UI, `/tls-ask`, WSS `/connect` |
| `-http-addr` | `127.0.0.1:18080` | HTTP/WS vhost proxy (Caddy forwards here) |
| `-db` | `/var/lib/tunnel-gate/tunnel-gate.db` | SQLite database (auto-imports legacy `-data` `apps.json` on first boot) |
| `-admin-token-file` | `/etc/tunnel-gate/admin_token` | Break-glass admin bearer token |
| `-panel-host` | `tunnel.example.com` | Gateway UI/API/WSS hostname (blocked from tenant registration) |
| `-default-domain` | `""` | Wildcard domain for auto-assigned `<owner>-<name>.<defaultDomain>` URLs |
| `-release-repo` | `chahakshahcs5/tunnel-gate` | GitHub `owner/repo` used by `/install.sh` and `/install.ps1` |
| `-allow-signup` | `false` | Initial default for open signup (editable in Admin UI) |
| `-allow-anon-share` | `false` | Initial default for `POST /api/public/share` (editable in Admin UI) |
| `-firewall-tcp-ports` / `-firewall-udp-ports` | `""` | Pre-opened public port pools (recommended: `10000-32767`) |
| `-tls-mux-addr` | `""` | Optional TLS SNI+ALPN mux address (e.g. `:443`) |
| `-caddy-https-addr` | `127.0.0.1:8443` | Caddy loopback HTTPS address for unmatched TLS traffic |
| `-caddy-cert-dir` | `/caddy/certificates/acme-v02.api.letsencrypt.org-directory` | Read-only Caddy cert directory for `terminate` mode |
| `-caddy-proxy-protocol` | `true` | Send HAProxy PROXY protocol v1 header to preserve real client IP |

---

## Architecture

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

---

## API Overview

Full OpenAPI 3.1 schema: `GET /openapi.json` · Agent guide: `GET /llms.txt` (alias `GET /docs`).

- **Public:** `GET /healthz`, `GET /llms.txt`, `GET /openapi.json`, `GET /install.sh`, `GET /install.ps1`, `POST /api/public/share`
- **Auth & Tokens:** `GET /api/auth/me`, `POST /api/auth/setup|login|logout|signup`, `GET/POST/DELETE /api/tokens[/{id}]`
- **Tunnels (`cookie` + CSRF or `Bearer tg_pat_...`):** `GET /api/overview`, `GET/POST/PATCH/DELETE /api/apps[/{id}]`, `GET /api/apps/{id}/events`, `POST /api/apps/{id}/ports`, `DELETE /api/apps/{id}/ports/{proto}/{port}`, `POST /api/apps/{id}/rotate-secret|disconnect`
- **Client self-service (`X-Tunnel-App` + `Bearer <app-secret>`):** `GET/PATCH/DELETE /api/me`, `GET /api/me/config|events`, `PATCH /api/me/domains`, `POST /api/me/ports`, `DELETE /api/me/ports/{proto}/{port}`
- **Admin:** `GET /api/info|sessions|audit|metrics`, `GET/POST/PATCH/DELETE /api/admin/users[/{id}]`, `GET/POST/DELETE /api/admin/invites[/{id}]` (supports `?q=`, `?status=`, `?limit=`, `?offset=`, and bulk `DELETE ?stale=true`), `GET/PATCH /api/admin/settings`

On Invite Codes and Default Quotas, set `maxApps: -1` for unlimited tunnels and `maxPorts: 0` for HTTPS/TLS-only users (any combination works).

---

## Build & Test

```bash
cd web && npm install && npm run typecheck && npm run build && cd ..
go test ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o dist/tunnel-gate-linux-amd64 ./cmd/tunnel-gate
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o dist/tunnel-client-linux-amd64 ./cmd/tunnel-client
go build -trimpath -o dist/tunnel-client.exe ./cmd/tunnel-client
```

## Security Notes

- Per-app secrets, invite codes, personal tokens (`tg_pat_...`), and Access Gate credentials are hashed at rest (`SHA-256` / `bcrypt`).
- Clients can only bind their explicitly registered domains, `tlsRoutes`, and port ranges.
- `/tls-ask` rejects non-loopback callers and forwarded headers so Caddy only issues certificates for authorized domains.
- Cookie-authenticated mutations require `X-Requested-With: tunnel-gate` (or same-origin `Origin`).
- Anonymous quick tunnels (`POST /api/public/share`) are disabled by default, HTTP/HTTPS-only, rate-limited per IP, capped globally, and auto-expire.
- UDP is length-prefixed over the `yamux` WebSocket session (traverses TCP-only firewalls; high-PPS gaming/VoIP workloads may prefer native UDP/QUIC).

## License

MIT
