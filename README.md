# tunnel-gate

Standalone, pure-Go multi-domain reverse tunnel gateway (HTTP, HTTPS, WebSockets, raw TCP, and UDP) built on `WebSocket + yamux` and paired with Caddy for automatic wildcard and on-demand Let's Encrypt TLS.

Includes a lightweight **embedded Web UI** (React + Tailwind compiled into the Go binary), **SQLite** state storage with automatic `apps.json` migration, **bcrypt** user accounts with invite-only signup, **personal API tokens** (`tg_pat_...`), per-user quotas, separate gateway vs. default app domains (`-default-domain`), and **dynamic random non-standardized port leasing** (`10000-32767`).

Register any app from the Web UI or API, get an isolated `appId` + `secret`, and expose its domains and ports outbound via `tunnel-client` — no inbound home ports, no third-party tunnel SaaS, and zero manual Caddy edits when adding new domains.

## Architecture

See [docs/architecture.md](docs/architecture.md) for the full topology, wire protocol, multi-domain TLS flow, security model, and operational trade-offs.

```
Internet
  ├─ HTTPS / WS (any registered domain) ──▶ Caddy (:80/:443, wildcard DNS-01 + On-Demand TLS)
  │                                            ├── tunnel.<domain> ──▶ tunnel-gate (:7501)
  │                                            └── everything else ──▶ tunnel-gate (:18080)
  ├─ Raw TCP (registered ports) ─────────────────────────────────────▶ tunnel-gate (0.0.0.0:<port>)
  └─ Raw UDP (registered ports) ─────────────────────────────────────▶ tunnel-gate (0.0.0.0:<port>)
                                                                            ▲
                                       WSS /connect (yamux, outbound-only)  │
                                                                            ▼
                                                           tunnel-client (Windows / Linux / macOS / Termux)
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
- `-audit-log` — fallback JSONL audit log path when `-db` is empty (rotates at 5 MiB)

## Client CLI flags
- `-config <path>` — path to `tunnel-client.json`
- `-reload-interval <dur>` — auto-reload polling interval (default `2s`; `0` disables)
- `-whoami` — print this client's `/api/me` config, live stats, and firewall pool and exit
- `-unregister` — call `DELETE /api/me` to remove this client's registration and exit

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
