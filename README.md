# tunnel-gate

Standalone, pure-Go multi-domain reverse tunnel gateway (HTTP, HTTPS, WebSockets, raw TCP, and UDP) built on `WebSocket + yamux` and paired with Caddy for automatic wildcard and on-demand Let's Encrypt TLS.

Register any app once, get an isolated `appId` + `secret`, and expose its domains and ports outbound via `tunnel-client` — no inbound home ports, no third-party tunnel SaaS, and zero manual Caddy edits when adding new domains.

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
- `GET  /healthz` — health + registered/online counts
- `GET  /connect` — WSS tunnel endpoint (`X-Tunnel-App`, `Authorization: Bearer <secret>`)
- `GET  /tls-ask?domain=<host>` — loopback-only Caddy `on_demand_tls` gate
- `GET/POST/PATCH/DELETE /api/apps[/{id}]` — registration API (`Authorization: Bearer <admin_token>`)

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
go test ./...
GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o dist/tunnel-gate-linux-amd64 ./cmd/tunnel-gate
GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o dist/tunnel-client-linux-amd64 ./cmd/tunnel-client
go build -trimpath -o dist/tunnel-client.exe ./cmd/tunnel-client
```

## Security notes
- Clients authenticate per app with a SHA-256-hashed secret and can only bind their explicitly registered domains and port ranges.
- `/tls-ask` rejects non-loopback callers and forwarded headers so Caddy only issues certs for registered domains.
- UDP is length-prefixed over the yamux WebSocket session (works through strict TCP-only firewalls; high-PPS gaming/VoIP workloads may prefer a native UDP/QUIC transport).
- Caddy strips `CF-Connecting-IP` before proxying upstream.

## License
MIT
