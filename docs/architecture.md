# tunnel-gate Architecture

`tunnel-gate` is a standalone, pure-Go multi-domain reverse tunnel gateway built on `WebSocket + yamux` and paired with **Caddy** for automatic wildcard and on-demand Let's Encrypt TLS. It lets multiple independent applications and hosts share one small public VPS without opening inbound ports on home networks, desktops, or mobile devices.

## 1. End-to-End Topology

```
  Domain Registrar (e.g. DigitalPlat / Namecheap / Porkbun)
    └─ NS delegated to DNS Host (e.g. Cloudflare DNS-only, proxy OFF)
         • example.com, *.example.com   ──▶ <VPS_IP>   (app #1: e.g. phleet)
         • tunnel.example.com           ──▶ <VPS_IP>   (tunnel-gate gateway)
         • hello.com, *.hello.com       ──▶ <VPS_IP>   (app #2: independent)

  ┌──────────────────── Public VPS (e.g. 1 GB Linux VM) ────────────────────┐
  │                                                                         │
  │  Caddy (:80, :443 TCP/UDP)                                              │
  │   • Primary domain wildcard cert via DNS-01 (e.g. Cloudflare plugin)    │
  │   • Any other registered domain: On-Demand TLS (HTTP-01)                │
  │     gated by loopback GET 127.0.0.1:7501/tls-ask?domain=<host>          │
  │   • Strips CF-Connecting-IP before proxying upstream                    │
  │   ├── tunnel.example.com ──▶ tunnel-gate :7501                          │
  │   └── all other domains  ──▶ tunnel-gate :18080                         │
  │                                                                         │
  │  tunnel-gate                                                            │
  │   • :7501  (loopback) admin API (/api/apps), /tls-ask, WSS /connect     │
  │   • :18080 (loopback) HTTP/1.1 + WebSocket vhost router by Host header  │
  │   • 0.0.0.0:<tcpPort> dynamically bound for connected app TCP routes    │
  │   • 0.0.0.0:<udpPort> dynamically bound for connected app UDP routes    │
  └─────────────────────▲───────────────────────────────▲───────────────────┘
                        │ WSS /connect + yamux (:443)   │ WSS /connect + yamux (:443)
                        │ (outbound-only)               │ (outbound-only)
             ┌──────────┴──────────┐         ┌──────────┴──────────┐
             │ tunnel-client (#1)  │         │ tunnel-client (#2)  │
             │ e.g. Windows/Linux  │         │ e.g. another host   │
             │  • phleet / HTTP    │         │  • hello.com / HTTP │
             │  • Postgres TCP     │         │  • Game UDP / TCP   │
             └─────────────────────┘         └─────────────────────┘
```

## 2. Why DNS-Only (Unproxied)?

When a DNS host's reverse proxy (such as Cloudflare's orange cloud) sits in front of the VPS:
- Only HTTP/HTTPS traffic passes through.
- Request body limits (e.g. 100 MB) and idle timeouts apply.
- Raw TCP (PostgreSQL, Redis, SSH) and UDP cannot reach your server.

Switching DNS records to **DNS-only** (gray cloud) keeps the DNS host strictly as a phonebook returning `<VPS_IP>`, so HTTP, HTTPS, WebSockets, raw TCP, and UDP all travel directly to the VPS — while the DNS-01 API still automates wildcard certificate renewal in Caddy.

## 3. Wire Protocol & Stream Multiplexing

Transport: one outbound WebSocket per client at `wss://<panel-host>/connect`, authenticated with:
- `X-Tunnel-App: <app-id>`
- `Authorization: Bearer <app-secret>`

`internal/transport.WSConn` adapts the binary WebSocket into a `net.Conn`, running `hashicorp/yamux` on top (15 s keepalives, 1 MiB stream window).

### 3.1 Session registration
After connecting, the client opens the first `yamux` stream and sends a length-prefixed JSON `ClientHello` declaring:
- `http`: `[{ "domains": ["hello.com", "*.hello.com"], "target": "127.0.0.1:3000" }]`
- `tcp`: `[{ "publicPort": 20001, "target": "127.0.0.1:20001" }]`
- `udp`: `[{ "publicPort": 20501, "target": "127.0.0.1:20501" }]`

`tunnel-gate` validates every domain and port against the app's persisted registration in `apps.json`. On success it replaces any stale session for the same `appId`, binds the requested TCP/UDP listeners, and replies with `ServerAck{ok: true}`. Disconnecting automatically closes all listeners for that app.

### 3.2 Per-connection stream framing
For every incoming HTTP request, TCP connection, or UDP peer session, `tunnel-gate` opens a new `yamux` stream and writes:

```
[4-byte big-endian length][JSON StreamHeader{kind, host, port}]
```

- **`http`**: `httputil.ReverseProxy` dials the stream and speaks standard HTTP/1.1 (supporting streaming bodies, SSE, and WebSocket `101` upgrades natively). `tunnel-client` matches exact host first, then single-level wildcard (`*.domain.tld`), dials the local backend, and bridges raw bytes.
- **`tcp`**: `tunnel-gate` accepts a raw TCP socket on `0.0.0.0:<publicPort>`, sends `StreamHeader{kind:"tcp", port}`, and bridges raw bytes directly to `tunnel-client`'s configured target.
- **`udp`**: `tunnel-gate` tracks per-peer `net.UDPAddr` sessions (60 s idle expiry), opens one `yamux` stream per peer, and frames datagrams as `[2-byte big-endian length][payload]` in both directions.

## 4. Multi-Domain TLS Flow

1. **Primary domain wildcard** (e.g. `example.com` + `*.example.com`): Caddy obtains and renews a wildcard certificate via DNS-01 (no per-subdomain ACME rate limits).
2. **Gateway domain** (e.g. `tunnel.example.com`): dedicated Caddy site block using automatic HTTP-01 TLS, routing directly to `127.0.0.1:7501`.
3. **Any additional app domain** (e.g. `hello.com`, `api.hello.com`): handled by Caddy's `https://` catch-all block with `tls { on_demand }`. Before issuing a cert, Caddy calls `GET http://127.0.0.1:7501/tls-ask?domain=<host>`. Only domains registered to an enabled app return `200 OK`, preventing random scanners from exhausting Let's Encrypt rate limits.

## 5. Subdomains vs Ports for Raw TCP/UDP

- **HTTP/HTTPS/WebSockets** carry the hostname on the wire (`Host` header / TLS SNI), so unlimited domains share port `443`.
- **Plain TCP (PostgreSQL, Redis, MySQL, SSH) and UDP** do **not** carry a hostname on the wire. DNS resolves the friendly hostname to `<VPS_IP>`, and the server only sees `<VPS_IP>:<port>`. Each exposed TCP/UDP service must therefore use a unique public port allocated to its app.

## 6. Security Model & Multi-User Controls

| Boundary | Control |
|---|---|
| Domain separation | `-panel-host` (gateway UI/API/WSS) and its subdomains are blocked from app registrations; auto-assigned apps use `<unique-name>.<default-domain>` (wildcard DNS-01 cert). |
| User auth & sessions | Pure-Go SQLite (`modernc.org/sqlite`, `MaxOpenConns(1)` for minimal RAM), `bcrypt` cost 10, invite-only signup by default (`-allow-signup=false`), `HttpOnly`/`Secure`/`SameSite=Lax` session cookies with CSRF header verification (`X-Requested-With: tunnel-gate`), per-IP login rate limiting. |
| Personal & admin tokens | Scoped `tg_pat_...` personal API tokens (stored SHA-256-hashed) enforce user ownership and quotas (`maxApps: 3`, `maxPorts: 3`, `maxCustomDomains: 2` default). Break-glass `/etc/tunnel-gate/admin_token` remains active for automation. |
| Port pool & standardized ports | Shared pool defaults to `10000-32767` (below Linux's `32768-60999` ephemeral range). Non-admin allocations pick a cryptographically random free port and skip privileged/standardized ports (`<1024`, DBs, SSH, DNS, `3000`, `8080`, etc.). Only admins / `allowSpecificPorts` apps may request pinned ports. |
| Client auth (`/connect`) | Per-app random secret stored only as a SHA-256 hash. Revoking/disabling an app immediately drops its live session and stops TLS renewals. |
| Tenant isolation | `validateHello` rejects any domain or port range not explicitly assigned to that app; `checkConflictsLocked` prevents two apps from registering overlapping domains or ports; users receive `404` on other users' apps. |
| On-Demand TLS gate | `/tls-ask` rejects non-loopback `RemoteAddr` and any request carrying `X-Forwarded-For` or `CF-Connecting-IP`. |
| Header spoofing | Caddy strips `CF-Connecting-IP` on every site block before proxying upstream. |
| Loopback control ports | `:7501` and `:18080` bind `127.0.0.1` only; only Caddy reaches them. |
| Firewall defense-in-depth | Open only `:80/tcp`, `:443/tcp`, `:443/udp`, and the configured TCP/UDP tunnel port ranges in both the cloud security group/NSG and OS firewall (`firewalld`/`ufw`). |

## 7. Trade-offs & Operational Notes

- **Tiny footprint:** `tunnel-gate` + `Caddy` typically add ~30–40 MB RAM total on a 1 GB VPS. On Oracle Linux 9, the default `crashkernel` boot arg reserves ~448 MB of RAM; removing it (if kdump isn't needed) frees nearly half the VM's memory.
- **UDP transport:** length-prefixed UDP over a WebSocket/yamux TCP stream works through strict firewalls with zero extra client setup, but can experience head-of-line blocking under packet loss (fine for DNS/low-rate traffic; high-PPS gaming/VoIP may warrant a native QUIC/UDP transport).
- **Client host availability:** `tunnel-gate` stays up 24/7 on the VPS; an individual app stays reachable as long as its own `tunnel-client` host is online. Run `tunnel-client` as a `systemd` unit (Linux) or `SYSTEM` scheduled task (Windows) for boot persistence.
- **No third-party tunnel binary:** pure Go compiled locally avoids AV false positives occasionally triggered by prebuilt third-party reverse-proxy binaries on Windows.
