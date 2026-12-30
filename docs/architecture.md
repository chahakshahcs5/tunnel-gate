# tunnel-gate Architecture

`tunnel-gate` is a standalone, pure-Go multi-domain, multi-user reverse tunnel gateway built on **`WebSocket + yamux`**, paired with **Caddy** for automatic wildcard/on-demand Let's Encrypt TLS, an **embedded React Web UI**, **SQLite** storage, **TLS SNI + ALPN port-443 multiplexing**, and **dual-stack IPv4 + IPv6** support.

It lets multiple unrelated apps and users share one small public VPS (even a 1 GB RAM Free Tier VM) with zero inbound ports on home networks, desktops, or Android devices.

---

## 1. End-to-End Topology (Dual-Stack IPv4 + IPv6)

```mermaid
flowchart TB
  subgraph DNS["DNS Host (Cloudflare DNS-only — Proxy OFF)"]
    R1["A + AAAA: panel host -> VPS IPv4/IPv6"]
    R2["A + AAAA: default domain & *.default -> VPS IPv4/IPv6"]
    R3["A + AAAA: custom app domains -> VPS IPv4/IPv6"]
  end

  subgraph Clients["Internet Clients"]
    C1["Browser / API / WebSocket\n(IPv4 or IPv6)"]
    C2["Postgres 17 / Redis TLS\n(direct TLS + SNI + ALPN on :443)"]
    C3["Legacy SSH / Postgres <17 / MySQL\nvia tunnel-client connect (:443)"]
    C4["Legacy Direct TCP/UDP\nGames, DNS, older DB URLs"]
  end

  subgraph VPS["Public VPS (1 GB RAM Linux VM — tunnel-gate ~15 MiB RSS)"]
    MUX["tunnel-gate TLS Mux (:443 TCP, dual-stack)\nZero-copy ClientHello peek (SNI + ALPN)"]
    CADDY["Caddy (:80 HTTP-01, :8443 HTTPS w/ PROXY protocol v1)\n• Wildcard DNS-01 certs\n• On-Demand TLS via /tls-ask\n• Strips CF-Connecting-IP"]
    CTRL["tunnel-gate Control / Web UI / WSS\n(127.0.0.1:7501 + SQLite)"]
    HPROXY["tunnel-gate HTTP Proxy\n(127.0.0.1:18080)"]
    RAW["tunnel-gate Dual-Stack Raw Listeners\n(:10000-32767 TCP & UDP)"]
  end

  subgraph Hosts["Client Hosts (Zero Inbound Ports)"]
    H1["tunnel-client #1 (e.g. phleet on Windows)\nHTTP + DB TCP/UDP"]
    H2["tunnel-client #2 (any laptop / server)\nHTTPS + Postgres 17 + SSH"]
  end

  DNS -.-> Clients
  C1 -->|"TCP :443 (h2 / http/1.1)"| MUX
  C2 -->|"TCP :443 (ALPN postgresql/redis)"| MUX
  C3 -->|"TCP :443 (ALPN tg-tcp)"| MUX
  C4 -->|"TCP/UDP :10000-32767"| RAW

  MUX -->|"Unmatched ALPN + PROXY v1\n(preserves real client IP)"| CADDY
  MUX -->|"Matched tlsRoutes\n(terminate or passthrough)"| H2
  CADDY -->|"panel host"| CTRL
  CADDY -->|"all app domains"| HPROXY
  HPROXY -->|"yamux kind=http"| H1
  HPROXY -->|"yamux kind=http"| H2
  RAW -->|"yamux kind=tcp/udp"| H1
  RAW -->|"yamux kind=tcp/udp"| H2
  H1 -.->|"outbound WSS /connect"| CTRL
  H2 -.->|"outbound WSS /connect"| CTRL
```

> **Why DNS-Only (Unproxied)?**
> When a DNS provider's HTTP proxy (orange cloud) sits in front of the VPS, raw TCP/UDP and non-HTTP ALPN protocols are blocked, and body size / idle timeout caps apply. Keeping `A` + `AAAA` **DNS-only** (gray cloud) sends every packet directly to the VPS while still letting Caddy use the DNS API for wildcard DNS-01 certificate renewals.

---

## 2. How Multi-User, Multi-Service Sharing Works (Three Layers)

Plain TCP/UDP carry **no hostname** on the wire, so two tenants cannot blindly share port `5432` or `22` on a single IPv4 address. `tunnel-gate` combines three complementary mechanisms so every client type works cleanly:

| Traffic / Client | Mechanism | Port Needed? | Works on IPv4-only? | Client Wrapper? |
|---|---|---|---|---|
| **Websites / APIs / WebSockets** | HTTP `Host` header + TLS SNI on `:443` | No (`:443`) | Yes | No |
| **Postgres 17+ (`sslnegotiation=direct`), Redis TLS (`rediss://`), custom TLS** | **TLS SNI + ALPN mux on `:443`** (`terminate` or `passthrough`) | **No (`:443`)** | **Yes** | **No** |
| **Standard SSH, Postgres `<17`, MySQL, plaintext TCP** | `tunnel-client connect` wraps TCP in TLS + ALPN (`tg-tcp`) over `:443` | **No (`:443`)** | **Yes** | Yes (`tunnel-client connect`) |
| **Legacy direct DB URLs, DNS (`:53`), game UDP** | Random non-standardized port pool (`10000-32767`, dual-stack IPv4/IPv6) | Yes (`1` per service) | Yes | No |
| **Dedicated IPv6 (when tenancy allows)** | 1 unique IPv6 per app (`AAAA` record) binding native `:22` / `:5432` / `:53` | **No (native ports)** | No (IPv6-capable clients only) | No |

### Verified IPv6 Notes (Oracle Cloud Infrastructure)

- **Dual-stack (`A` + `AAAA`) works out of the box** on Free Tier VMs once VCN `/56`, subnet `/64`, route table `::/0 -> IGW`, NSG IPv6 + ICMPv6 (`type 2` Packet Too Big, `type 128` Echo Request), and VNIC primary IPv6 are enabled. `tunnel-gate` binds `:port` so Go accepts both IPv4 and IPv6 on every TCP/UDP listener.
- **Individual secondary IPv6 vs. flexible `/80` CIDR blocks on OCI:**
  - Every OCI VNIC allows **up to 32 individual secondary IPv6 addresses** directly on Free Tier.
  - OCI also supports assigning contiguous **`/80`–`/128` IPv6 CIDR prefixes** (~281.5 trillion IPs for a `/80`) via `oci network vnic assign-ipv6 --cidr-prefix-length 80` — **however**, Free Tier tenancies default to **`ipv6-flexible-cidrs-allowed-count-per-vcn = 0`** (returning `LimitExceeded` until a service-limit increase is approved).
  - Always keep IPv4 `A` records alongside `AAAA` so IPv4-only networks (offices, hotels, older ISPs, some CI runners) stay reachable.

---

## 3. TLS SNI + ALPN Multiplexing Flow (`-tls-mux-addr :443`)

```mermaid
sequenceDiagram
  autonumber
  participant C as Client (psql / ssh / browser)
  participant M as tunnel-gate TLS Mux (:443)
  participant K as Caddy (:8443)
  participant T as tunnel-client (local host)
  participant S as Local Service (127.0.0.1:5432)

  C->>M: TCP connect + TLS ClientHello (SNI + ALPN)
  Note over M: PeekClientHello reads record header<br/>without decrypting (<=16 KiB, 3s timeout)

  alt Matches registered app tlsRoute (domain + non-HTTP ALPN)
    opt mode == "terminate"
      M-->>C: TLS ServerHello using Caddy's Let's Encrypt cert
      Note over M: Decrypts outer TLS; verifies SNI/ALPN
    end
    M->>T: yamux OpenStream + StreamHeader{kind:"tls", host, alpn}
    T->>S: Dial 127.0.0.1:<targetPort>
    C<<->>S: Bidirectional byte bridge (plaintext if terminate, E2E TLS if passthrough)
  else HTTP/1.1, h2, panel host, ACME, or unmatched ALPN
    M->>K: PROXY TCP4/TCP6 <realClientIP> <dst> <sport> <dport>\r\n
    M->>K: Replay exact ClientHello bytes
    Note over K: Preserves real client IP in X-Forwarded-For
    C<<->>K: Standard Caddy TLS + On-Demand TLS + HTTP/WS routing
  end
```

### Design Safety Details
1. **Reserved ALPN protection:** `http/1.1`, `h2`, `h3`, `http/1.0`, and `acme-tls/1` cannot be registered in `tlsRoutes` — preventing tenants from hijacking web traffic or ACME validation.
2. **Real client IP preservation:** Without HAProxy PROXY protocol v1, Caddy would see `127.0.0.1` for every visitor. `FormatProxyProtocolV1` sends the unwrapped real IPv4 or IPv6 source address to Caddy's built-in `proxy_protocol` listener wrapper (enabled only for `127.0.0.1/32`).
3. **Zero-copy rollback / staged rollout:** `-tls-mux-addr` is empty by default. Deploy and verify on `:9443` first before moving Caddy to `127.0.0.1:8443` and switching `-tls-mux-addr` to `:443`.
4. **Auto-reloaded certificates:** In `terminate` mode, `certStore` reads Caddy's `.crt`/`.key` directory read-only and caches certs keyed by file `mtime`, so Let's Encrypt renewals apply with zero restarts.
5. **Two modes:**
   - `terminate` — gateway terminates TLS with Caddy's trusted cert and forwards plaintext TCP over the authenticated `yamux` tunnel (ideal for Postgres 17 `sslnegotiation=direct`, Redis TLS, and `tunnel-client connect`).
   - `passthrough` — gateway replays `ClientHello` and pipes raw encrypted bytes end-to-end (ideal when the backend manages its own TLS certificate).

---

## 4. Wire Protocol & Stream Framing

Transport: one outbound WebSocket per client at `wss://<panel-host>/connect`, authenticated with:
- `X-Tunnel-App: <app-id>`
- `Authorization: Bearer <app-secret>`

`internal/transport.WSConn` adapts the binary WebSocket into a `net.Conn`, running `hashicorp/yamux` on top (15 s keepalives, 1 MiB stream window).

### 4.1 Session Registration (`ClientHello` / `ServerAck`)
After connecting, `tunnel-client` opens the first `yamux` stream and sends a length-prefixed JSON `ClientHello`:
- `http`: `[{ "domains": ["app.example.com", "*.app.example.com"], "target": "127.0.0.1:3000" }]`
- `tcp`: `[{ "publicPort": 24881, "target": "127.0.0.1:24881" }]`
- `udp`: `[{ "publicPort": 24900, "target": "127.0.0.1:24900" }]`
- `tls`: `[{ "domains": ["db-app.example.com"], "alpn": "postgresql", "mode": "terminate", "target": "127.0.0.1:5432" }]`

`tunnel-gate` validates every domain, port, and `(domain, alpn)` pair against the app's persisted SQLite record. Disconnecting automatically tears down listeners and drops active TLS mux matches.

### 4.2 Per-Connection Stream Framing
```
[4-byte big-endian length][JSON StreamHeader{kind, host, port, alpn}]
```
- **`http`**: `httputil.ReverseProxy` speaks HTTP/1.1 (streaming bodies, SSE, WebSocket upgrades) to the matched host.
- **`tcp`**: raw byte bridge on dual-stack `:<publicPort>`.
- **`udp`**: per-peer `net.UDPAddr` tracking (60 s idle expiry), datagrams framed as `[2-byte length][payload]`.
- **`tls`**: SNI + ALPN routed over shared `:443` with zero port consumption.

---

## 5. Multi-Domain TLS & Separate Control Domain

```mermaid
flowchart LR
  P["panelHost\n(e.g. tunnelgate.example.com)"] -->|"Dedicated HTTP-01 cert"| C1["Web UI / API / WSS /connect\n(Blocked from app registrations)"]
  D["defaultDomain + *.defaultDomain\n(e.g. trytunnelgate.example.com)"] -->|"Wildcard DNS-01 cert"| C2["Auto-assigned <unique-name>.<defaultDomain>"]
  X["custom domain\n(e.g. hello.com)"] -->|"On-Demand TLS via loopback /tls-ask"| C3["Allowed only if registered to enabled app"]
```

- `-panel-host` and its subdomains are **blocked** from app registrations so user apps cannot share cookies/origins with the gateway UI.
- Omitting `domains` on creation automatically assigns `<unique-sanitized-name>.<default-domain>`.

---

## 6. Security Model & Multi-User Controls

| Boundary | Control |
|---|---|
| Domain separation | `-panel-host` (gateway UI/API/WSS) and its subdomains are blocked from app registrations; auto-assigned apps use `<unique-name>.<default-domain>`. |
| User auth & sessions | Pure-Go SQLite (`modernc.org/sqlite`, `MaxOpenConns(1)` for minimal RAM), `bcrypt` cost 10, invite-only signup by default (`-allow-signup=false`), `HttpOnly`/`Secure`/`SameSite=Lax` cookies with CSRF header check (`X-Requested-With: tunnel-gate`), per-IP login rate limiting. |
| Personal & admin tokens | Scoped `tg_pat_...` tokens (SHA-256-hashed) enforce ownership and quotas (`maxApps: 3`, `maxPorts: 3`, `maxCustomDomains: 2` default). Break-glass `/etc/tunnel-gate/admin_token` stays active for automation. |
| Port pool & standardized ports | Shared pool defaults to `10000-32767` (below Linux's `32768-60999` ephemeral range). Non-admin allocations pick a cryptographically random free port and skip privileged/standardized ports (`<1024`, DBs, SSH, DNS, `3000`, `8080`, etc.). Only admins / `allowSpecificPorts` apps may request pinned ports. |
| TLS mux isolation | `validateHello` requires every `(domain, alpn)` pair in `ClientHello.TLS` to match the app's persisted `tlsRoutes`, blocks reserved HTTP/ACME ALPNs, and prevents two apps from registering the same `(domain, alpn)`. |
| Client auth (`/connect`) | Per-app random secret stored only as a SHA-256 hash. Revoking/disabling an app immediately drops its live session and stops TLS renewals. |
| On-Demand TLS gate | `/tls-ask` rejects non-loopback `RemoteAddr` and any request carrying `X-Forwarded-For` or `CF-Connecting-IP`. |
| Header spoofing | Caddy strips `CF-Connecting-IP` on every site block before proxying upstream. |
| Loopback control ports | `:7501`, `:18080`, and Caddy's `:8443` bind `127.0.0.1` only. |

---

## 7. Operational Notes

- **Footprint:** `tunnel-gate` `v0.4.0` (SQLite + embedded React SPA + TLS mux) uses ~15–20 MiB RSS on a 1 GB RAM VPS. Removing Oracle Linux's default `crashkernel=448M` boot parameter frees nearly half the VM's RAM if `kdump` isn't needed.
- **Non-root `:443` bind:** When running `-tls-mux-addr :443` as user `tunnelgate`, add `AmbientCapabilities=CAP_NET_BIND_SERVICE` in `tunnel-gate.service`.
- **LLM & Agent discovery:** `GET /llms.txt` (alias `/docs`) and `GET /openapi.json` serve live, tenant-free guidance including the Mermaid routing diagram and dynamic firewall pool examples.
- **UDP transport:** length-prefixed UDP over WebSocket/yamux traverses strict firewalls with zero extra client setup; high-PPS gaming/VoIP may warrant a native QUIC/UDP transport later.
