# TunnelGate Usage Guide

Complete step-by-step guide to setting up, exposing, and automating apps with **TunnelGate** (`tunnel-gate` + `tunnel-client`).

---

## 1. Choose the Right Exposure Mode

```mermaid
flowchart TD
  Start["What are you exposing?"] --> Q1{"HTTP / HTTPS / WebSocket?"}
  Q1 -->|Yes| H["HTTPS Route on :443\n(Automatic subdomain or custom domain)"]
  Q1 -->|No| Q2{"UDP (game, DNS, VoIP)?"}
  Q2 -->|Yes| U["Auto-assigned UDP Port\n(10000-32767 pool)"]
  Q2 -->|No| Q3{"Does your client speak direct TLS\n(Postgres 17, Redis TLS, gRPC)?"}
  Q3 -->|Yes| T1["TLS Hostname Route on :443\n(Zero random ports, native client!)"]
  Q3 -->|No| Q4{"Can users run tunnel-client connect?"}
  Q4 -->|Yes| T2["TLS ALPN tg-tcp on :443\n(Zero random ports, firewall friendly!)"]
  Q4 -->|No| T3["Auto-assigned TCP Port\n(10000-32767 pool, direct URL)"]
```

---

## 2. First-Time Gateway Setup (Admin)

1. Open your gateway panel URL (e.g. `https://tunnel.example.com`).
2. Complete the one-time **Create admin account** form.
   - This automatically adopts any existing apps imported from `apps.json`.
   - Once one user exists, `/api/auth/setup` is permanently disabled (`403`).
3. Visit **Admin → Invite Codes** to generate single- or multi-use invite codes (`tg_inv_...`) for teammates — or toggle **Allow open signup** in **Admin → Signup & Default Quotas**.

---

## 3. Expose an HTTP / HTTPS / WebSocket App (Zero Ports)

1. In the Web UI, click **New tunnel**.
2. Enter a unique DNS-safe name (e.g. `my-api`).
   - TunnelGate automatically assigns `https://my-api.<default-domain>`.
   - Optionally add a custom domain (e.g. `app.yourdomain.com`) and point a DNS-only `A` (+ `AAAA`) record to your gateway VPS IP. Caddy provisions Let's Encrypt TLS automatically on the first request.
3. Set your **Local HTTP target port** (e.g. `3000` or `8080`).
4. Download the generated `my-api-tunnel-client.json` (save the secret — it is hashed and shown only once).
5. Run:
   ```bash
   tunnel-client -config my-api-tunnel-client.json
   ```
   - `tunnel-client` auto-reloads changes every `2s` (`-reload-interval`).
   - Check registration and live stats anytime:
     ```bash
     tunnel-client -config my-api-tunnel-client.json -whoami
     ```
   - Unregister and release all domains/ports:
     ```bash
     tunnel-client -config my-api-tunnel-client.json -unregister
     ```

---

## 4. Expose Databases, SSH & Custom TCP on Port `443` (Zero Random Ports)

### 4.1 Authorize the route in TunnelGate
Open your tunnel in the Web UI → **TLS Hostname Routes on Port 443**, then add:
- **Domain:** `my-db.<default-domain>` (must be covered by the tunnel's domains)
- **ALPN:**
  - `postgresql` for **PostgreSQL 17+** (`sslnegotiation=direct`)
  - `redis` / custom label for TLS-capable apps
  - `tg-tcp` for SSH, PostgreSQL `<17`, MySQL, or any plaintext TCP wrapped via `tunnel-client connect`
- **Mode:**
  - `terminate` *(recommended)* — TunnelGate terminates TLS using Caddy's trusted Let's Encrypt certificate and sends plaintext bytes inside the encrypted `yamux` tunnel.
  - `passthrough` — TunnelGate forwards raw encrypted TLS bytes untouched to your local target (your backend must serve its own cert).

Or via API:
```bash
curl -sS -X PATCH https://tunnel.example.com/api/apps/<app-id> \
  -H "Authorization: Bearer tg_pat_..." \
  -H "Content-Type: application/json" \
  -d '{
    "tlsRoutes": [
      {"domain": "my-db.example.com", "alpn": "postgresql", "mode": "terminate"}
    ]
  }'
```

### 4.2 Add the matching route in `tunnel-client.json`
```json
{
  "server": "wss://tunnel.example.com/connect",
  "appId": "<app-id>",
  "secret": "<app-secret>",
  "tls": [
    {
      "domains": ["my-db.example.com"],
      "alpn": "postgresql",
      "mode": "terminate",
      "target": "127.0.0.1:5432"
    }
  ]
}
```
`tunnel-client` picks up the edit automatically within 2 seconds.

Clients can also manage their own authorized TLS routes through the app-scoped
self-service endpoint (no gateway admin token required):

```bash
curl -sS -X PATCH https://tunnel.example.com/api/me \
  -H "X-Tunnel-App: <app-id>" \
  -H "Authorization: Bearer <app-secret>" \
  -H "Content-Type: application/json" \
  -d '{"tlsRoutes":[{"domain":"my-db.example.com","alpn":"postgresql","mode":"terminate"}]}'
```

The route list is replaced atomically and validated against the app's domains,
reserved HTTP ALPNs and cross-app conflicts.

### 4.3 Connect from clients

**PostgreSQL 17+ (native — zero wrapper, zero random port):**
```bash
psql "postgresql://USER:PASS@my-db.example.com:443/DB?sslmode=require&sslnegotiation=direct"
```

**OpenSSH over port `443` (works behind corporate Wi-Fi firewalls):**
```bash
ssh -o ProxyCommand="tunnel-client connect --host ssh-box.example.com --alpn tg-tcp" user@ssh-box.example.com
```

**PostgreSQL `<17`, MySQL, DBeaver, or any plaintext TCP client over port `443`:**
```bash
tunnel-client connect --host my-db.example.com --alpn tg-tcp --listen 127.0.0.1:5432
psql -h 127.0.0.1 -p 5432 -U USER DB
```

---

## 5. Quick Ephemeral Tunnels (`tunnel-client share`)

Like `cloudflared tunnel --url localhost:3000`, expose any local port for a quick demo and auto-delete it when you press `Ctrl+C`:

```bash
export TUNNELGATE_SERVER=https://tunnel.example.com
export TUNNELGATE_TOKEN=tg_pat_...

# Public temporary HTTPS URL (auto-removed 15s after disconnect / immediately on Ctrl+C)
tunnel-client share 3000

# With built-in Access Gate (IP allowlist / Basic Auth / header token)
tunnel-client share 3000 --name demo-app --ip-allow 203.0.113.10/32 --basic-user demo --basic-pass s3cr3t
```

## 6. Per-Tunnel Access Gate & Offline Pages

On any HTTP tunnel (**Tunnels → select tunnel → Access Gate**), you can enable:
- **IP / CIDR allowlist** (`403` for unauthorized IPs before hitting your laptop/phone).
- **HTTP Basic Auth** (stored bcrypt-hashed).
- **Access Token** (`X-TunnelGate-Token` header, `Authorization: Bearer`, or `?tg_token=`).

When a tunnel's client is offline or disabled, browsers (`Accept: text/html`) receive a clean auto-retrying **Tunnel Offline** page (light/dark aware) while APIs/WebSockets receive plain `502`/`503`.

## 7. Expose Legacy Raw TCP or UDP (Direct Random Port)

Use this when clients cannot use port `443` TLS (older DB URLs without a helper, game servers, DNS UDP).

- **From Web UI:** Open tunnel → click **+ TCP** or **+ UDP** (or click `×` to release).
- **From client self-service API (no admin token needed):**
  ```bash
  # Auto-assign 1 random non-standardized port (free quota: 3 total per user/app)
  curl -sS -X POST https://tunnel.example.com/api/me/ports \
    -H "X-Tunnel-App: <app-id>" \
    -H "Authorization: Bearer <app-secret>" \
    -H "Content-Type: application/json" \
    -d '{"protocol":"tcp"}'

  # Release it back to the shared pool
  curl -sS -X DELETE https://tunnel.example.com/api/me/ports/tcp/<port> \
    -H "X-Tunnel-App: <app-id>" \
    -H "Authorization: Bearer <app-secret>"
  ```
- **Admin-only specific/standardized ports** (e.g. `22/tcp`, `53/udp`): requires `role: admin` or `allowSpecificPorts: true` on the app.

---

## 8. Personal API Tokens & Automation (CI / AI Agents)

1. Open **API & Docs** in the Web UI and create a personal API token (`tg_pat_...`).
2. Tokens inherit **your** role and quotas — never put the global `admin_token` into client scripts or AI agents.
3. Point LLMs/agents at:
   - `GET https://tunnel.example.com/llms.txt` (human & agent guide with live firewall pool and Mermaid diagram)
   - `GET https://tunnel.example.com/openapi.json` (OpenAPI 3.1 schema)

---

## 9. Server Flags & Running `:443` as Non-Root

| Flag | Default | Purpose |
|---|---|---|
| `-addr` | `127.0.0.1:7501` | Control API, Web UI, `/tls-ask`, WSS `/connect` |
| `-http-addr` | `127.0.0.1:18080` | HTTP/WS vhost reverse proxy (Caddy forwards here) |
| `-db` | `/var/lib/tunnel-gate/tunnel-gate.db` | SQLite database (auto-imports `-data` `apps.json` on first boot) |
| `-panel-host` | `tunnel.example.com` | Gateway UI/API/WSS hostname (blocked from app registrations) |
| `-default-domain` | `""` | Wildcard domain for auto-assigned `<name>.<default-domain>` URLs |
| `-allow-signup` | `false` | Initial open signup setting (toggleable in Admin UI) |
| `-firewall-tcp-ports` | `""` | Pre-opened public TCP pool (recommended: `10000-32767`) |
| `-firewall-udp-ports` | `""` | Pre-opened public UDP pool (recommended: `10000-32767`) |
| `-tls-mux-addr` | `""` | Optional TLS SNI+ALPN mux listener (e.g. `:443` or staging `:9443`) |
| `-caddy-https-addr` | `127.0.0.1:8443` | Caddy loopback HTTPS address for unmatched TLS traffic |
| `-caddy-cert-dir` | `/caddy/certificates/acme-v02.api.letsencrypt.org-directory` | Read-only Caddy cert store for `terminate` mode |
| `-caddy-proxy-protocol` | `true` | Send HAProxy PROXY protocol v1 header so Caddy preserves real client IP |

When binding `-tls-mux-addr :443` as the non-root `tunnelgate` user, add:
```ini
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
```

---

## 10. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `502 no tunnel connected for <host>` | No online `tunnel-client` registered that domain | Check `tunnel-client -whoami` or UI **Tunnels** status badge |
| `502 tunnel upstream error` (`err=EOF`) | `tunnel-client` is online, but local target isn't listening | Start the local service or fix `target` in `tunnel-client.json` |
| `502 malformed HTTP status code` | Local target speaks raw TCP (not HTTP) on an HTTP route | Move it to a `tls` route on `:443` or a raw TCP port |
| TCP/UDP timeout despite tunnel online | Port outside OS firewall or cloud NSG | Pick from `10000-32767` (via `POST /api/me/ports`) or open the port in firewall + NSG |
| `tls route ... is not authorized` | `tunnel-client.json` advertises a `tls` entry not saved on the server | Add the `(domain, alpn)` entry in UI → **TLS Hostname Routes** or `PATCH /api/apps/{id}` |
| Real client IP shows `127.0.0.1` | Caddy lacks `proxy_protocol` listener wrapper | Ensure `servers :8443 { listener_wrappers { proxy_protocol { allow 127.0.0.1/32 ::1/128 } tls } }` is configured |
| `409 already taken / overlap` | Another app owns that unique name, domain, port, or `(domain, alpn)` | Choose a different name/domain or let `POST /api/me/ports` auto-assign a free port |
| `403 missing CSRF header` | Cookie-authenticated mutation missing `X-Requested-With: tunnel-gate` | Use a `tg_pat_...` Bearer token for scripts, or include `X-Requested-With: tunnel-gate` |
