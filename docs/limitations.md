# TunnelGate Limitations & Trade-Offs

Honest overview of technical, cloud-provider, and protocol limitations — along with practical workarounds.

---

## 1. Plain TCP / UDP Port Sharing (IPv4)

- **Limitation:** Standard IPv4 raw TCP and UDP carry **no hostname** in their first packet, so two tenants cannot share the same IPv4 port (`22`, `5432`, `3306`, `53`) without TLS or separate IPs.
- **Why TunnelGate uses `10000–32767`:**
  - Keeps ports above standardized/database ports (`<1024`, `3000`, `3306`, `5432`, `6379`, `8080`, etc.).
  - Stays strictly below Linux's default ephemeral source-port range (`32768–60999`) so outgoing connections never collide with listeners.
  - Yields `22,768` TCP + `22,768` UDP ports with zero `sysctl` edits.
- **Workaround:** Use **TLS SNI + ALPN routes on `:443`** for unlimited hostname-based sharing (native for Postgres 17 / `rediss://`, or wrapped via `tunnel-client connect` for SSH/older DBs).

---

## 2. IPv6 Real-World & OCI Free Tier Limits

- **IPv4-only client networks:** Even with full IPv6 dual-stack (`A` + `AAAA`), many corporate Wi-Fi networks, hotels, older broadband ISPs, and some CI runners remain IPv4-only. Never remove IPv4 `A` records if you expect universal reachability.
- **OCI Free Tier flexible `/80` CIDR limit (verified empirically):**
  - OCI documentation supports assigning contiguous **`/80`–`/128` IPv6 prefixes** directly to a VNIC (~281.5 trillion IPs for `/80`).
  - **However**, Oracle Cloud Free Tier tenancies in `ap-mumbai-1` enforce:
    ```
    LimitExceeded: Limit for ipv6-flexible-cidrs-allowed-count-per-vcn of 0 has been already reached.
    ```
  - **What works right now on Free Tier (empirically verified):**
    - Full **dual-stack primary IPv6** (`VCN /56` → `subnet /64` → `::/0` route → VNIC primary IPv6 + `AAAA` records).
    - **Individual secondary IPv6 addresses** (up to **32 per VNIC**; verified live by assigning 2 secondary IPv6s, binding both on the exact same port `:15432`, and reaching each independently).
  - **How to unlock `/80` per-app IPv6 later:** upgrade/request a service-limit increase in OCI Console for `ipv6-flexible-cidrs-allowed-count-per-vcn` (`>= 1`).

---

## 3. TLS SNI + ALPN Client Requirements

- **Direct TLS required:** `tunnel-gate`'s `:443` mux can only inspect `ClientHello` if the client speaks TLS **as its very first byte**.
  - **Works natively (zero wrapper):** HTTPS/WebSockets, **PostgreSQL 17+** (`sslnegotiation=direct`), Redis over TLS (`rediss://`), gRPC, and custom direct-TLS protocols.
  - **Does NOT work natively (needs wrapper):** Standard `ssh user@host` (sends plaintext `SSH-2.0-...`), PostgreSQL `<= 16` / MySQL (start in plaintext and upgrade via `STARTTLS`), raw DNS (`udp/53`), and game UDP.
  - **Workaround:** Use `tunnel-client connect --host <domain> --alpn tg-tcp` (stdio for OpenSSH `ProxyCommand`, or `--listen 127.0.0.1:<port>` for DB clients).
- **Encrypted Client Hello (ECH):** Clients enabling ECH hide SNI from intermediaries; for ECH traffic, the edge proxy (Caddy/TunnelGate) must hold the ECH decryption keys.
- **HTTP/3 (QUIC UDP `:443`):** Disabled on Caddy (`protocols h1 h2`) while TunnelGate owns TCP `:443` so clients don't attempt inconsistent UDP `:443` connections that bypass the TCP TLS mux. (HTTP/1.1 + HTTP/2 + WebSockets all work at full speed.)
- **`terminate` vs `passthrough` trust:**
  - `terminate` uses Caddy's trusted Let's Encrypt certs (so `psql` / clients trust the cert out of the box), which means TunnelGate momentarily sees plaintext bytes in memory on the VPS before re-entering the encrypted `yamux` tunnel.
  - `passthrough` preserves end-to-end encryption (VPS never decrypts bytes), but the local backend must hold its own TLS certificate.

---

## 4. Transport & Performance Trade-Offs

- **UDP over WebSocket/yamux (TCP):** Length-prefixed UDP inside a WebSocket traverses strict TCP-only firewalls with zero extra client setup, but suffers TCP head-of-line blocking under packet loss. Ideal for DNS, low-rate telemetry, and admin tooling; **not** recommended for competitive low-latency gaming or VoIP (use WireGuard/native QUIC for those).
- **Single-VPS control plane:** All traffic flows through one VPS (`1/8 OCPU`, `945 MiB` usable RAM on OCI Free Tier). It comfortably serves light personal/team workloads (`~15–20 MiB` RSS for TunnelGate), not multi-Gbps production video/CDN traffic.
- **Client host availability:** TunnelGate stays online 24/7 on the VPS, but an individual tunnel is only reachable while its own `tunnel-client` host is awake and connected.

---

## 5. Auth, Security & Operations

- **No built-in OAuth/SSO yet:** v0.5.4 uses local SQLite accounts (`bcrypt` cost 10), invite codes, and `tg_pat_...` personal tokens. (Optional GitHub OAuth can be added later.)
- **Break-glass `admin_token`:** Kept on disk at `/etc/tunnel-gate/admin_token` (`0640`) for automated recovery/CLI; rotate it periodically and never embed it in client apps.
- **SQLite single-writer:** `SetMaxOpenConns(1)` minimizes RAM and avoids `SQLITE_BUSY` on a 1 GB VM — ideal for hundreds of users/apps, not multi-node active-active clustering.
- **Backups:** Back up `/var/lib/tunnel-gate/tunnel-gate.db` (and `/etc/tunnel-gate/admin_token` + `/etc/caddy/Caddyfile`) periodically; `sqlite3 tunnel-gate.db ".backup ..."` produces a consistent snapshot while running.
- **Standardized ports denied for normal users:** Non-admin auto-allocations skip `<1024` and common service ports (`1433`, `1521`, `2049`, `2375-2376`, `3000`, `3306`, `3389`, `5060`, `5432`, `5900`, `6379`, `6443`, `7501`, `8080`, `8443`, `11211`, `18080`, `27017`). Only admins or apps with `allowSpecificPorts: true` may request specific ports.
- **Self-hosted port binding:** Binding `:443` as non-root requires `AmbientCapabilities=CAP_NET_BIND_SERVICE` in systemd. If `-ipv6-provision-cmd` or `-ipv6-release-cmd` invokes `sudo`, omit `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` (keeping `User=tunnelgate` and `AmbientCapabilities=CAP_NET_BIND_SERVICE`) because `CapabilityBoundingSet` blocks setuid `sudo` from switching gids or initializing `sudoers_audit`.
