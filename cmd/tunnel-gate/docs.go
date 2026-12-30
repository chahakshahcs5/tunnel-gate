package main

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

func examplePortAndRange(pool []PortRange, fallbackStart int) (int, string) {
	for _, r := range pool {
		start := r.Start
		if start < 1024 {
			start = 1024
		}
		if start > r.End {
			continue
		}
		end := min(r.End, start+5)
		if end > start {
			return start, fmt.Sprintf("%d-%d", start, end)
		}
		return start, strconv.Itoa(start)
	}
	return fallbackStart, fmt.Sprintf("%d-%d", fallbackStart, fallbackStart+5)
}

func (s *Server) handleLLMsTxt(w http.ResponseWriter, _ *http.Request) {
	panel := s.reservedHost
	if panel == "" {
		panel = "tunnel.example.com"
	}
	fwTCP := "not configured (ask operator which firewall ports are open)"
	if len(s.fwTCP) > 0 {
		fwTCP = strings.Join(formatPortRanges(s.fwTCP), ", ")
	}
	fwUDP := "not configured (ask operator which firewall ports are open)"
	if len(s.fwUDP) > 0 {
		fwUDP = strings.Join(formatPortRanges(s.fwUDP), ", ")
	}
	tcpEx, tcpExRange := examplePortAndRange(s.fwTCP, 20000)
	_, udpExRange := examplePortAndRange(s.fwUDP, 20500)

	defaultDom := s.defaultDomain
	if defaultDom == "" {
		defaultDom = "none"
	}
	doc := fmt.Sprintf(`# tunnel-gate

Multi-domain, multi-app reverse tunnel gateway (WebSocket + yamux behind Caddy).
Expose local HTTP/HTTPS/WebSocket apps, raw TCP services, and UDP ports without opening home router ports.

- Default app domain: %s
- Base URL: https://%s
- Tunnel endpoint: wss://%s/connect
- OpenAPI spec: https://%s/openapi.json
- Version: %s
- Configured firewall TCP pool: %s
- Configured firewall UDP pool: %s

## Recommended Defaults (in order)

1. **HTTP / HTTPS / WebSockets on :443 first (zero random ports).** Unlimited apps share port 443 via Host header and TLS SNI.
2. **TLS SNI + ALPN on :443 before raw TCP.** Prefer ` + "`tlsRoutes`" + ` with ` + "`passthrough`" + ` when end-to-end encryption is required (gateway never sees plaintext), or ` + "`terminate`" + ` for trusted Caddy Let's Encrypt certs. Use ` + "`tunnel-client connect`" + ` for legacy plaintext clients (SSH, Postgres <17, MySQL).
3. **Raw TCP / UDP ports only as a last resort** (when direct TLS or a local wrapper isn't possible). Always auto-lease from the shared non-standardized pool via ` + "`POST /api/me/ports`" + ` or ` + "`allocateTcp`" + `/` + "`allocateUdp`" + `.
4. **Protect non-public endpoints** with per-tunnel ` + "`access`" + ` (IP allowlist / Basic Auth / token), and mark temporary demos ` + "`ephemeral: true`" + ` (or use ` + "`tunnel-client share`" + `).
5. **Dual-stack IPv6 + IPv4 for custom domains.** Add **both ` + "`A`" + ` and ` + "`AAAA`" + `** DNS-only records; never go IPv6-only if IPv4-only networks need to connect. (Per-app dedicated secondary IPv6s on native :22/:5432 are an advanced manual option — up to 32/VNIC on OCI Free Tier; /80 requires a tenancy limit increase.)
6. **Least-privilege auth.** Keep ` + "`admin_token`" + ` off client machines and agent prompts — use ` + "`tg_pat_...`" + ` personal tokens or app-scoped ` + "`/api/me`" + `.

## Key Rules

1. **Websites / APIs / WebSockets (HTTP/HTTPS):**
   - Share public port 443 across unlimited domains (routed by Host header / TLS SNI).
   - No firewall changes are ever needed for new HTTP domains.
   - Any number of separate apps can run locally on 127.0.0.1:3000 simultaneously; each gets its own domain.
   - Your local target MUST speak HTTP (returning plain text without HTTP status headers produces 502 "malformed HTTP status code").

2. **Zero-Port Multi-Service Routing (TLS SNI + ALPN on :443):**
   - Unlimited databases, Redis TLS, SSH, and custom TCP apps can share port 443 using SNI (hostname) + ALPN (protocol).
   - Register routes on your app via tlsRoutes: [{"domain":"db-app.example.com","alpn":"postgresql","mode":"terminate"}] (terminate uses Caddy's trusted cert; passthrough leaves TLS end-to-end).
   - Reserved HTTP ALPNs (http/1.1, h2, h3, acme-tls/1) are never hijacked; unmatched traffic splices untouched with PROXY protocol v1 to Caddy (preserving real client IP).
   - Native direct-TLS clients: Postgres 17+ with ?sslmode=require&sslnegotiation=direct, Redis rediss://.
   - Legacy plaintext clients (SSH, Postgres <17, MySQL): wrap with tunnel-client connect:
     - OpenSSH ProxyCommand: ssh -o ProxyCommand="tunnel-client connect --host ssh-app.example.com --alpn tg-tcp" user@ssh-app.example.com
     - Local TCP port: tunnel-client connect --host db-app.example.com --alpn tg-tcp --listen 127.0.0.1:5432

3. **Raw TCP & UDP (legacy direct clients, DNS, games):**
   - Plain TCP/UDP carry NO hostname on the wire, so each exposed service needs a unique publicPort (or dedicated IPv6 address where supported).
   - publicPort (on the gateway) and target (on your machine) are independent: e.g. publicPort %d -> target 127.0.0.1:3000.
   - Non-admin accounts auto-lease random non-standardized ports via POST /api/me/ports (default free quota: 3 total).
   - Ports outside the gateway's firewall pool trigger a warning on POST/PATCH /api/apps (and are rejected with 400 on PATCH /api/me) until opened in the OS firewall and cloud security group.
   - IPv6 dual-stack (A + AAAA) is supported automatically by :port listeners. Note: on OCI Free Tier, individual secondary IPv6 addresses work (up to 32/VNIC), while flexible /80 VNIC CIDR prefixes require a tenancy limit increase (ipv6-flexible-cidrs-allowed-count-per-vcn).

## Traffic Routing Diagram (Mermaid)

` + "```mermaid" + `
flowchart LR
  C["Client (IPv4 or IPv6)"] -->|"TCP :443"| M["tunnel-gate TLS Mux (SNI + ALPN Peek)"]
  M -->|"ALPN matches tlsRoutes (terminate/passthrough)"| Y["yamux stream kind=tls -> tunnel-client"]
  M -->|"HTTP/h2/other + PROXY v1"| K["Caddy (:8443) DNS-01 / On-Demand TLS"]
  K -->|"panel host"| A["tunnel-gate Control/UI (:7501)"]
  K -->|"app domains"| P["tunnel-gate HTTP Proxy (:18080)"]
  P -->|"yamux stream kind=http"| Y2["tunnel-client"]
  C -->|"TCP/UDP :10000-32767"| R["Dual-Stack Raw Listeners"]
  R -->|"yamux stream kind=tcp/udp"| Y2
` + "```" + `

4. **Authentication:**
   - **Web UI / Session cookie:** HttpOnly SameSite=Lax cookie (requires X-Requested-With: tunnel-gate on mutations).
   - **Personal API token (user or admin scoped):** Authorization: Bearer tg_pat_... (created in Web UI -> API & Docs).
   - **Break-glass Admin token:** Authorization: Bearer <admin-token>
   - **Client self-service endpoints:** X-Tunnel-App: <app-id> AND Authorization: Bearer <app-secret>
   - Keep the admin token out of client apps. Clients should use /api/me, /api/me/config, /api/me/events, and /api/me/ports.

## Client Setup (3 Steps)

1. Register a zero-port HTTPS/TLS tunnel first (omit tcpPorts/udpPorts unless a raw port is strictly required):
   POST https://%s/api/apps
   Body: {"name":"my-app"}
   - Auto-assigns https://<owner>-<service>.<defaultDomain> (single-level wildcard DNS, RFC 1035 <= 63 chars, so multiple users can each create e.g. "api" without colliding).
   - Break-glass admin tokens (no user account) or admins passing explicit domains keep the exact requested name.
   - Add custom domains (DNS-only A + AAAA records), tlsRoutes on :443, or access gate as needed.
   - Only add "allocateTcp":1 (or admin-only explicit "tcpPorts":["%s"],"udpPorts":["%s"]) if the client cannot use :443.
   Response includes app, secret (shown once), clientConfig, and warnings (if any port is outside the firewall pool).

2. Save clientConfig to tunnel-client.json and run:
   tunnel-client -config tunnel-client.json
   - tunnel-client polls tunnel-client.json every 2s (-reload-interval) and reconnects immediately on route changes.
   - Quick ephemeral share (auto-creates quick-xxxxxx.<defaultDomain> and deletes on Ctrl+C):
     tunnel-client share 3000 --server https://%s --token tg_pat_... [--ip-allow CIDR] [--basic-user u --basic-pass p] [--access-token tok]
   - Per-tunnel HTTP Access Gate: pass "access": {"ipAllowlist":"...","basicUser":"...","basicPass":"...","token":"..."} on POST/PATCH /api/apps. Browsers hitting an offline tunnel see a branded auto-retrying HTML page (APIs get 502).
   - Check your registration & live status from the client side with:
     tunnel-client -config tunnel-client.json -whoami
   - Unregister yourself from the client side with:
     tunnel-client -config tunnel-client.json -unregister

3. Connect:
   - HTTP/HTTPS: https://my-app.example.com
   - Raw TCP: my-app.example.com:%d (or gateway IP:%d)

## Endpoints

### Public (no auth)
- GET /healthz         -> {ok, apps, online}
- GET /llms.txt        -> this guide (alias: GET /docs)
- GET /openapi.json    -> OpenAPI 3.1 schema
- GET /install.sh      -> POSIX installer (downloads tunnel-client and saves this gateway URL)
- GET /install.ps1     -> Windows PowerShell installer (downloads tunnel-client.exe and saves this gateway URL)
- POST /api/public/share -> create 1 anonymous ephemeral HTTPS tunnel (when enabled by admin; HTTP/HTTPS only, 1 active/IP, rate-limited, max lifetime)

### Client self-service (X-Tunnel-App + Bearer <app-secret>)
- GET /api/me           -> own config, live session stats, gateway firewall ranges (plus free ports if allowSelfPorts)
- PATCH /api/me         -> update own name, domains (if allowSelfDomains), and in-pool tcpPorts/udpPorts (if allowSelfPorts, capped by maxSelfPorts default %d)
- GET /api/me/config    -> tunnel-client.json template (secret redacted)
- GET /api/me/events    -> own recent audit/error events (?limit=50)
- PATCH /api/me/domains -> update own domains (only if admin set allowSelfDomains: true)
- POST /api/me/ports                -> auto-assign 1 random non-standardized port (free quota: default 3 total; explicit "port" is admin/allowSpecificPorts only)
- DELETE /api/me/ports/{proto}/{port} -> release an assigned port back to the shared pool
- DELETE /api/me                      -> unregister yourself (deletes app, drops session, frees domains/ports)

### Authenticated Web UI / Personal Token (cookie or Bearer tg_pat_...)
- GET /api/auth/me                          -> auth state, setupRequired, allowSignup, defaultDomain
- POST /api/auth/setup                      -> {"username","email","password"} create first admin account (adopts migrated apps; disabled once any user exists)
- POST /api/auth/login                      -> {"username","password"} sign in with username/email + password (sets HttpOnly tg_session cookie)
- POST /api/auth/logout                     -> revoke session cookie
- POST /api/auth/signup                     -> {"username","email","password","inviteCode"} register user (inviteCode required unless allowSignup=true)
- GET /api/overview                         -> scoped summary stats, quotas, and live sessions
- GET/POST/DELETE /api/tokens[/{id}]        -> manage personal tg_pat_... tokens
- GET/POST /api/apps                        -> list or create tunnels (users get auto-assigned domains/ports within quotas; supports access & ephemeral)
- GET/PATCH/DELETE /api/apps/{id}           -> view, edit, or delete tunnel (supports tlsRoutes, access, ephemeral)
- GET /api/apps/{id}/events                 -> recent audit/error events for a tunnel
- POST /api/apps/{id}/ports                 -> auto-assign 1 random non-standardized port (explicit port admin-only)
- DELETE /api/apps/{id}/ports/{proto}/{port} -> release port back to shared pool
- POST /api/apps/{id}/rotate-secret         -> rotate secret, drop old session, return new secret once
- POST /api/apps/{id}/disconnect            -> drop live session without deleting/disabling

### Admin (role=admin or Bearer <admin-token>)
- GET /api/info                     -> gateway info, firewall pool, used/free/suggested ports, warnings
- GET /api/sessions                 -> live tunnels with byte/request/error counters
- GET /api/audit                    -> audit log (?q=&action=&app=&actor=&sort=&limit=100&offset=0)
- GET/POST/PATCH/DELETE /api/admin/users[/{id}]   -> manage users, roles, quotas, suspend/ban
- GET/POST/DELETE /api/admin/invites[/{id}]       -> manage invite codes
- GET/PATCH /api/admin/settings                   -> toggle open signup and default quotas
- GET /metrics                                    -> Prometheus text metrics

## Common Errors

- **502 "no tunnel connected for <host>":** No online tunnel-client registered that domain (check /api/me or /api/sessions).
- **502 "tunnel upstream error" (err=EOF):** tunnel-client is online, but nothing is listening on target in tunnel-client.json.
- **502 (malformed HTTP status code):** Your target replied raw non-HTTP bytes to an HTTPS request; use a raw TCP port instead or run an HTTP server.
- **TCP/UDP port timeout despite tunnel-gate listening:** The port is outside the OS firewall or cloud NSG/security group. Check warnings in /api/info.
- **409 overlap / conflict:** Another app already owns that domain or port range. Pick from freeTcpPorts / freeUdpPorts in /api/info.
`, defaultDom, panel, panel, panel, version, fwTCP, fwUDP, tcpEx, panel, tcpExRange, udpExRange, panel, tcpEx, tcpEx, defaultFreeMaxPorts)

	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(doc))
}

func (s *Server) handleOpenAPI(w http.ResponseWriter, _ *http.Request) {
	serverURL := "https://" + s.reservedHost
	if s.reservedHost == "" {
		serverURL = "http://" + s.addr
	}
	_, tcpExRange := examplePortAndRange(s.fwTCP, 20000)
	_, udpExRange := examplePortAndRange(s.fwUDP, 20500)

	jsonContent := func(ref string) map[string]any {
		return map[string]any{
			"content": map[string]any{
				"application/json": map[string]any{"schema": map[string]any{"$ref": ref}},
			},
		}
	}
	reqBody := func(ref string, required bool) map[string]any {
		b := jsonContent(ref)
		b["required"] = required
		return b
	}
	errResp := func(desc string) map[string]any {
		return map[string]any{"description": desc, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/ErrorResponse"}}}}
	}
	okResp := func(desc, ref string) map[string]any {
		r := jsonContent(ref)
		r["description"] = desc
		return r
	}
	pathParam := func(name, typ, desc string) map[string]any {
		return map[string]any{"name": name, "in": "path", "required": true, "description": desc, "schema": map[string]any{"type": typ}}
	}
	queryParam := func(name, typ, desc string) map[string]any {
		return map[string]any{"name": name, "in": "query", "required": false, "description": desc, "schema": map[string]any{"type": typ}}
	}
	appSec := []any{map[string]any{"AppID": []any{}, "AppSecret": []any{}}}
	authSec := []any{
		map[string]any{"SessionCookie": []any{}},
		map[string]any{"UserPAT": []any{}},
		map[string]any{"AdminBearer": []any{}},
	}
	adminSec := authSec

	spec := map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":       "tunnel-gate API",
			"version":     version,
			"description": "Multi-domain WebSocket+yamux reverse tunnel gateway. Mutations authenticated via SessionCookie require X-Requested-With: tunnel-gate (or a matching Origin header). See /llms.txt for full usage guidance.",
		},
		"servers": []map[string]any{{"url": serverURL}},
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"SessionCookie": map[string]any{"type": "apiKey", "in": "cookie", "name": sessionCookieName, "description": "HttpOnly SameSite=Lax session cookie set by /api/auth/login, /api/auth/setup, or /api/auth/signup. State-changing requests also require X-Requested-With: tunnel-gate or same-origin Origin."},
				"UserPAT":       map[string]any{"type": "http", "scheme": "bearer", "description": "Personal API token (tg_pat_...) scoped to the owning user's role and quotas."},
				"AdminBearer":   map[string]any{"type": "http", "scheme": "bearer", "description": "Break-glass admin bearer token loaded from -admin-token-file."},
				"AppSecret":     map[string]any{"type": "http", "scheme": "bearer", "description": "Per-app secret used together with X-Tunnel-App on /api/me* endpoints."},
				"AppID":         map[string]any{"type": "apiKey", "in": "header", "name": "X-Tunnel-App"},
			},
			"schemas": map[string]any{
				"PortRange": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"start": map[string]any{"type": "integer"},
						"end":   map[string]any{"type": "integer"},
					},
				},
				"TLSRule": map[string]any{
					"type":     "object",
					"required": []string{"domain", "alpn"},
					"properties": map[string]any{
						"domain": map[string]any{"type": "string", "example": "db-app.example.com"},
						"alpn":   map[string]any{"type": "string", "example": "postgresql"},
						"mode":   map[string]any{"type": "string", "enum": []string{"terminate", "passthrough"}, "default": "terminate"},
					},
				},
				"AccessView": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"ipAllowlist":  map[string]any{"type": "string"},
						"basicUser":    map[string]any{"type": "string"},
						"hasBasicAuth": map[string]any{"type": "boolean"},
						"hasToken":     map[string]any{"type": "boolean"},
					},
				},
				"AccessInput": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"ipAllowlist":    map[string]any{"type": "string", "description": "Comma-separated IPs or CIDRs"},
						"basicUser":      map[string]any{"type": "string"},
						"basicPass":      map[string]any{"type": "string"},
						"token":          map[string]any{"type": "string", "description": "Min 8 chars; sent via X-TunnelGate-Token, Authorization: Bearer, or ?tg_token="},
						"clearBasicAuth": map[string]any{"type": "boolean"},
						"clearToken":     map[string]any{"type": "boolean"},
					},
				},
				"App": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"id":                 map[string]any{"type": "string"},
						"ownerUserId":        map[string]any{"type": "string"},
						"name":               map[string]any{"type": "string"},
						"domains":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"tcpPorts":           map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/PortRange"}},
						"udpPorts":           map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/PortRange"}},
						"tlsRoutes":          map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/TLSRule"}},
						"access":             map[string]any{"$ref": "#/components/schemas/AccessView"},
						"ephemeral":          map[string]any{"type": "boolean"},
						"disabled":           map[string]any{"type": "boolean"},
						"allowSelfDomains":   map[string]any{"type": "boolean"},
						"allowSelfPorts":     map[string]any{"type": "boolean"},
						"allowSpecificPorts": map[string]any{"type": "boolean"},
						"maxSelfPorts":       map[string]any{"type": "integer"},
						"online":             map[string]any{"type": "boolean"},
						"createdAt":          map[string]any{"type": "integer"},
						"updatedAt":          map[string]any{"type": "integer"},
					},
				},
				"AppInput": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"name":               map[string]any{"type": "string"},
						"domains":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"tcpPorts":           map[string]any{"type": "array", "items": map[string]any{"type": "string", "example": tcpExRange}, "description": "Admin-only"},
						"udpPorts":           map[string]any{"type": "array", "items": map[string]any{"type": "string", "example": udpExRange}, "description": "Admin-only"},
						"tlsRoutes":          map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/TLSRule"}},
						"access":             map[string]any{"$ref": "#/components/schemas/AccessInput"},
						"ephemeral":          map[string]any{"type": "boolean", "description": "Auto-delete tunnel 15s after disconnect (create only)"},
						"allocateTcp":        map[string]any{"type": "integer", "minimum": 0, "maximum": 50, "description": "Auto-assign N random non-standardized TCP ports (create only)"},
						"allocateUdp":        map[string]any{"type": "integer", "minimum": 0, "maximum": 50, "description": "Auto-assign N random non-standardized UDP ports (create only)"},
						"disabled":           map[string]any{"type": "boolean", "description": "Admin-only"},
						"allowSelfDomains":   map[string]any{"type": "boolean", "description": "Admin-only"},
						"allowSelfPorts":     map[string]any{"type": "boolean", "description": "Admin-only"},
						"allowSpecificPorts": map[string]any{"type": "boolean", "description": "Admin-only"},
						"maxSelfPorts":       map[string]any{"type": "integer", "description": fmt.Sprintf("Max total TCP+UDP ports allowed via PATCH /api/me (default %d; admin-only)", defaultFreeMaxPorts)},
					},
				},
				"User": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"id":               map[string]any{"type": "string"},
						"username":         map[string]any{"type": "string"},
						"email":            map[string]any{"type": "string"},
						"role":             map[string]any{"type": "string", "enum": []string{"admin", "user"}},
						"maxApps":          map[string]any{"type": "integer"},
						"maxPorts":         map[string]any{"type": "integer"},
						"maxCustomDomains": map[string]any{"type": "integer"},
						"disabled":         map[string]any{"type": "boolean"},
						"createdAt":        map[string]any{"type": "integer"},
						"updatedAt":        map[string]any{"type": "integer"},
					},
				},
				"UserWithUsage": map[string]any{
					"allOf": []any{
						map[string]any{"$ref": "#/components/schemas/User"},
						map[string]any{
							"type": "object",
							"properties": map[string]any{
								"appsUsed":  map[string]any{"type": "integer"},
								"portsUsed": map[string]any{"type": "integer"},
							},
						},
					},
				},
				"UserResponse": map[string]any{
					"type":       "object",
					"properties": map[string]any{"user": map[string]any{"$ref": "#/components/schemas/User"}},
				},
				"UserListResponse": map[string]any{
					"type":       "object",
					"properties": map[string]any{"users": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/UserWithUsage"}}},
				},
				"AuthMeResponse": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"authenticated": map[string]any{"type": "boolean"},
						"dbEnabled":     map[string]any{"type": "boolean"},
						"setupRequired": map[string]any{"type": "boolean"},
						"allowSignup":   map[string]any{"type": "boolean"},
						"defaultDomain": map[string]any{"type": "string"},
						"panelHost":     map[string]any{"type": "string"},
						"version":       map[string]any{"type": "string"},
						"isAdmin":       map[string]any{"type": "boolean"},
						"breakGlass":    map[string]any{"type": "boolean"},
						"user":          map[string]any{"$ref": "#/components/schemas/User"},
					},
				},
				"AuthSetupInput": map[string]any{
					"type":     "object",
					"required": []string{"username", "password"},
					"properties": map[string]any{
						"username": map[string]any{"type": "string", "description": "2-32 chars (a-z, 0-9, ., _, -)"},
						"email":    map[string]any{"type": "string"},
						"password": map[string]any{"type": "string", "minLength": 8, "maxLength": 128},
					},
				},
				"AuthLoginInput": map[string]any{
					"type":     "object",
					"required": []string{"username", "password"},
					"properties": map[string]any{
						"username": map[string]any{"type": "string", "description": "Username or email"},
						"password": map[string]any{"type": "string"},
					},
				},
				"AuthSignupInput": map[string]any{
					"type":     "object",
					"required": []string{"username", "password"},
					"properties": map[string]any{
						"username":   map[string]any{"type": "string", "description": "2-32 chars (a-z, 0-9, ., _, -)"},
						"email":      map[string]any{"type": "string"},
						"password":   map[string]any{"type": "string", "minLength": 8, "maxLength": 128},
						"inviteCode": map[string]any{"type": "string", "description": "Required when allowSignup is false"},
					},
				},
				"AdminCreateUserInput": map[string]any{
					"type":     "object",
					"required": []string{"username", "password"},
					"properties": map[string]any{
						"username":         map[string]any{"type": "string"},
						"email":            map[string]any{"type": "string"},
						"password":         map[string]any{"type": "string", "minLength": 8, "maxLength": 128},
						"role":             map[string]any{"type": "string", "enum": []string{"user", "admin"}, "default": "user"},
						"maxApps":          map[string]any{"type": "integer", "minimum": 0},
						"maxPorts":         map[string]any{"type": "integer", "minimum": 0},
						"maxCustomDomains": map[string]any{"type": "integer", "minimum": 0},
					},
				},
				"AdminUpdateUserInput": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"email":            map[string]any{"type": "string"},
						"password":         map[string]any{"type": "string", "minLength": 8, "maxLength": 128},
						"role":             map[string]any{"type": "string", "enum": []string{"user", "admin"}},
						"maxApps":          map[string]any{"type": "integer", "minimum": 0},
						"maxPorts":         map[string]any{"type": "integer", "minimum": 0},
						"maxCustomDomains": map[string]any{"type": "integer", "minimum": 0},
						"disabled":         map[string]any{"type": "boolean"},
					},
				},
				"APIToken": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"id":         map[string]any{"type": "string"},
						"userId":     map[string]any{"type": "string"},
						"name":       map[string]any{"type": "string"},
						"prefix":     map[string]any{"type": "string"},
						"createdAt":  map[string]any{"type": "integer"},
						"lastUsedAt": map[string]any{"type": "integer"},
					},
				},
				"TokenCreateInput": map[string]any{
					"type":       "object",
					"required":   []string{"name"},
					"properties": map[string]any{"name": map[string]any{"type": "string", "minLength": 1, "maxLength": 64}},
				},
				"TokenCreatedResponse": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"token":  map[string]any{"type": "string", "description": "Raw tg_pat_... token (shown once)"},
						"record": map[string]any{"$ref": "#/components/schemas/APIToken"},
					},
				},
				"TokenListResponse": map[string]any{
					"type":       "object",
					"properties": map[string]any{"tokens": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/APIToken"}}},
				},
				"Invite": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"id":        map[string]any{"type": "string"},
						"label":     map[string]any{"type": "string"},
						"maxUses":   map[string]any{"type": "integer"},
						"uses":      map[string]any{"type": "integer"},
						"maxApps":   map[string]any{"type": "integer", "description": "Optional per-invite tunnels/services quota granted on signup (-1 = unlimited; omitted = gateway default)"},
						"maxPorts":  map[string]any{"type": "integer", "description": "Optional per-invite raw TCP/UDP port quota granted on signup (0 = HTTPS/TLS only; omitted = gateway default)"},
						"expiresAt": map[string]any{"type": "integer"},
						"createdBy": map[string]any{"type": "string"},
						"createdAt": map[string]any{"type": "integer"},
					},
				},
				"InviteCreateInput": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"label":       map[string]any{"type": "string"},
						"maxUses":     map[string]any{"type": "integer", "minimum": 1, "maximum": 1000, "default": 1},
						"maxApps":     map[string]any{"type": "integer", "minimum": -1, "maximum": 1000, "description": "Optional tunnels/services quota override granted on signup (-1 = unlimited)"},
						"maxPorts":    map[string]any{"type": "integer", "minimum": 0, "maximum": 10000, "description": "Optional raw TCP/UDP port quota override granted on signup (0 = HTTPS/TLS only)"},
						"expiresDays": map[string]any{"type": "integer", "minimum": 0, "description": "0 means never expires"},
					},
				},
				"InviteCreatedResponse": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"code":   map[string]any{"type": "string", "description": "Raw tg_inv_... code (shown once)"},
						"invite": map[string]any{"$ref": "#/components/schemas/Invite"},
					},
				},
				"InviteListResponse": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"invites": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/Invite"}},
						"total":   map[string]any{"type": "integer"},
						"limit":   map[string]any{"type": "integer"},
						"offset":  map[string]any{"type": "integer"},
						"counts": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"all":     map[string]any{"type": "integer"},
								"active":  map[string]any{"type": "integer"},
								"used":    map[string]any{"type": "integer"},
								"expired": map[string]any{"type": "integer"},
							},
						},
					},
				},
				"PurgeInvitesResponse": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"ok":      map[string]any{"type": "boolean"},
						"deleted": map[string]any{"type": "integer"},
					},
				},
				"GatewaySettings": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"allowSignup":             map[string]any{"type": "boolean"},
						"defaultMaxApps":          map[string]any{"type": "integer", "minimum": 0},
						"defaultMaxPorts":         map[string]any{"type": "integer", "minimum": 0},
						"defaultMaxCustomDomains": map[string]any{"type": "integer", "minimum": 0},
						"allowAnonShare":          map[string]any{"type": "boolean"},
						"anonMaxGlobal":           map[string]any{"type": "integer", "minimum": 1, "maximum": 200},
						"anonMaxTtlMinutes":       map[string]any{"type": "integer", "minimum": 5, "maximum": 1440},
					},
				},
				"PublicShareInput": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"access": map[string]any{"$ref": "#/components/schemas/AccessInput"},
					},
				},
				"PublicShareResponse": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"app":           map[string]any{"$ref": "#/components/schemas/App"},
						"secret":        map[string]any{"type": "string"},
						"clientConfig":  map[string]any{"type": "object"},
						"maxTtlMinutes": map[string]any{"type": "integer"},
					},
				},
				"SettingsResponse": map[string]any{
					"type":       "object",
					"properties": map[string]any{"settings": map[string]any{"$ref": "#/components/schemas/GatewaySettings"}},
				},
				"PortAllocateInput": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"protocol": map[string]any{"type": "string", "enum": []string{"tcp", "udp"}, "default": "tcp"},
						"port":     map[string]any{"type": "integer", "minimum": 1, "maximum": 65535, "description": "Optional explicit port (admin or allowSpecificPorts only)"},
					},
				},
				"PortAllocatedResponse": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"protocol": map[string]any{"type": "string", "enum": []string{"tcp", "udp"}},
						"port":     map[string]any{"type": "integer"},
						"app":      map[string]any{"$ref": "#/components/schemas/App"},
						"warnings": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					},
				},
				"OverviewResponse": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"version":           map[string]any{"type": "string"},
						"panelHost":         map[string]any{"type": "string"},
						"defaultDomain":     map[string]any{"type": "string"},
						"connectUrl":        map[string]any{"type": "string"},
						"appsTotal":         map[string]any{"type": "integer"},
						"appsOnline":        map[string]any{"type": "integer"},
						"portsUsed":         map[string]any{"type": "integer"},
						"customDomainsUsed": map[string]any{"type": "integer"},
						"httpRequests":      map[string]any{"type": "integer"},
						"tcpConns":          map[string]any{"type": "integer"},
						"udpPackets":        map[string]any{"type": "integer"},
						"bytesIn":           map[string]any{"type": "integer"},
						"bytesOut":          map[string]any{"type": "integer"},
						"sessions":          map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/Session"}},
						"quotas": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"maxApps":          map[string]any{"type": "integer"},
								"maxPorts":         map[string]any{"type": "integer"},
								"maxCustomDomains": map[string]any{"type": "integer"},
							},
						},
					},
				},
				"MePatchInput": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"name":     map[string]any{"type": "string"},
						"domains":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Requires allowSelfDomains=true"},
						"tcpPorts": map[string]any{"type": "array", "items": map[string]any{"type": "string", "example": tcpExRange}, "description": "Requires allowSelfPorts=true; must be inside firewallTcpPorts"},
						"udpPorts": map[string]any{"type": "array", "items": map[string]any{"type": "string", "example": udpExRange}, "description": "Requires allowSelfPorts=true; must be inside firewallUdpPorts"},
					},
				},
				"DomainsInput": map[string]any{
					"type":     "object",
					"required": []string{"domains"},
					"properties": map[string]any{
						"domains": map[string]any{"type": "array", "items": map[string]any{"type": "string", "example": "app.example.com"}},
					},
				},
				"ErrorResponse": map[string]any{
					"type":       "object",
					"properties": map[string]any{"error": map[string]any{"type": "string"}},
				},
				"OKResponse": map[string]any{
					"type":       "object",
					"properties": map[string]any{"ok": map[string]any{"type": "boolean"}},
				},
				"SelfDeleteResponse": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"ok":      map[string]any{"type": "boolean"},
						"deleted": map[string]any{"type": "string"},
					},
				},
				"DisconnectResponse": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"ok":           map[string]any{"type": "boolean"},
						"disconnected": map[string]any{"type": "boolean"},
					},
				},
				"HealthResponse": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"ok":     map[string]any{"type": "boolean"},
						"apps":   map[string]any{"type": "integer"},
						"online": map[string]any{"type": "integer"},
					},
				},
				"AppResponse": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"app":      map[string]any{"$ref": "#/components/schemas/App"},
						"warnings": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					},
				},
				"AppCreatedResponse": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"app":          map[string]any{"$ref": "#/components/schemas/App"},
						"secret":       map[string]any{"type": "string"},
						"clientConfig": map[string]any{"type": "object"},
						"warnings":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					},
				},
				"AppListResponse": map[string]any{
					"type":       "object",
					"properties": map[string]any{"apps": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/App"}}},
				},
				"Session": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"appId":        map[string]any{"type": "string"},
						"appName":      map[string]any{"type": "string"},
						"remoteAddr":   map[string]any{"type": "string"},
						"connectedAt":  map[string]any{"type": "integer"},
						"uptimeSec":    map[string]any{"type": "integer"},
						"domains":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"tcpPorts":     map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
						"udpPorts":     map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
						"tlsRoutes":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"httpRequests": map[string]any{"type": "integer"},
						"tcpConns":     map[string]any{"type": "integer"},
						"tlsConns":     map[string]any{"type": "integer"},
						"udpPackets":   map[string]any{"type": "integer"},
						"bytesIn":      map[string]any{"type": "integer"},
						"bytesOut":     map[string]any{"type": "integer"},
						"lastError":    map[string]any{"type": "string"},
						"lastErrorAt":  map[string]any{"type": "integer"},
					},
				},
				"SessionsResponse": map[string]any{
					"type":       "object",
					"properties": map[string]any{"sessions": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/Session"}}},
				},
				"AuditEvent": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"ts":      map[string]any{"type": "integer"},
						"action":  map[string]any{"type": "string"},
						"actor":   map[string]any{"type": "string"},
						"appId":   map[string]any{"type": "string"},
						"appName": map[string]any{"type": "string"},
						"remote":  map[string]any{"type": "string"},
						"detail":  map[string]any{"type": "string"},
					},
				},
				"AuditResponse": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"events":  map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/AuditEvent"}},
						"total":   map[string]any{"type": "integer"},
						"actions": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"limit":   map[string]any{"type": "integer"},
						"offset":  map[string]any{"type": "integer"},
					},
				},
				"InfoResponse": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"version":          map[string]any{"type": "string"},
						"panelHost":        map[string]any{"type": "string"},
						"defaultDomain":    map[string]any{"type": "string"},
						"connectUrl":       map[string]any{"type": "string"},
						"uptimeSec":        map[string]any{"type": "integer"},
						"appsTotal":        map[string]any{"type": "integer"},
						"sessionsOnline":   map[string]any{"type": "integer"},
						"firewallTcpPorts": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"firewallUdpPorts": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"usedTcpPorts":     map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
						"usedUdpPorts":     map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
						"freeTcpPorts":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"freeUdpPorts":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"suggestedTcpPort": map[string]any{"type": "integer"},
						"suggestedUdpPort": map[string]any{"type": "integer"},
						"domains":          map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
						"warnings":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					},
				},
				"MeResponse": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"app":              map[string]any{"$ref": "#/components/schemas/App"},
						"online":           map[string]any{"type": "boolean"},
						"session":          map[string]any{"$ref": "#/components/schemas/Session"},
						"panelHost":        map[string]any{"type": "string"},
						"defaultDomain":    map[string]any{"type": "string"},
						"connectUrl":       map[string]any{"type": "string"},
						"firewallTcpPorts": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"firewallUdpPorts": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"warnings":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"maxSelfPorts":     map[string]any{"type": "integer"},
						"freeTcpPorts":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"freeUdpPorts":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"suggestedTcpPort": map[string]any{"type": "integer"},
						"suggestedUdpPort": map[string]any{"type": "integer"},
					},
				},
			},
		},
		"paths": map[string]any{
			"/healthz":      map[string]any{"get": map[string]any{"summary": "Health check", "responses": map[string]any{"200": okResp("Healthy", "#/components/schemas/HealthResponse")}}},
			"/llms.txt":     map[string]any{"get": map[string]any{"summary": "Markdown guide for users and AI agents", "responses": map[string]any{"200": map[string]any{"description": "Markdown guide"}}}},
			"/openapi.json": map[string]any{"get": map[string]any{"summary": "OpenAPI 3.1 schema", "responses": map[string]any{"200": map[string]any{"description": "OpenAPI JSON"}}}},
			"/api/public/share": map[string]any{"post": map[string]any{
				"tags":        []string{"public"},
				"summary":     "Create an anonymous ephemeral HTTPS-only quick tunnel (1 active/IP, rate-limited, max lifetime; requires allowAnonShare)",
				"requestBody": reqBody("#/components/schemas/PublicShareInput", false),
				"responses": map[string]any{
					"201": okResp("Created anonymous quick tunnel", "#/components/schemas/PublicShareResponse"),
					"400": errResp("Invalid input or no defaultDomain"),
					"403": errResp("Anonymous quick tunnels disabled"),
					"429": errResp("Rate limited, IP already has an active tunnel, or global cap reached"),
				},
			}},
			"/api/auth/me": map[string]any{"get": map[string]any{
				"tags":      []string{"auth"},
				"summary":   "Current auth state, setupRequired, allowSignup, defaultDomain, and user (if signed in)",
				"responses": map[string]any{"200": okResp("Auth state", "#/components/schemas/AuthMeResponse")},
			}},
			"/api/auth/setup": map[string]any{"post": map[string]any{
				"tags":        []string{"auth"},
				"summary":     "Create the first admin account (adopts existing unowned apps; disabled once any user exists)",
				"requestBody": reqBody("#/components/schemas/AuthSetupInput", true),
				"responses": map[string]any{
					"201": okResp("Admin created and session cookie set", "#/components/schemas/UserResponse"),
					"400": errResp("Invalid username or password"),
					"403": errResp("Setup already completed"),
					"409": errResp("Username conflict"),
					"429": errResp("Rate limited"),
					"501": errResp("Database not configured"),
				},
			}},
			"/api/auth/login": map[string]any{"post": map[string]any{
				"tags":        []string{"auth"},
				"summary":     "Sign in with username or email and password (sets HttpOnly tg_session cookie)",
				"requestBody": reqBody("#/components/schemas/AuthLoginInput", true),
				"responses": map[string]any{
					"200": okResp("Signed in and session cookie set", "#/components/schemas/UserResponse"),
					"400": errResp("Invalid JSON"),
					"401": errResp("Invalid username or password"),
					"429": errResp("Rate limited"),
					"501": errResp("Database not configured"),
				},
			}},
			"/api/auth/logout": map[string]any{"post": map[string]any{
				"tags":      []string{"auth"},
				"summary":   "Revoke current session and clear tg_session cookie",
				"responses": map[string]any{"200": okResp("Signed out", "#/components/schemas/OKResponse")},
			}},
			"/api/auth/signup": map[string]any{"post": map[string]any{
				"tags":        []string{"auth"},
				"summary":     "Register a user account (requires inviteCode unless allowSignup is true)",
				"requestBody": reqBody("#/components/schemas/AuthSignupInput", true),
				"responses": map[string]any{
					"201": okResp("User created and session cookie set", "#/components/schemas/UserResponse"),
					"400": errResp("Invalid username or password"),
					"403": errResp("Invite code required, invalid, or expired"),
					"409": errResp("Setup required or username already taken"),
					"429": errResp("Rate limited"),
					"501": errResp("Database not configured"),
				},
			}},
			"/api/overview": map[string]any{"get": map[string]any{
				"tags":      []string{"dashboard"},
				"summary":   "Scoped summary stats, quotas, and live sessions",
				"security":  authSec,
				"responses": map[string]any{"200": okResp("Overview", "#/components/schemas/OverviewResponse"), "401": errResp("Unauthorized")},
			}},
			"/api/tokens": map[string]any{
				"get": map[string]any{
					"tags":      []string{"tokens"},
					"summary":   "List caller personal API tokens (metadata only)",
					"security":  authSec,
					"responses": map[string]any{"200": okResp("Token list", "#/components/schemas/TokenListResponse"), "401": errResp("Unauthorized")},
				},
				"post": map[string]any{
					"tags":        []string{"tokens"},
					"summary":     "Create a personal tg_pat_... API token scoped to caller role and quotas",
					"security":    authSec,
					"requestBody": reqBody("#/components/schemas/TokenCreateInput", true),
					"responses":   map[string]any{"201": okResp("Created token (shown once)", "#/components/schemas/TokenCreatedResponse"), "400": errResp("Invalid name or break-glass caller"), "401": errResp("Unauthorized"), "403": errResp("Missing CSRF header")},
				},
			},
			"/api/tokens/{id}": map[string]any{"delete": map[string]any{
				"tags":       []string{"tokens"},
				"summary":    "Revoke a personal API token owned by caller",
				"security":   authSec,
				"parameters": []any{pathParam("id", "string", "Token ID")},
				"responses":  map[string]any{"200": okResp("Revoked", "#/components/schemas/OKResponse"), "401": errResp("Unauthorized"), "403": errResp("Missing CSRF header"), "404": errResp("Not found")},
			}},
			"/api/info": map[string]any{"get": map[string]any{
				"tags":      []string{"admin"},
				"summary":   "Gateway info, firewall pool, used/free/suggested ports, warnings",
				"security":  adminSec,
				"responses": map[string]any{"200": okResp("Gateway info", "#/components/schemas/InfoResponse"), "401": errResp("Unauthorized"), "403": errResp("Admin role required")},
			}},
			"/api/sessions": map[string]any{"get": map[string]any{
				"tags":      []string{"admin"},
				"summary":   "Active tunnel sessions with live counters",
				"security":  adminSec,
				"responses": map[string]any{"200": okResp("Active sessions", "#/components/schemas/SessionsResponse"), "401": errResp("Unauthorized"), "403": errResp("Admin role required")},
			}},
			"/api/audit": map[string]any{"get": map[string]any{
				"tags":     []string{"admin"},
				"summary":  "Searchable, filterable, sortable, paginated global audit log",
				"security": adminSec,
				"parameters": []any{
					queryParam("app", "string", "Filter by app ID or name"),
					queryParam("action", "string", "Filter by exact action"),
					queryParam("actor", "string", "Filter by actor substring"),
					queryParam("q", "string", "Free-text search"),
					queryParam("sort", "string", "newest (default) or oldest"),
					queryParam("limit", "integer", "Page size (default 100)"),
					queryParam("offset", "integer", "Offset for pagination (default 0)"),
				},
				"responses": map[string]any{"200": okResp("Audit events", "#/components/schemas/AuditResponse"), "401": errResp("Unauthorized"), "403": errResp("Admin role required")},
			}},
			"/api/admin/users": map[string]any{
				"get": map[string]any{
					"tags":      []string{"admin"},
					"summary":   "List all user accounts with app/port usage counts",
					"security":  adminSec,
					"responses": map[string]any{"200": okResp("User list", "#/components/schemas/UserListResponse"), "401": errResp("Unauthorized"), "403": errResp("Admin role required")},
				},
				"post": map[string]any{
					"tags":        []string{"admin"},
					"summary":     "Create a user account",
					"security":    adminSec,
					"requestBody": reqBody("#/components/schemas/AdminCreateUserInput", true),
					"responses":   map[string]any{"201": okResp("Created user", "#/components/schemas/UserResponse"), "400": errResp("Invalid input"), "401": errResp("Unauthorized"), "403": errResp("Admin role required or missing CSRF header"), "409": errResp("Username already exists")},
				},
			},
			"/api/admin/users/{id}": map[string]any{
				"patch": map[string]any{
					"tags":        []string{"admin"},
					"summary":     "Update user role, quotas, email, password, or suspended state (self-suspend/self-demote/last-admin blocked)",
					"security":    adminSec,
					"parameters":  []any{pathParam("id", "string", "User ID")},
					"requestBody": reqBody("#/components/schemas/AdminUpdateUserInput", true),
					"responses":   map[string]any{"200": okResp("Updated user", "#/components/schemas/UserResponse"), "400": errResp("Invalid update or blocked self/last-admin action"), "401": errResp("Unauthorized"), "403": errResp("Admin role required or missing CSRF header"), "404": errResp("Not found")},
				},
				"delete": map[string]any{
					"tags":       []string{"admin"},
					"summary":    "Delete user and release all owned apps (self-delete blocked)",
					"security":   adminSec,
					"parameters": []any{pathParam("id", "string", "User ID")},
					"responses":  map[string]any{"200": okResp("Deleted", "#/components/schemas/OKResponse"), "400": errResp("Cannot delete own account"), "401": errResp("Unauthorized"), "403": errResp("Admin role required or missing CSRF header"), "404": errResp("Not found")},
				},
			},
			"/api/admin/invites": map[string]any{
				"get": map[string]any{
					"tags":     []string{"admin"},
					"summary":  "List invite codes with search, status filter, counts, and pagination (metadata only)",
					"security": adminSec,
					"parameters": []any{
						queryParam("q", "string", "Search label, id, or creator"),
						queryParam("status", "string", "active, used, or expired"),
						queryParam("limit", "integer", "Page size (default 50, max 500)"),
						queryParam("offset", "integer", "Pagination offset (default 0)"),
					},
					"responses": map[string]any{"200": okResp("Invite list", "#/components/schemas/InviteListResponse"), "401": errResp("Unauthorized"), "403": errResp("Admin role required")},
				},
				"post": map[string]any{
					"tags":        []string{"admin"},
					"summary":     "Generate a single- or multi-use invite code (tg_inv_...)",
					"security":    adminSec,
					"requestBody": reqBody("#/components/schemas/InviteCreateInput", false),
					"responses":   map[string]any{"201": okResp("Created invite code (shown once)", "#/components/schemas/InviteCreatedResponse"), "401": errResp("Unauthorized"), "403": errResp("Admin role required or missing CSRF header")},
				},
				"delete": map[string]any{
					"tags":       []string{"admin"},
					"summary":    "Bulk-delete used-up and expired invite codes (requires ?stale=true)",
					"security":   adminSec,
					"parameters": []any{queryParam("stale", "boolean", "Must be true to delete stale invites")},
					"responses":  map[string]any{"200": okResp("Purged stale invites", "#/components/schemas/PurgeInvitesResponse"), "400": errResp("Missing ?stale=true"), "401": errResp("Unauthorized"), "403": errResp("Admin role required or missing CSRF header")},
				},
			},
			"/api/admin/invites/{id}": map[string]any{"delete": map[string]any{
				"tags":       []string{"admin"},
				"summary":    "Delete an invite code",
				"security":   adminSec,
				"parameters": []any{pathParam("id", "string", "Invite ID")},
				"responses":  map[string]any{"200": okResp("Deleted", "#/components/schemas/OKResponse"), "401": errResp("Unauthorized"), "403": errResp("Admin role required or missing CSRF header")},
			}},
			"/api/admin/settings": map[string]any{
				"get": map[string]any{
					"tags":      []string{"admin"},
					"summary":   "Get signup mode and default user quotas",
					"security":  adminSec,
					"responses": map[string]any{"200": okResp("Settings", "#/components/schemas/SettingsResponse"), "401": errResp("Unauthorized"), "403": errResp("Admin role required")},
				},
				"patch": map[string]any{
					"tags":        []string{"admin"},
					"summary":     "Update open signup toggle and default user quotas",
					"security":    adminSec,
					"requestBody": reqBody("#/components/schemas/GatewaySettings", true),
					"responses":   map[string]any{"200": okResp("Updated settings", "#/components/schemas/SettingsResponse"), "400": errResp("Invalid JSON"), "401": errResp("Unauthorized"), "403": errResp("Admin role required or missing CSRF header")},
				},
			},
			"/metrics": map[string]any{"get": map[string]any{
				"tags":      []string{"admin"},
				"summary":   "Prometheus metrics",
				"security":  adminSec,
				"responses": map[string]any{"200": map[string]any{"description": "Prometheus text exposition"}, "401": errResp("Unauthorized"), "403": errResp("Admin role required")},
			}},
			"/api/me": map[string]any{
				"get": map[string]any{
					"tags":      []string{"self-service"},
					"summary":   "Caller app config, live session stats, and firewall ranges (plus free ports if allowSelfPorts)",
					"security":  appSec,
					"responses": map[string]any{"200": okResp("Caller info", "#/components/schemas/MeResponse"), "401": errResp("Unauthorized")},
				},
				"patch": map[string]any{
					"tags":        []string{"self-service"},
					"summary":     "Self-update name, domains (allowSelfDomains), or in-pool tcpPorts/udpPorts (allowSelfPorts, maxSelfPorts cap)",
					"security":    appSec,
					"requestBody": reqBody("#/components/schemas/MePatchInput", true),
					"responses":   map[string]any{"200": okResp("Updated app", "#/components/schemas/AppResponse"), "400": errResp("Invalid input or outside firewall pool"), "401": errResp("Unauthorized"), "403": errResp("Permission disabled"), "409": errResp("Conflict")},
				},
				"delete": map[string]any{
					"tags":      []string{"self-service"},
					"summary":   "Unregister caller app, drop live session, and free domains/ports",
					"security":  appSec,
					"responses": map[string]any{"200": okResp("Deleted", "#/components/schemas/SelfDeleteResponse"), "401": errResp("Unauthorized")},
				},
			},
			"/api/me/config": map[string]any{"get": map[string]any{
				"tags":      []string{"self-service"},
				"summary":   "Caller tunnel-client.json template (secret redacted)",
				"security":  appSec,
				"responses": map[string]any{"200": map[string]any{"description": "Client config template"}, "401": errResp("Unauthorized")},
			}},
			"/api/me/events": map[string]any{"get": map[string]any{
				"tags":     []string{"self-service"},
				"summary":  "Caller own recent audit and error events",
				"security": appSec,
				"parameters": []any{
					queryParam("action", "string", "Filter by exact action"),
					queryParam("limit", "integer", "Max events (default 50)"),
				},
				"responses": map[string]any{"200": okResp("App events", "#/components/schemas/AuditResponse"), "401": errResp("Unauthorized")},
			}},
			"/api/me/ports": map[string]any{"post": map[string]any{
				"tags":        []string{"self-service"},
				"summary":     "Auto-assign 1 random non-standardized port (explicit port requires allowSpecificPorts)",
				"security":    appSec,
				"requestBody": reqBody("#/components/schemas/PortAllocateInput", true),
				"responses":   map[string]any{"201": okResp("Allocated port", "#/components/schemas/PortAllocatedResponse"), "400": errResp("Invalid request"), "401": errResp("Unauthorized"), "403": errResp("Quota reached or disabled"), "409": errResp("Conflict or pool exhausted")},
			}},
			"/api/me/ports/{proto}/{port}": map[string]any{"delete": map[string]any{
				"tags":     []string{"self-service"},
				"summary":  "Release an assigned port back to the shared pool",
				"security": appSec,
				"parameters": []any{
					pathParam("proto", "string", "tcp or udp"),
					pathParam("port", "integer", "Port number (1-65535)"),
				},
				"responses": map[string]any{"200": okResp("Released", "#/components/schemas/AppResponse"), "400": errResp("Invalid protocol or port"), "401": errResp("Unauthorized"), "404": errResp("Not assigned")},
			}},
			"/api/me/domains": map[string]any{"patch": map[string]any{
				"tags":        []string{"self-service"},
				"summary":     "Update caller domains (requires allowSelfDomains)",
				"security":    appSec,
				"requestBody": reqBody("#/components/schemas/DomainsInput", true),
				"responses":   map[string]any{"200": okResp("Updated app", "#/components/schemas/AppResponse"), "400": errResp("Invalid domain"), "401": errResp("Unauthorized"), "403": errResp("Self-service domains disabled"), "409": errResp("Conflict")},
			}},
			"/api/apps": map[string]any{
				"get": map[string]any{
					"tags":      []string{"apps"},
					"summary":   "List apps (scoped to caller unless admin)",
					"security":  authSec,
					"responses": map[string]any{"200": okResp("App list", "#/components/schemas/AppListResponse"), "401": errResp("Unauthorized")},
				},
				"post": map[string]any{
					"tags":        []string{"apps"},
					"summary":     "Register an app (non-admin callers receive auto-assigned subdomains/ports within quotas)",
					"security":    authSec,
					"requestBody": reqBody("#/components/schemas/AppInput", true),
					"responses":   map[string]any{"201": okResp("Created app", "#/components/schemas/AppCreatedResponse"), "400": errResp("Invalid input"), "401": errResp("Unauthorized"), "403": errResp("Quota exceeded, admin-only field, or missing CSRF header"), "409": errResp("Conflict")},
				},
			},
			"/api/apps/{id}": map[string]any{
				"get": map[string]any{
					"tags":       []string{"apps"},
					"summary":    "Get app details",
					"security":   authSec,
					"parameters": []any{pathParam("id", "string", "App ID")},
					"responses":  map[string]any{"200": okResp("App details", "#/components/schemas/AppResponse"), "401": errResp("Unauthorized"), "404": errResp("Not found")},
				},
				"patch": map[string]any{
					"tags":        []string{"apps"},
					"summary":     "Update app registration (domains, tlsRoutes, access; port/flag overrides admin-only)",
					"security":    authSec,
					"parameters":  []any{pathParam("id", "string", "App ID")},
					"requestBody": reqBody("#/components/schemas/AppInput", true),
					"responses":   map[string]any{"200": okResp("Updated app", "#/components/schemas/AppResponse"), "400": errResp("Invalid input"), "401": errResp("Unauthorized"), "403": errResp("Forbidden or missing CSRF header"), "404": errResp("Not found"), "409": errResp("Conflict")},
				},
				"delete": map[string]any{
					"tags":       []string{"apps"},
					"summary":    "Delete app and drop live session",
					"security":   authSec,
					"parameters": []any{pathParam("id", "string", "App ID")},
					"responses":  map[string]any{"200": okResp("Deleted", "#/components/schemas/OKResponse"), "401": errResp("Unauthorized"), "403": errResp("Missing CSRF header"), "404": errResp("Not found")},
				},
			},
			"/api/apps/{id}/events": map[string]any{"get": map[string]any{
				"tags":     []string{"apps"},
				"summary":  "Recent audit and error events for an app",
				"security": authSec,
				"parameters": []any{
					pathParam("id", "string", "App ID"),
					queryParam("action", "string", "Filter by exact action"),
					queryParam("limit", "integer", "Max events (default 50)"),
				},
				"responses": map[string]any{"200": okResp("App events", "#/components/schemas/AuditResponse"), "401": errResp("Unauthorized"), "404": errResp("Not found")},
			}},
			"/api/apps/{id}/ports": map[string]any{"post": map[string]any{
				"tags":        []string{"apps"},
				"summary":     "Auto-assign 1 random non-standardized port (explicit port admin-only)",
				"security":    authSec,
				"parameters":  []any{pathParam("id", "string", "App ID")},
				"requestBody": reqBody("#/components/schemas/PortAllocateInput", true),
				"responses":   map[string]any{"201": okResp("Allocated port", "#/components/schemas/PortAllocatedResponse"), "400": errResp("Invalid request"), "401": errResp("Unauthorized"), "403": errResp("Quota reached, admin-only, or missing CSRF header"), "404": errResp("Not found"), "409": errResp("Conflict or pool exhausted")},
			}},
			"/api/apps/{id}/ports/{proto}/{port}": map[string]any{"delete": map[string]any{
				"tags":     []string{"apps"},
				"summary":  "Release an assigned port back to the shared pool",
				"security": authSec,
				"parameters": []any{
					pathParam("id", "string", "App ID"),
					pathParam("proto", "string", "tcp or udp"),
					pathParam("port", "integer", "Port number (1-65535)"),
				},
				"responses": map[string]any{"200": okResp("Released", "#/components/schemas/AppResponse"), "400": errResp("Invalid protocol or port"), "401": errResp("Unauthorized"), "403": errResp("Missing CSRF header"), "404": errResp("Not found")},
			}},
			"/api/apps/{id}/rotate-secret": map[string]any{"post": map[string]any{
				"tags":       []string{"apps"},
				"summary":    "Rotate app secret and disconnect old session",
				"security":   authSec,
				"parameters": []any{pathParam("id", "string", "App ID")},
				"responses":  map[string]any{"200": okResp("Rotated secret", "#/components/schemas/AppCreatedResponse"), "401": errResp("Unauthorized"), "403": errResp("Missing CSRF header"), "404": errResp("Not found")},
			}},
			"/api/apps/{id}/disconnect": map[string]any{"post": map[string]any{
				"tags":       []string{"apps"},
				"summary":    "Disconnect live session without disabling app",
				"security":   authSec,
				"parameters": []any{pathParam("id", "string", "App ID")},
				"responses":  map[string]any{"200": okResp("Disconnected", "#/components/schemas/DisconnectResponse"), "401": errResp("Unauthorized"), "403": errResp("Missing CSRF header"), "404": errResp("Not found")},
			}},
		},
	}
	writeJSON(w, http.StatusOK, spec)
}
