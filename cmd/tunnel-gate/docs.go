package main

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

func examplePortAndRange(pool []PortRange, fallbackStart int) (int, string) {
	if len(pool) > 0 {
		start := pool[0].Start
		end := min(pool[0].End, start+5)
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

1. Register once (admin) — substitute free ranges from GET /api/info:
   POST https://%s/api/apps
   Body: {"name":"my-app","domains":["my-app.example.com"],"tcpPorts":["%s"],"udpPorts":["%s"]}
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
- POST /api/auth/setup                      -> create first admin account (adopts migrated apps; disabled once any user exists)
- POST /api/auth/login                      -> sign in with username/email + password (sets HttpOnly cookie)
- POST /api/auth/logout                     -> revoke session cookie
- POST /api/auth/signup                     -> register user (requires inviteCode unless allowSignup=true)
- GET /api/overview                         -> scoped summary stats, quotas, and live sessions
- GET/POST/DELETE /api/tokens[/{id}]        -> manage personal tg_pat_... tokens
- GET/POST /api/apps                        -> list or create tunnels (users get auto-assigned domains/ports within quotas)
- GET/PATCH/DELETE /api/apps/{id}           -> view, edit, or delete tunnel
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
	errResp := func(desc string) map[string]any {
		return map[string]any{"description": desc, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/ErrorResponse"}}}}
	}
	okResp := func(desc, ref string) map[string]any {
		r := jsonContent(ref)
		r["description"] = desc
		return r
	}
	appSec := []any{map[string]any{"AppID": []any{}, "AppSecret": []any{}}}
	adminSec := []any{map[string]any{"AdminBearer": []any{}}}

	spec := map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":       "tunnel-gate API",
			"version":     version,
			"description": "Multi-domain WebSocket+yamux reverse tunnel gateway. See /llms.txt for full usage guidance.",
		},
		"servers": []map[string]any{{"url": serverURL}},
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"AdminBearer": map[string]any{"type": "http", "scheme": "bearer"},
				"AppSecret":   map[string]any{"type": "http", "scheme": "bearer"},
				"AppID":       map[string]any{"type": "apiKey", "in": "header", "name": "X-Tunnel-App"},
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
					"type": "object",
					"required": []string{"domain", "alpn"},
					"properties": map[string]any{
						"domain": map[string]any{"type": "string", "example": "db-app.example.com"},
						"alpn":   map[string]any{"type": "string", "example": "postgresql"},
						"mode":   map[string]any{"type": "string", "enum": []string{"terminate", "passthrough"}, "default": "terminate"},
					},
				},
				"App": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"id":               map[string]any{"type": "string"},
						"name":             map[string]any{"type": "string"},
						"domains":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"tcpPorts":         map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/PortRange"}},
						"udpPorts":         map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/PortRange"}},
						"tlsRoutes":        map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/TLSRule"}},
						"disabled":         map[string]any{"type": "boolean"},
						"allowSelfDomains": map[string]any{"type": "boolean"},
						"allowSelfPorts":   map[string]any{"type": "boolean"},
						"maxSelfPorts":     map[string]any{"type": "integer"},
						"online":           map[string]any{"type": "boolean"},
						"createdAt":        map[string]any{"type": "integer"},
						"updatedAt":        map[string]any{"type": "integer"},
					},
				},
				"AppInput": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"name":             map[string]any{"type": "string"},
						"domains":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"tcpPorts":         map[string]any{"type": "array", "items": map[string]any{"type": "string", "example": tcpExRange}},
						"udpPorts":         map[string]any{"type": "array", "items": map[string]any{"type": "string", "example": udpExRange}},
						"tlsRoutes":        map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/TLSRule"}},
						"disabled":         map[string]any{"type": "boolean"},
						"allowSelfDomains": map[string]any{"type": "boolean"},
						"allowSelfPorts":   map[string]any{"type": "boolean"},
						"maxSelfPorts":     map[string]any{"type": "integer", "description": fmt.Sprintf("Max total TCP+UDP ports allowed via PATCH /api/me (default %d)", defaultFreeMaxPorts)},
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
						"httpRequests": map[string]any{"type": "integer"},
						"tcpConns":     map[string]any{"type": "integer"},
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
					"type":       "object",
					"properties": map[string]any{"events": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/AuditEvent"}}},
				},
				"InfoResponse": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"version":          map[string]any{"type": "string"},
						"panelHost":        map[string]any{"type": "string"},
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
			"/api/info": map[string]any{"get": map[string]any{
				"summary":   "Gateway info, firewall pool, used/free/suggested ports, warnings",
				"security":  adminSec,
				"responses": map[string]any{"200": okResp("Gateway info", "#/components/schemas/InfoResponse"), "401": errResp("Unauthorized")},
			}},
			"/api/sessions": map[string]any{"get": map[string]any{
				"summary":   "Active tunnel sessions with live counters",
				"security":  adminSec,
				"responses": map[string]any{"200": okResp("Active sessions", "#/components/schemas/SessionsResponse"), "401": errResp("Unauthorized")},
			}},
			"/api/audit": map[string]any{"get": map[string]any{
				"summary":   "Filtered audit log",
				"security":  adminSec,
				"responses": map[string]any{"200": okResp("Audit events", "#/components/schemas/AuditResponse"), "401": errResp("Unauthorized")},
			}},
			"/metrics": map[string]any{"get": map[string]any{
				"summary":   "Prometheus metrics",
				"security":  adminSec,
				"responses": map[string]any{"200": map[string]any{"description": "Prometheus text exposition"}, "401": errResp("Unauthorized")},
			}},
			"/api/me": map[string]any{
				"get": map[string]any{
					"summary":   "Caller app config, live session stats, and firewall ranges (plus free ports if allowSelfPorts)",
					"security":  appSec,
					"responses": map[string]any{"200": okResp("Caller info", "#/components/schemas/MeResponse"), "401": errResp("Unauthorized")},
				},
				"patch": map[string]any{
					"summary":     "Self-update name, domains (allowSelfDomains), or in-pool tcpPorts/udpPorts (allowSelfPorts, maxSelfPorts cap)",
					"security":    appSec,
					"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/MePatchInput"}}}},
					"responses":   map[string]any{"200": okResp("Updated app", "#/components/schemas/AppResponse"), "400": errResp("Invalid input or outside firewall pool"), "401": errResp("Unauthorized"), "403": errResp("Permission disabled"), "409": errResp("Conflict")},
				},
				"delete": map[string]any{
					"summary":   "Unregister caller app, drop live session, and free domains/ports",
					"security":  appSec,
					"responses": map[string]any{"200": okResp("Deleted", "#/components/schemas/OKResponse"), "401": errResp("Unauthorized")},
				},
			},
			"/api/me/config": map[string]any{"get": map[string]any{
				"summary":   "Caller tunnel-client.json template (secret redacted)",
				"security":  appSec,
				"responses": map[string]any{"200": map[string]any{"description": "Client config template"}, "401": errResp("Unauthorized")},
			}},
			"/api/me/events": map[string]any{"get": map[string]any{
				"summary":   "Caller own recent audit and error events",
				"security":  appSec,
				"responses": map[string]any{"200": okResp("App events", "#/components/schemas/AuditResponse"), "401": errResp("Unauthorized")},
			}},
			"/api/me/ports": map[string]any{"post": map[string]any{
				"summary":   "Auto-assign 1 random non-standardized port (explicit port requires allowSpecificPorts)",
				"security":  appSec,
				"responses": map[string]any{"201": map[string]any{"description": "Allocated port"}, "400": errResp("Invalid request"), "401": errResp("Unauthorized"), "403": errResp("Quota reached or disabled"), "409": errResp("Conflict or pool exhausted")},
			}},
			"/api/me/ports/{proto}/{port}": map[string]any{"delete": map[string]any{
				"summary":   "Release an assigned port back to the shared pool",
				"security":  appSec,
				"responses": map[string]any{"200": okResp("Released", "#/components/schemas/OKResponse"), "401": errResp("Unauthorized"), "404": errResp("Not assigned")},
			}},
			"/api/me/domains": map[string]any{"patch": map[string]any{
				"summary":     "Update caller domains (requires allowSelfDomains)",
				"security":    appSec,
				"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/DomainsInput"}}}},
				"responses":   map[string]any{"200": okResp("Updated app", "#/components/schemas/AppResponse"), "400": errResp("Invalid domain"), "401": errResp("Unauthorized"), "403": errResp("Self-service domains disabled"), "409": errResp("Conflict")},
			}},
			"/api/apps": map[string]any{
				"get": map[string]any{
					"summary":   "List registered apps",
					"security":  adminSec,
					"responses": map[string]any{"200": okResp("App list", "#/components/schemas/AppListResponse"), "401": errResp("Unauthorized")},
				},
				"post": map[string]any{
					"summary":     "Register an app",
					"security":    adminSec,
					"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/AppInput"}}}},
					"responses":   map[string]any{"201": okResp("Created app", "#/components/schemas/AppCreatedResponse"), "400": errResp("Invalid input"), "401": errResp("Unauthorized"), "409": errResp("Conflict")},
				},
			},
			"/api/apps/{id}": map[string]any{
				"get": map[string]any{
					"summary":   "Get app details",
					"security":  adminSec,
					"responses": map[string]any{"200": okResp("App details", "#/components/schemas/AppResponse"), "401": errResp("Unauthorized"), "404": errResp("Not found")},
				},
				"patch": map[string]any{
					"summary":     "Update app registration",
					"security":    adminSec,
					"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/AppInput"}}}},
					"responses":   map[string]any{"200": okResp("Updated app", "#/components/schemas/AppResponse"), "400": errResp("Invalid input"), "401": errResp("Unauthorized"), "404": errResp("Not found"), "409": errResp("Conflict")},
				},
				"delete": map[string]any{
					"summary":   "Delete app and drop live session",
					"security":  adminSec,
					"responses": map[string]any{"200": okResp("Deleted", "#/components/schemas/OKResponse"), "401": errResp("Unauthorized"), "404": errResp("Not found")},
				},
			},
			"/api/apps/{id}/rotate-secret": map[string]any{"post": map[string]any{
				"summary":   "Rotate app secret and disconnect old session",
				"security":  adminSec,
				"responses": map[string]any{"200": okResp("Rotated secret", "#/components/schemas/AppCreatedResponse"), "401": errResp("Unauthorized"), "404": errResp("Not found")},
			}},
			"/api/apps/{id}/disconnect": map[string]any{"post": map[string]any{
				"summary":   "Disconnect live session without disabling app",
				"security":  adminSec,
				"responses": map[string]any{"200": okResp("Disconnected", "#/components/schemas/OKResponse"), "401": errResp("Unauthorized"), "404": errResp("Not found")},
			}},
		},
	}
	writeJSON(w, http.StatusOK, spec)
}
