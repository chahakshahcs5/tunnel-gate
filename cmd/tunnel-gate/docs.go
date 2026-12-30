package main

import (
	"fmt"
	"net/http"
	"strings"
)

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
	doc := fmt.Sprintf(`# tunnel-gate

Multi-domain, multi-app reverse tunnel gateway (WebSocket + yamux behind Caddy).
Expose local HTTP/HTTPS/WebSocket apps, raw TCP services, and UDP ports without opening home router ports.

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

2. **Raw TCP & UDP (databases, SSH, game servers, plain sockets):**
   - Plain TCP/UDP carry NO hostname on the wire, so each exposed service needs a unique publicPort.
   - publicPort (on the gateway) and target (on your machine) are independent: e.g. publicPort 21000 -> target 127.0.0.1:3000.
   - Always check GET /api/info (admin) or GET /api/me (client) for open firewall ranges and free ports.
   - Ports outside the gateway's firewall pool will trigger a warning on POST/PATCH /api/apps and remain unreachable until opened in the OS firewall and cloud security group.

3. **Authentication:**
   - **Admin endpoints:** Authorization: Bearer <admin-token>
   - **Client self-service endpoints:** X-Tunnel-App: <app-id> AND Authorization: Bearer <app-secret>
   - Keep the admin token out of client apps. Clients should use /api/me, /api/me/config, and /api/me/events.

## Client Setup (3 Steps)

1. Register once (admin):
   POST https://%s/api/apps
   Body: {"name":"my-app","domains":["my-app.example.com"],"tcpPorts":["21000-21005"],"udpPorts":[]}
   Response includes app, secret (shown once), clientConfig, and warnings (if any port is outside the firewall pool).

2. Save clientConfig to tunnel-client.json and run:
   tunnel-client -config tunnel-client.json
   - tunnel-client polls tunnel-client.json every 2s (-reload-interval) and reconnects immediately on route changes.
   - Check your registration & live status from the client side with:
     tunnel-client -config tunnel-client.json -whoami

3. Connect:
   - HTTP/HTTPS: https://my-app.example.com
   - Raw TCP: my-app.example.com:21000 (or gateway IP:21000)

## Endpoints

### Public (no auth)
- GET /healthz         -> {ok, apps, online}
- GET /llms.txt        -> this guide (alias: GET /docs)
- GET /openapi.json    -> OpenAPI 3.1 schema

### Client self-service (X-Tunnel-App + Bearer <app-secret>)
- GET /api/me          -> own config, live session stats, gateway firewall ranges
- GET /api/me/config   -> tunnel-client.json template (secret redacted)
- GET /api/me/events   -> own recent audit/error events (?limit=50)
- PATCH /api/me         -> update own name, domains (if allowSelfDomains), and in-pool tcpPorts/udpPorts (if allowSelfPorts, capped by maxSelfPorts default 16)
- PATCH /api/me/domains -> update own domains (only if admin set allowSelfDomains: true)
- DELETE /api/me        -> unregister yourself (deletes app, drops session, frees domains/ports)

### Admin (Bearer <admin-token>)
- GET /api/info                  -> gateway info, firewall pool, used/free/suggested ports, warnings
- GET /api/sessions              -> live tunnels with byte/request/error counters
- GET /api/audit                 -> audit log (?app=<id>&action=<name>&limit=100)
- GET /api/apps                  -> list registered apps
- POST /api/apps                 -> create app (returns secret once + clientConfig + warnings)
- GET /api/apps/{id}             -> get app details
- PATCH /api/apps/{id}           -> update name, domains, tcpPorts, udpPorts, disabled, allowSelfDomains, allowSelfPorts, maxSelfPorts
- DELETE /api/apps/{id}          -> delete app and drop live session
- POST /api/apps/{id}/rotate-secret -> rotate secret, drop old session, return new secret once
- POST /api/apps/{id}/disconnect -> drop live session without deleting/disabling
- GET /metrics                   -> Prometheus text metrics

## Common Errors

- **502 "no tunnel connected for <host>":** No online tunnel-client registered that domain (check /api/me or /api/sessions).
- **502 "tunnel upstream error" (err=EOF):** tunnel-client is online, but nothing is listening on target in tunnel-client.json.
- **502 (malformed HTTP status code):** Your target replied raw non-HTTP bytes to an HTTPS request; use a raw TCP port instead or run an HTTP server.
- **TCP/UDP port timeout despite tunnel-gate listening:** The port is outside the OS firewall or cloud NSG/security group. Check warnings in /api/info.
- **409 overlap / conflict:** Another app already owns that domain or port range. Pick from freeTcpPorts / freeUdpPorts in /api/info.
`, panel, panel, panel, version, fwTCP, fwUDP, panel)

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
				"AppInput": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"name":             map[string]any{"type": "string"},
						"domains":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"tcpPorts":         map[string]any{"type": "array", "items": map[string]any{"type": "string", "example": "21000-21005"}},
						"udpPorts":         map[string]any{"type": "array", "items": map[string]any{"type": "string", "example": "22000-22005"}},
						"disabled":         map[string]any{"type": "boolean"},
						"allowSelfDomains": map[string]any{"type": "boolean"},
						"allowSelfPorts":   map[string]any{"type": "boolean"},
						"maxSelfPorts":     map[string]any{"type": "integer", "description": "Max total TCP+UDP ports allowed via PATCH /api/me (default 16)"},
					},
				},
			},
		},
		"paths": map[string]any{
			"/healthz":        map[string]any{"get": map[string]any{"summary": "Health check"}},
			"/llms.txt":       map[string]any{"get": map[string]any{"summary": "Markdown guide for users and AI agents"}},
			"/openapi.json":   map[string]any{"get": map[string]any{"summary": "OpenAPI 3.1 schema"}},
			"/api/info":       map[string]any{"get": map[string]any{"summary": "Gateway info, firewall pool, used/free/suggested ports, warnings", "security": []any{map[string]any{"AdminBearer": []any{}}}}},
			"/api/sessions":   map[string]any{"get": map[string]any{"summary": "Active tunnel sessions with live counters", "security": []any{map[string]any{"AdminBearer": []any{}}}}},
			"/api/audit":      map[string]any{"get": map[string]any{"summary": "Filtered audit log", "security": []any{map[string]any{"AdminBearer": []any{}}}}},
			"/metrics":        map[string]any{"get": map[string]any{"summary": "Prometheus metrics", "security": []any{map[string]any{"AdminBearer": []any{}}}}},
			"/api/me": map[string]any{
				"get":    map[string]any{"summary": "Caller app config, live session stats, and firewall ranges (plus free ports if allowSelfPorts)", "security": []any{map[string]any{"AppID": []any{}, "AppSecret": []any{}}}},
				"patch":  map[string]any{"summary": "Self-update name, domains (allowSelfDomains), or in-pool tcpPorts/udpPorts (allowSelfPorts, maxSelfPorts cap)", "security": []any{map[string]any{"AppID": []any{}, "AppSecret": []any{}}}},
				"delete": map[string]any{"summary": "Unregister caller app, drop live session, and free domains/ports", "security": []any{map[string]any{"AppID": []any{}, "AppSecret": []any{}}}},
			},
			"/api/me/config":  map[string]any{"get": map[string]any{"summary": "Caller tunnel-client.json template (secret redacted)", "security": []any{map[string]any{"AppID": []any{}, "AppSecret": []any{}}}}},
			"/api/me/events":  map[string]any{"get": map[string]any{"summary": "Caller own recent audit and error events", "security": []any{map[string]any{"AppID": []any{}, "AppSecret": []any{}}}}},
			"/api/me/domains": map[string]any{"patch": map[string]any{"summary": "Update caller domains (requires allowSelfDomains)", "security": []any{map[string]any{"AppID": []any{}, "AppSecret": []any{}}}}},
			"/api/apps": map[string]any{
				"get":  map[string]any{"summary": "List registered apps", "security": []any{map[string]any{"AdminBearer": []any{}}}},
				"post": map[string]any{"summary": "Register an app", "security": []any{map[string]any{"AdminBearer": []any{}}}, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/AppInput"}}}}},
			},
			"/api/apps/{id}": map[string]any{
				"get":    map[string]any{"summary": "Get app details", "security": []any{map[string]any{"AdminBearer": []any{}}}},
				"patch":  map[string]any{"summary": "Update app registration", "security": []any{map[string]any{"AdminBearer": []any{}}}, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/AppInput"}}}}},
				"delete": map[string]any{"summary": "Delete app and drop live session", "security": []any{map[string]any{"AdminBearer": []any{}}}},
			},
			"/api/apps/{id}/rotate-secret": map[string]any{"post": map[string]any{"summary": "Rotate app secret and disconnect old session", "security": []any{map[string]any{"AdminBearer": []any{}}}}},
			"/api/apps/{id}/disconnect":    map[string]any{"post": map[string]any{"summary": "Disconnect live session without disabling app", "security": []any{map[string]any{"AdminBearer": []any{}}}}},
		},
	}
	writeJSON(w, http.StatusOK, spec)
}
