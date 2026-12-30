package main

import (
	"crypto/subtle"
	"fmt"
	"html"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// AccessConfig stores optional per-tunnel edge protections (mini Cloudflare Access).
// Secret hashes are never serialized in JSON API responses.
type AccessConfig struct {
	IPAllowlist   string `json:"ipAllowlist,omitempty"`
	BasicUser     string `json:"basicUser,omitempty"`
	BasicPassHash string `json:"basicPassHash,omitempty"`
	TokenHash     string `json:"tokenHash,omitempty"`
}

// AccessView is the redacted representation returned by API endpoints.
type AccessView struct {
	IPAllowlist  string `json:"ipAllowlist,omitempty"`
	BasicUser    string `json:"basicUser,omitempty"`
	HasBasicAuth bool   `json:"hasBasicAuth,omitempty"`
	HasToken     bool   `json:"hasToken,omitempty"`
}

// AccessInput is accepted on POST/PATCH /api/apps to configure edge access control.
type AccessInput struct {
	IPAllowlist    *string `json:"ipAllowlist"`
	BasicUser      *string `json:"basicUser"`
	BasicPass      *string `json:"basicPass"`
	Token          *string `json:"token"`
	ClearBasicAuth bool    `json:"clearBasicAuth"`
	ClearToken     bool    `json:"clearToken"`
}

func (a AccessConfig) view() *AccessView {
	if a.IPAllowlist == "" && a.BasicPassHash == "" && a.TokenHash == "" {
		return nil
	}
	return &AccessView{
		IPAllowlist:  a.IPAllowlist,
		BasicUser:    a.BasicUser,
		HasBasicAuth: a.BasicUser != "" && a.BasicPassHash != "",
		HasToken:     a.TokenHash != "",
	}
}

func (a AccessConfig) enabled() bool {
	return a.IPAllowlist != "" || (a.BasicUser != "" && a.BasicPassHash != "") || a.TokenHash != ""
}

func validateIPAllowlist(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	for _, part := range strings.Split(s, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if strings.Contains(p, "/") {
			if _, err := netip.ParsePrefix(p); err != nil {
				return fmt.Errorf("invalid CIDR %q", p)
			}
		} else {
			if _, err := netip.ParseAddr(p); err != nil {
				return fmt.Errorf("invalid IP address %q", p)
			}
		}
	}
	return nil
}

func ipAllowedByList(ipStr, rawList string) bool {
	if strings.TrimSpace(rawList) == "" {
		return true
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, part := range strings.Split(rawList, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if strings.Contains(p, "/") {
			if pfx, perr := netip.ParsePrefix(p); perr == nil && pfx.Contains(addr) {
				return true
			}
		} else {
			if target, aerr := netip.ParseAddr(p); aerr == nil && target.Unmap() == addr {
				return true
			}
		}
	}
	return false
}

func applyAccessInput(cur AccessConfig, in *AccessInput) (AccessConfig, error) {
	if in == nil {
		return cur, nil
	}
	if in.IPAllowlist != nil {
		raw := strings.TrimSpace(*in.IPAllowlist)
		if err := validateIPAllowlist(raw); err != nil {
			return cur, err
		}
		cur.IPAllowlist = raw
	}
	if in.ClearBasicAuth {
		cur.BasicUser = ""
		cur.BasicPassHash = ""
	} else {
		if in.BasicUser != nil {
			cur.BasicUser = strings.TrimSpace(*in.BasicUser)
		}
		if in.BasicPass != nil && *in.BasicPass != "" {
			if cur.BasicUser == "" {
				return cur, fmt.Errorf("access.basicUser is required when setting basicPass")
			}
			hash, err := bcrypt.GenerateFromPassword([]byte(*in.BasicPass), bcryptCost)
			if err != nil {
				return cur, err
			}
			cur.BasicPassHash = string(hash)
		}
		if cur.BasicUser == "" {
			cur.BasicPassHash = ""
		}
	}
	if in.ClearToken {
		cur.TokenHash = ""
	} else if in.Token != nil && *in.Token != "" {
		if len(*in.Token) < 8 {
			return cur, fmt.Errorf("access.token must be at least 8 characters")
		}
		cur.TokenHash = hashSecret(strings.TrimSpace(*in.Token))
	}
	return cur, nil
}

func (s *Server) findAppForHost(host string) (App, bool) {
	h := normalizeHost(host)
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, a := range s.apps {
		for _, d := range a.Domains {
			if normalizeHost(d) == h {
				return a, true
			}
		}
	}
	for _, a := range s.apps {
		if domainListAllows(a.Domains, h) {
			return a, true
		}
	}
	return App{}, false
}

func (s *Server) httpProxyHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := normalizeHost(r.Host)
		if app, ok := s.findAppForHost(host); ok {
			if app.Disabled {
				s.writeOfflineResponse(w, r, host, "Tunnel is disabled", http.StatusServiceUnavailable)
				return
			}
			if app.Access.enabled() && !s.checkAccessGate(w, r, app) {
				return
			}
		}
		s.proxy.ServeHTTP(w, r)
	})
}

func (s *Server) checkAccessGate(w http.ResponseWriter, r *http.Request, app App) bool {
	ip := clientIP(r)
	if app.Access.IPAllowlist != "" && !ipAllowedByList(ip, app.Access.IPAllowlist) {
		s.audit.recordThrottled("access-ip:"+app.ID+":"+ip, 30*time.Second, AuditEvent{
			Action:  "access.deny",
			Actor:   "proxy",
			AppID:   app.ID,
			AppName: app.Name,
			Remote:  ip,
			Detail:  "ip not in allowlist",
		})
		http.Error(w, "forbidden: IP not allowed\n", http.StatusForbidden)
		return false
	}
	hasBasic := app.Access.BasicUser != "" && app.Access.BasicPassHash != ""
	hasTok := app.Access.TokenHash != ""
	if !hasBasic && !hasTok {
		return true
	}
	if hasTok {
		tok := strings.TrimSpace(r.Header.Get("X-TunnelGate-Token"))
		if tok == "" {
			tok = bearerToken(r)
		}
		if tok == "" {
			tok = strings.TrimSpace(r.URL.Query().Get("tg_token"))
		}
		if tok != "" && secureEq(hashSecret(tok), app.Access.TokenHash) {
			return true
		}
	}
	if hasBasic {
		user, pass, ok := r.BasicAuth()
		if ok && subtle.ConstantTimeCompare([]byte(user), []byte(app.Access.BasicUser)) == 1 &&
			bcrypt.CompareHashAndPassword([]byte(app.Access.BasicPassHash), []byte(pass)) == nil {
			return true
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="TunnelGate"`)
	}
	s.audit.recordThrottled("access-auth:"+app.ID+":"+ip, 30*time.Second, AuditEvent{
		Action:  "access.deny",
		Actor:   "proxy",
		AppID:   app.ID,
		AppName: app.Name,
		Remote:  ip,
		Detail:  "missing or invalid access credentials",
	})
	http.Error(w, "unauthorized\n", http.StatusUnauthorized)
	return false
}

func (s *Server) writeOfflineResponse(w http.ResponseWriter, r *http.Request, host, message string, status int) {
	if !strings.Contains(r.Header.Get("Accept"), "text/html") || strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, message+" ("+host+")\n", status)
		return
	}
	safeHost := html.EscapeString(host)
	safeMsg := html.EscapeString(message)
	panel := s.reservedHost
	panelLink := ""
	if panel != "" {
		panelLink = fmt.Sprintf(`<a class="btn" href="https://%s">Open TunnelGate</a>`, html.EscapeString(panel))
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<meta http-equiv="refresh" content="5" />
<title>Tunnel Offline — %s</title>
<style>
  :root { color-scheme: light dark; --bg:#f8fafc; --card:#ffffff; --bd:#e2e8f0; --fg:#0f172a; --mut:#64748b; --acc:#059669; }
  @media (prefers-color-scheme: dark) { :root { --bg:#020617; --card:#0f172a; --bd:#1e293b; --fg:#f8fafc; --mut:#94a3b8; } }
  * { box-sizing: border-box; }
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; padding:24px; background:var(--bg); color:var(--fg); font-family:ui-sans-serif,system-ui,-apple-system,sans-serif; }
  .card { max-width:460px; width:100%%; background:var(--card); border:1px solid var(--bd); border-radius:16px; padding:28px; box-shadow:0 4px 20px rgba(0,0,0,.05); }
  .badge { display:inline-block; font-size:11px; font-weight:700; letter-spacing:.04em; text-transform:uppercase; padding:4px 10px; border-radius:999px; background:rgba(245,158,11,.14); color:#b45309; border:1px solid rgba(245,158,11,.35); }
  @media (prefers-color-scheme: dark) { .badge { color:#fcd34d; } }
  h1 { margin:14px 0 6px; font-size:20px; }
  p { margin:0 0 14px; font-size:14px; line-height:1.5; color:var(--mut); }
  code { font-family:ui-monospace,monospace; font-size:13px; padding:2px 6px; border-radius:6px; border:1px solid var(--bd); color:var(--fg); }
  .row { display:flex; gap:10px; flex-wrap:wrap; margin-top:18px; align-items:center; justify-content:space-between; font-size:12px; color:var(--mut); }
  .btn { text-decoration:none; background:var(--acc); color:#fff; padding:8px 14px; border-radius:8px; font-weight:600; font-size:13px; }
</style>
</head>
<body>
  <div class="card">
    <span class="badge">Tunnel Offline · %d</span>
    <h1>%s</h1>
    <p><code>%s</code> is registered with TunnelGate, but its client isn't connected right now. The host may be sleeping or restarting.</p>
    <div class="row">
      <span>Auto-retrying in 5 seconds…</span>
      %s
    </div>
  </div>
</body>
</html>`, safeHost, status, safeMsg, safeHost, panelLink)
}
