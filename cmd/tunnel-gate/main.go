// Command tunnel-gate is a standalone multi-domain, multi-app reverse tunnel
// server using WebSocket + yamux, sitting behind Caddy for automatic wildcard
// and on-demand Let's Encrypt TLS.
//
// Endpoints on -addr (127.0.0.1:7501, routed via tunnel.example.com):
//   - GET  /healthz
//   - GET  /connect                          (WSS tunnel endpoint for tunnel-client)
//   - GET  /tls-ask?domain=<host>            (loopback-only Caddy on_demand_tls gate)
//   - GET/POST/PATCH/DELETE /api/apps[/{id}] (Bearer admin token)
//
// Endpoint on -http-addr (127.0.0.1:18080, routed via Caddy catch-all):
//   - Proxies HTTP/1.1 + WebSocket upgrades by Host to the matching live tunnel.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"

	"tunnel-gate/internal/transport"
)

const version = "0.5.5"

// TLSRule authorizes an app to expose a hostname + ALPN protocol on shared port 443.
type TLSRule struct {
	Domain string `json:"domain"`
	ALPN   string `json:"alpn"`
	Mode   string `json:"mode,omitempty"` // "terminate" (default) or "passthrough"
}

type PortRange struct {
	Start  int    `json:"start"`
	End    int    `json:"end"`
	BindIP string `json:"bindIP,omitempty"`
}

func (r PortRange) Contains(p int) bool {
	return p > 0 && p >= r.Start && p <= r.End
}

type portBind struct {
	Port   int
	BindIP string
}

func (pb portBind) label() string {
	if pb.BindIP == "" {
		return strconv.Itoa(pb.Port)
	}
	return net.JoinHostPort(pb.BindIP, strconv.Itoa(pb.Port))
}

func normalizeBindIP(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	s = strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", fmt.Errorf("invalid bindIP %q", raw)
	}
	return addr.Unmap().String(), nil
}

func bindIPsConflict(a, b string) bool {
	if a == "" || b == "" {
		return true
	}
	return a == b
}

func listenNetworkForBind(base, bindIP string) (string, string) {
	if bindIP == "" {
		return base, ""
	}
	addr, err := netip.ParseAddr(bindIP)
	if err == nil && addr.Is4() {
		return base + "4", bindIP
	}
	return base + "6", bindIP
}

type App struct {
	ID                 string      `json:"id"`
	OwnerUserID        string      `json:"ownerUserId,omitempty"`
	Name               string      `json:"name"`
	SecretHash       string      `json:"secretHash"`
	Domains            []string    `json:"domains,omitempty"`
	TCPPorts           []PortRange `json:"tcpPorts,omitempty"`
	UDPPorts           []PortRange `json:"udpPorts,omitempty"`
	TLSRules           []TLSRule    `json:"tlsRoutes,omitempty"`
	Access             AccessConfig `json:"-"`
	Ephemeral          bool         `json:"ephemeral,omitempty"`
	AnonIP             string       `json:"-"`
	Disabled           bool         `json:"disabled,omitempty"`
	AllowSelfDomains   bool        `json:"allowSelfDomains,omitempty"`
	AllowSelfPorts     bool        `json:"allowSelfPorts,omitempty"`
	AllowSpecificPorts bool        `json:"allowSpecificPorts,omitempty"`
	MaxSelfPorts       int         `json:"maxSelfPorts,omitempty"`
	CreatedAt          int64       `json:"createdAt"`
	UpdatedAt        int64       `json:"updatedAt"`
}

type stateFile struct {
	Apps []App `json:"apps"`
}

type activeSession struct {
	appID       string
	appName     string
	remoteAddr  string
	connectedAt int64
	sess        *yamux.Session
	domains     []string
	tcpPorts    []int
	udpPorts    []int
	tcpBinds    []portBind
	udpBinds    []portBind
	tlsRoutes   []transport.TLSRoute
	closers     []io.Closer
	closed      chan struct{}

	httpReqs atomic.Int64
	tcpConns atomic.Int64
	tlsConns atomic.Int64
	udpPkts  atomic.Int64
	bytesIn  atomic.Int64
	bytesOut atomic.Int64

	errMu       sync.Mutex
	lastError   string
	lastErrorAt int64
}

func (a *activeSession) closeAll() {
	for _, c := range a.closers {
		_ = c.Close()
	}
	_ = a.sess.Close()
}

type Server struct {
	addr         string
	httpAddr     string
	dataPath     string
	adminToken    string
	reservedHost       string
	defaultDomain      string
	releaseRepo        string
	ipv6ProvisionCmd   string
	ipv6ReleaseCmd     string
	ipv6PrimaryIPs     []string
	ipv6ReleaseFn      func(context.Context, string) error
	hostIPv6Fn         func() []string
	primaryIPv6Fn      func() map[string]bool
	ipv6Mu             sync.Mutex
	caddyHTTPSAddr     string
	caddyProxyProtocol bool
	certs              *certStore
	fwTCP              []PortRange
	fwUDP              []PortRange
	startedAt    int64
	db                 *sql.DB
	anonDefaultEnabled bool
	authLimiter        *ipRateLimiter
	anonLimiter        *ipRateLimiter
	audit              *auditLog
	log          *slog.Logger

	totalHTTPReqs atomic.Int64
	totalTCPConns atomic.Int64
	totalUDPPkts  atomic.Int64
	totalBytesIn  atomic.Int64
	totalBytesOut atomic.Int64
	totalErrors   atomic.Int64

	mu       sync.RWMutex
	apps     map[string]App
	sessions map[string]*activeSession
	proxy    *httputil.ReverseProxy
}

func main() {
	addr := flag.String("addr", "127.0.0.1:7501", "control/admin/ws listen address (keep on loopback)")
	httpAddr := flag.String("http-addr", "127.0.0.1:18080", "HTTP vhost proxy listen address (Caddy forwards here)")
	dataPath := flag.String("data", "/var/lib/tunnel-gate/apps.json", "legacy JSON store path (auto-imported into SQLite on first boot)")
	dbPath := flag.String("db", "/var/lib/tunnel-gate/tunnel-gate.db", "SQLite database path (empty to disable DB and use JSON only)")
	allowSignup := flag.Bool("allow-signup", false, "allow open user signup without invite codes (initial default; changeable in Admin UI)")
	allowAnonShare := flag.Bool("allow-anon-share", false, "allow anonymous quick HTTPS tunnels via POST /api/public/share (initial default; changeable in Admin UI)")
	adminTokenFile := flag.String("admin-token-file", "/etc/tunnel-gate/admin_token", "admin bearer token file")
	reservedHost := flag.String("panel-host", "tunnel.example.com", "host served directly by tunnel-gate")
	defaultDomain := flag.String("default-domain", "", "default wildcard domain for auto-assigned app subdomains (e.g. trytunnelgate.example.com)")
	releaseRepo := flag.String("release-repo", defaultReleaseRepo, "GitHub owner/repo used by /install.sh and /install.ps1")
	ipv6ProvisionCmd := flag.String("ipv6-provision-cmd", "", "optional helper script executed to attach a new secondary IPv6 address when all host IPv6s are busy on a requested port")
	ipv6ReleaseCmd := flag.String("ipv6-release-cmd", "", "optional helper script executed to detach an unused secondary IPv6 address (receives the IPv6 address as $1)")
	ipv6Primary := flag.String("ipv6-primary", "", "optional comma-separated primary IPv6 address(es) protected from release (in addition to auto-detected DHCPv6 dynamic addresses)")
	fwTCPSpec := flag.String("firewall-tcp-ports", "", "comma-separated pre-opened public TCP port ranges (e.g. 10000-32767)")
	fwUDPSpec := flag.String("firewall-udp-ports", "", "comma-separated pre-opened public UDP port ranges (e.g. 10000-32767)")
	tlsMuxAddr := flag.String("tls-mux-addr", "", "optional TLS SNI+ALPN multiplexer listen address (e.g. :443 or :9443); unmatched traffic splices to -caddy-https-addr")
	caddyHTTPSAddr := flag.String("caddy-https-addr", "127.0.0.1:8443", "upstream Caddy HTTPS address for unmatched TLS traffic when -tls-mux-addr is set")
	caddyCertDir := flag.String("caddy-cert-dir", "/caddy/certificates/acme-v02.api.letsencrypt.org-directory", "read-only Caddy certificate directory for TLS terminate mode")
	caddyProxyProto := flag.Bool("caddy-proxy-protocol", true, "prepend HAProxy PROXY protocol v1 header when splicing to Caddy")
	auditPath := flag.String("audit-log", "", "JSONL audit log path (defaults to audit.jsonl beside -data)")
	flag.Parse()

	log := slog.New(slog.NewTextHandler(os.Stdout, nil))
	adminTok, err := readSecretFile(*adminTokenFile)
	if err != nil {
		log.Error("admin token", "err", err)
		os.Exit(1)
	}
	fwTCP, err := parseRangeListFlag(*fwTCPSpec)
	if err != nil {
		log.Error("firewall-tcp-ports", "err", err)
		os.Exit(1)
	}
	fwUDP, err := parseRangeListFlag(*fwUDPSpec)
	if err != nil {
		log.Error("firewall-udp-ports", "err", err)
		os.Exit(1)
	}
	resolvedAudit := strings.TrimSpace(*auditPath)
	if resolvedAudit == "" {
		resolvedAudit = filepath.Join(filepath.Dir(*dataPath), "audit.jsonl")
	}
	s := newServer(*addr, *httpAddr, *dataPath, adminTok, *reservedHost, log)
	s.defaultDomain = normalizeHost(*defaultDomain)
	s.releaseRepo = strings.TrimSpace(*releaseRepo)
	s.ipv6ProvisionCmd = strings.TrimSpace(*ipv6ProvisionCmd)
	s.ipv6ReleaseCmd = strings.TrimSpace(*ipv6ReleaseCmd)
	for _, part := range strings.Split(*ipv6Primary, ",") {
		if canon, perr := normalizeBindIP(part); perr == nil && canon != "" {
			s.ipv6PrimaryIPs = append(s.ipv6PrimaryIPs, canon)
		}
	}
	s.anonDefaultEnabled = *allowAnonShare
	s.caddyHTTPSAddr = strings.TrimSpace(*caddyHTTPSAddr)
	s.caddyProxyProtocol = *caddyProxyProto
	s.certs = newCertStore(*caddyCertDir)
	s.fwTCP = mergeRanges(fwTCP)
	s.fwUDP = mergeRanges(fwUDP)
	s.audit = newAuditLog(resolvedAudit)
	if strings.TrimSpace(*dbPath) != "" {
		db, derr := openDB(strings.TrimSpace(*dbPath))
		if derr != nil {
			log.Error("open sqlite db", "path", *dbPath, "err", derr)
			os.Exit(1)
		}
		defer db.Close()
		if aerr := s.attachDB(db, *dataPath, *allowSignup); aerr != nil {
			log.Error("init sqlite store", "err", aerr)
			os.Exit(1)
		}
		go func() {
			t := time.NewTicker(1 * time.Hour)
			defer t.Stop()
			for range t.C {
				s.cleanupExpiredSessions()
			}
		}()
	} else if err := s.load(); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Error("load state", "err", err)
		os.Exit(1)
	}

	ctrlSrv := &http.Server{
		Addr:              s.addr,
		Handler:           s.controlRoutes(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	proxySrv := &http.Server{
		Addr:              s.httpAddr,
		Handler:           s.httpProxyHandler(),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 3)
	go func() {
		log.Info("tunnel-gate control listening", "addr", s.addr, "apps", len(s.apps), "panelHost", s.reservedHost)
		errCh <- ctrlSrv.ListenAndServe()
	}()
	go func() {
		log.Info("tunnel-gate http proxy listening", "addr", s.httpAddr)
		errCh <- proxySrv.ListenAndServe()
	}()
	if strings.TrimSpace(*tlsMuxAddr) != "" {
		muxLn, merr := net.Listen("tcp", strings.TrimSpace(*tlsMuxAddr))
		if merr != nil {
			log.Error("tls mux listen", "addr", *tlsMuxAddr, "err", merr)
			os.Exit(1)
		}
		go func() {
			log.Info("tunnel-gate tls SNI+ALPN mux listening", "addr", muxLn.Addr().String(), "caddy", s.caddyHTTPSAddr, "proxyProto", s.caddyProxyProtocol)
			s.serveTLSMux(muxLn)
			errCh <- errors.New("tls mux stopped")
		}()
	}
	if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("server stopped", "err", err)
		os.Exit(1)
	}
}

func newServer(addr, httpAddr, dataPath, adminToken, reservedHost string, log *slog.Logger) *Server {
	s := &Server{
		addr:         addr,
		httpAddr:     httpAddr,
		dataPath:     dataPath,
		adminToken:   adminToken,
		reservedHost: normalizeHost(reservedHost),
		startedAt:    time.Now().Unix(),
		authLimiter:  newIPRateLimiter(12, time.Minute),
		anonLimiter:  newIPRateLimiter(anonRateLimitMax, anonRateLimitWindow),
		audit:        newAuditLog(""),
		log:          log,
		apps:         map[string]App{},
		sessions:     map[string]*activeSession{},
	}
	tr := &http.Transport{
		DialContext:           s.dialHTTPBackend,
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: 5 * time.Minute,
	}
	s.proxy = &httputil.ReverseProxy{
		Transport:     tr,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = pr.In.Host
			pr.Out.Host = pr.In.Host
			pr.Out.Header.Del("CF-Connecting-IP")
			if xff := pr.In.Header.Get("X-Forwarded-For"); xff != "" {
				pr.Out.Header.Set("X-Forwarded-For", xff)
			} else {
				pr.SetXForwarded()
			}
			if pr.In.Header.Get("X-Forwarded-Proto") != "" {
				pr.Out.Header.Set("X-Forwarded-Proto", pr.In.Header.Get("X-Forwarded-Proto"))
			} else {
				pr.Out.Header.Set("X-Forwarded-Proto", "https")
			}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			s.totalErrors.Add(1)
			host := normalizeHost(r.Host)
			if errors.Is(err, errNoRoute) {
				s.audit.recordThrottled("http-noroute:"+host, 30*time.Second, AuditEvent{
					Action: "http.error",
					Actor:  "proxy",
					Remote: clientIP(r),
					Detail: fmt.Sprintf("host=%s err=no live tunnel", host),
				})
				s.writeOfflineResponse(w, r, host, "Tunnel is offline", http.StatusBadGateway)
				return
			}
			if as := s.findSessionForHost(host); as != nil {
				as.recordError(err.Error())
				s.audit.recordThrottled("http-err:"+as.appID+":"+err.Error(), 15*time.Second, AuditEvent{
					Action:  "http.error",
					Actor:   "proxy",
					AppID:   as.appID,
					AppName: as.appName,
					Remote:  clientIP(r),
					Detail:  fmt.Sprintf("host=%s err=%s", host, err.Error()),
				})
			}
			s.log.Warn("http proxy error", "host", r.Host, "err", err)
			s.writeOfflineResponse(w, r, host, "Upstream unreachable", http.StatusBadGateway)
		},
	}
	return s
}

var errNoRoute = errors.New("no live tunnel for host")

type countingConn struct {
	net.Conn
	sess *activeSession
	srv  *Server
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.sess.bytesOut.Add(int64(n))
		c.srv.totalBytesOut.Add(int64(n))
	}
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.sess.bytesIn.Add(int64(n))
		c.srv.totalBytesIn.Add(int64(n))
	}
	return n, err
}

func (s *Server) dialHTTPBackend(_ context.Context, _, addr string) (net.Conn, error) {
	host := normalizeHost(addr)
	sess := s.findSessionForHost(host)
	if sess == nil {
		return nil, errNoRoute
	}
	stream, err := sess.sess.OpenStream()
	if err != nil {
		return nil, err
	}
	if err := transport.WriteFrame(stream, transport.StreamHeader{Kind: "http", Host: host}); err != nil {
		_ = stream.Close()
		return nil, err
	}
	sess.httpReqs.Add(1)
	s.totalHTTPReqs.Add(1)
	_ = stream.SetDeadline(time.Time{})
	return &countingConn{Conn: stream, sess: sess, srv: s}, nil
}

func (s *Server) findSessionForHost(host string) *activeSession {
	h := normalizeHost(host)
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, as := range s.sessions {
		for _, d := range as.domains {
			if normalizeHost(d) == h {
				return as
			}
		}
	}
	for _, as := range s.sessions {
		if domainListAllows(as.domains, h) {
			return as
		}
	}
	return nil
}

func (s *Server) controlRoutes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.RLock()
		nApps := len(s.apps)
		nOnline := len(s.sessions)
		s.mu.RUnlock()
		writeJSON(w, 200, map[string]any{"ok": true, "apps": nApps, "online": nOnline})
	})
	mux.HandleFunc("GET /connect", s.handleConnect)
	mux.HandleFunc("GET /tls-ask", s.handleTLSAsk)
	mux.HandleFunc("GET /llms.txt", s.handleLLMsTxt)
	mux.HandleFunc("GET /docs", s.handleLLMsTxt)
	mux.HandleFunc("GET /openapi.json", s.handleOpenAPI)
	mux.HandleFunc("GET /install.sh", s.handleInstallSh)
	mux.HandleFunc("GET /install.ps1", s.handleInstallPS1)
	mux.HandleFunc("POST /api/public/share", s.handlePublicShare)

	mux.HandleFunc("GET /api/auth/me", s.handleAuthMe)
	mux.HandleFunc("POST /api/auth/setup", s.handleAuthSetup)
	mux.HandleFunc("POST /api/auth/login", s.handleAuthLogin)
	mux.HandleFunc("POST /api/auth/logout", s.handleAuthLogout)
	mux.HandleFunc("POST /api/auth/signup", s.handleAuthSignup)

	mux.HandleFunc("GET /api/overview", s.requireAuth(s.handleOverview))
	mux.HandleFunc("GET /api/tokens", s.requireAuth(s.handleListTokens))
	mux.HandleFunc("POST /api/tokens", s.requireAuth(s.handleCreateToken))
	mux.HandleFunc("DELETE /api/tokens/{id}", s.requireAuth(s.handleDeleteToken))

	mux.HandleFunc("GET /api/admin/users", s.requireAdminCaller(s.handleAdminListUsers))
	mux.HandleFunc("POST /api/admin/users", s.requireAdminCaller(s.handleAdminCreateUser))
	mux.HandleFunc("PATCH /api/admin/users/{id}", s.requireAdminCaller(s.handleAdminUpdateUser))
	mux.HandleFunc("DELETE /api/admin/users/{id}", s.requireAdminCaller(s.handleAdminDeleteUser))
	mux.HandleFunc("GET /api/admin/invites", s.requireAdminCaller(s.handleAdminListInvites))
	mux.HandleFunc("POST /api/admin/invites", s.requireAdminCaller(s.handleAdminCreateInvite))
	mux.HandleFunc("DELETE /api/admin/invites", s.requireAdminCaller(s.handleAdminPurgeInvites))
	mux.HandleFunc("DELETE /api/admin/invites/{id}", s.requireAdminCaller(s.handleAdminDeleteInvite))
	mux.HandleFunc("GET /api/admin/settings", s.requireAdminCaller(s.handleAdminGetSettings))
	mux.HandleFunc("PATCH /api/admin/settings", s.requireAdminCaller(s.handleAdminUpdateSettings))
	mux.HandleFunc("GET /api/admin/ipv6", s.requireAdminCaller(s.handleAdminListIPv6))
	mux.HandleFunc("POST /api/admin/ipv6", s.requireAdminCaller(s.handleAdminProvisionIPv6))
	mux.HandleFunc("DELETE /api/admin/ipv6/{ip}", s.requireAdminCaller(s.handleAdminReleaseIPv6))

	mux.HandleFunc("GET /api/me", s.requireApp(s.handleMe))
	mux.HandleFunc("GET /api/me/config", s.requireApp(s.handleMeConfig))
	mux.HandleFunc("GET /api/me/events", s.requireApp(s.handleMeEvents))
	mux.HandleFunc("PATCH /api/me", s.requireApp(s.handleMePatch))
	mux.HandleFunc("PATCH /api/me/domains", s.requireApp(s.handleMeDomains))
	mux.HandleFunc("POST /api/me/ports", s.requireApp(s.handleMeAllocatePort))
	mux.HandleFunc("POST /api/me/bind-ip", s.requireApp(s.handleMeAllocateBindIP))
	mux.HandleFunc("DELETE /api/me/ports/{proto}/{port}", s.requireApp(s.handleMeReleasePort))
	mux.HandleFunc("DELETE /api/me", s.requireApp(s.handleMeDelete))

	mux.HandleFunc("GET /api/info", s.requireAdmin(s.handleInfo))
	mux.HandleFunc("GET /api/sessions", s.requireAdmin(s.handleListSessions))
	mux.HandleFunc("GET /api/audit", s.requireAdmin(s.handleAudit))
	mux.HandleFunc("GET /metrics", s.requireAdmin(s.handleMetrics))

	mux.HandleFunc("GET /api/apps", s.requireAuth(s.handleListApps))
	mux.HandleFunc("POST /api/apps", s.requireAuth(s.handleCreateApp))
	mux.HandleFunc("GET /api/apps/{id}", s.requireAuth(s.handleGetApp))
	mux.HandleFunc("PATCH /api/apps/{id}", s.requireAuth(s.handleUpdateApp))
	mux.HandleFunc("DELETE /api/apps/{id}", s.requireAuth(s.handleDeleteApp))
	mux.HandleFunc("GET /api/apps/{id}/events", s.requireAuth(s.handleAppEvents))
	mux.HandleFunc("POST /api/apps/{id}/ports", s.requireAuth(s.handleAppAllocatePort))
	mux.HandleFunc("DELETE /api/apps/{id}/ports/{proto}/{port}", s.requireAuth(s.handleAppReleasePort))
	mux.HandleFunc("POST /api/apps/{id}/rotate-secret", s.requireAuth(s.handleRotateSecret))
	mux.HandleFunc("POST /api/apps/{id}/disconnect", s.requireAuth(s.handleDisconnectApp))

	mux.Handle("/", s.spaHandler())
	return mux
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	appID := strings.TrimSpace(r.Header.Get("X-Tunnel-App"))
	secret := bearerToken(r)
	remote := clientIP(r)
	app, err := s.authApp(appID, secret)
	if err != nil {
		s.audit.recordThrottled("connect-auth:"+remote+":"+appID, 15*time.Second, AuditEvent{
			Action: "auth.fail",
			Actor:  "client",
			AppID:  appID,
			Remote: remote,
			Detail: "connect: " + err.Error(),
		})
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: []string{"*"}})
	if err != nil {
		return
	}
	ws.SetReadLimit(4 << 20)
	sess, err := yamux.Server(transport.NewWSConn(ws), transport.YamuxConfig())
	if err != nil {
		_ = ws.Close(websocket.StatusInternalError, "yamux")
		return
	}

	regStream, err := acceptStreamWithTimeout(sess, 15*time.Second)
	if err != nil {
		_ = sess.Close()
		return
	}
	var hello transport.ClientHello
	if err := transport.ReadFrame(regStream, &hello); err != nil {
		_ = transport.WriteFrame(regStream, transport.ServerAck{OK: false, Error: "invalid hello frame"})
		_ = regStream.Close()
		_ = sess.Close()
		return
	}
	domains, tcpBinds, udpBinds, tlsRoutes, err := s.validateHello(app, hello)
	if err != nil {
		_ = transport.WriteFrame(regStream, transport.ServerAck{OK: false, Error: err.Error()})
		_ = regStream.Close()
		_ = sess.Close()
		s.audit.record(AuditEvent{
			Action:  "tunnel.reject",
			Actor:   "app:" + app.ID,
			AppID:   app.ID,
			AppName: app.Name,
			Remote:  remote,
			Detail:  err.Error(),
		})
		s.log.Warn("tunnel registration rejected", "app", app.Name, "err", err)
		return
	}

	tcpPorts := make([]int, 0, len(tcpBinds))
	for _, b := range tcpBinds {
		tcpPorts = append(tcpPorts, b.Port)
	}
	udpPorts := make([]int, 0, len(udpBinds))
	for _, b := range udpBinds {
		udpPorts = append(udpPorts, b.Port)
	}

	s.mu.Lock()
	old := s.sessions[app.ID]
	delete(s.sessions, app.ID)
	s.mu.Unlock()
	if old != nil {
		old.closeAll()
		select {
		case <-old.closed:
		case <-time.After(2 * time.Second):
		}
	}

	as := &activeSession{
		appID:       app.ID,
		appName:     app.Name,
		remoteAddr:  remote,
		connectedAt: time.Now().Unix(),
		sess:        sess,
		domains:     domains,
		tcpPorts:    tcpPorts,
		udpPorts:    udpPorts,
		tcpBinds:    tcpBinds,
		udpBinds:    udpBinds,
		tlsRoutes:   tlsRoutes,
		closed:      make(chan struct{}),
	}
	for _, b := range tcpBinds {
		netName, ip := listenNetworkForBind("tcp", b.BindIP)
		addr := fmt.Sprintf(":%d", b.Port)
		if ip != "" {
			addr = net.JoinHostPort(ip, strconv.Itoa(b.Port))
		}
		ln, lerr := net.Listen(netName, addr)
		if lerr != nil {
			as.closeAll()
			_ = transport.WriteFrame(regStream, transport.ServerAck{OK: false, Error: fmt.Sprintf("tcp listen %s: %v", b.label(), lerr)})
			_ = regStream.Close()
			return
		}
		as.closers = append(as.closers, ln)
		go s.serveTCPListener(as, b.Port, b.BindIP, ln)
	}
	for _, b := range udpBinds {
		netName, ip := listenNetworkForBind("udp", b.BindIP)
		addr := fmt.Sprintf(":%d", b.Port)
		if ip != "" {
			addr = net.JoinHostPort(ip, strconv.Itoa(b.Port))
		}
		pc, uerr := net.ListenPacket(netName, addr)
		if uerr != nil {
			as.closeAll()
			_ = transport.WriteFrame(regStream, transport.ServerAck{OK: false, Error: fmt.Sprintf("udp listen %s: %v", b.label(), uerr)})
			_ = regStream.Close()
			return
		}
		as.closers = append(as.closers, pc)
		go s.serveUDPListener(as, b.Port, b.BindIP, pc)
	}

	s.mu.Lock()
	s.sessions[app.ID] = as
	s.mu.Unlock()
	if err := transport.WriteFrame(regStream, transport.ServerAck{OK: true}); err != nil {
		s.dropSession(as)
		_ = regStream.Close()
		return
	}
	_ = regStream.Close()

	s.audit.record(AuditEvent{
		Action:  "tunnel.connect",
		Actor:   "app:" + app.ID,
		AppID:   app.ID,
		AppName: app.Name,
		Remote:  remote,
		Detail:  fmt.Sprintf("domains=%v tcp=%v udp=%v", domains, tcpPorts, udpPorts),
	})
	s.log.Info("tunnel connected", "app", app.Name, "domains", domains, "tcp", tcpPorts, "udp", udpPorts)
	var ttlTimer *time.Timer
	if app.AnonIP != "" {
		st := s.loadSettings()
		ttlMin := st.AnonMaxTTLMinutes
		if ttlMin <= 0 {
			ttlMin = defaultAnonMaxTTLMin
		}
		ttlTimer = time.AfterFunc(time.Duration(ttlMin)*time.Minute, func() {
			s.expireAnonTunnel(app.ID, app.Name)
		})
	}
	<-sess.CloseChan()
	if ttlTimer != nil {
		ttlTimer.Stop()
	}
	s.dropSession(as)
	s.audit.record(AuditEvent{
		Action:  "tunnel.disconnect",
		Actor:   "app:" + app.ID,
		AppID:   app.ID,
		AppName: app.Name,
		Remote:  remote,
	})
	s.log.Info("tunnel disconnected", "app", app.Name)
	if app.Ephemeral {
		go func(id, name string) {
			time.Sleep(anonGraceCleanupDelay)
			s.mu.Lock()
			if _, reconnected := s.sessions[id]; reconnected {
				s.mu.Unlock()
				return
			}
			cur, ok := s.apps[id]
			if !ok || !cur.Ephemeral {
				s.mu.Unlock()
				return
			}
			delete(s.apps, id)
			_ = s.removeAppLocked(id)
			s.mu.Unlock()
			s.audit.record(AuditEvent{Action: "app.ephemeral_cleanup", Actor: "system", AppID: id, AppName: name})
			s.log.Info("ephemeral tunnel cleaned up", "id", id, "name", name)
		}(app.ID, app.Name)
	}
}

func (s *Server) dropSession(as *activeSession) {
	s.mu.Lock()
	if s.sessions[as.appID] == as {
		delete(s.sessions, as.appID)
	}
	s.mu.Unlock()
	as.closeAll()
	select {
	case <-as.closed:
	default:
		close(as.closed)
	}
}

func (s *Server) validateHello(app App, h transport.ClientHello) (domains []string, tcpBinds, udpBinds []portBind, tlsRoutes []transport.TLSRoute, err error) {
	seenD := map[string]bool{}
	for _, rt := range h.HTTP {
		for _, raw := range rt.Domains {
			d := normalizeHost(raw)
			if d == "" || isBlockedGatewayHost(d, s.reservedHost) {
				return nil, nil, nil, nil, fmt.Errorf("domain %q is not permitted", raw)
			}
			if !domainListAllows(app.Domains, d) {
				return nil, nil, nil, nil, fmt.Errorf("domain %q is not registered for app %s", d, app.Name)
			}
			if !seenD[d] {
				seenD[d] = true
				domains = append(domains, d)
			}
		}
	}
	seenTCP := map[portBind]bool{}
	for _, rt := range h.TCP {
		bip, berr := normalizeBindIP(rt.BindIP)
		if berr != nil {
			return nil, nil, nil, nil, fmt.Errorf("tcp port %d: %w", rt.PublicPort, berr)
		}
		if !portListAllowsBind(app.TCPPorts, rt.PublicPort, bip) {
			return nil, nil, nil, nil, fmt.Errorf("tcp port %s is not registered for app %s", (portBind{Port: rt.PublicPort, BindIP: bip}).label(), app.Name)
		}
		key := portBind{Port: rt.PublicPort, BindIP: bip}
		if seenTCP[key] {
			continue
		}
		for existing := range seenTCP {
			if existing.Port == key.Port && bindIPsConflict(existing.BindIP, key.BindIP) {
				return nil, nil, nil, nil, fmt.Errorf("tcp bind %s conflicts with %s", key.label(), existing.label())
			}
		}
		seenTCP[key] = true
		tcpBinds = append(tcpBinds, key)
	}
	seenUDP := map[portBind]bool{}
	for _, rt := range h.UDP {
		bip, berr := normalizeBindIP(rt.BindIP)
		if berr != nil {
			return nil, nil, nil, nil, fmt.Errorf("udp port %d: %w", rt.PublicPort, berr)
		}
		if !portListAllowsBind(app.UDPPorts, rt.PublicPort, bip) {
			return nil, nil, nil, nil, fmt.Errorf("udp port %s is not registered for app %s", (portBind{Port: rt.PublicPort, BindIP: bip}).label(), app.Name)
		}
		key := portBind{Port: rt.PublicPort, BindIP: bip}
		if seenUDP[key] {
			continue
		}
		for existing := range seenUDP {
			if existing.Port == key.Port && bindIPsConflict(existing.BindIP, key.BindIP) {
				return nil, nil, nil, nil, fmt.Errorf("udp bind %s conflicts with %s", key.label(), existing.label())
			}
		}
		seenUDP[key] = true
		udpBinds = append(udpBinds, key)
	}
	for _, rt := range h.TLS {
		alpn := strings.ToLower(strings.TrimSpace(rt.ALPN))
		if alpn == "" || reservedHTTPALPNs[alpn] {
			return nil, nil, nil, nil, fmt.Errorf("tls route alpn %q is not permitted", rt.ALPN)
		}
		var cleanDoms []string
		for _, raw := range rt.Domains {
			d := normalizeHost(raw)
			if d == "" || isBlockedGatewayHost(d, s.reservedHost) || !domainListAllows(app.Domains, d) {
				return nil, nil, nil, nil, fmt.Errorf("tls route domain %q is not registered for app %s", raw, app.Name)
			}
			matchedRule := false
			mode := ""
			for _, rule := range app.TLSRules {
				if strings.EqualFold(rule.ALPN, alpn) && domainListAllows([]string{rule.Domain}, d) {
					matchedRule = true
					mode = rule.Mode
					break
				}
			}
			if !matchedRule {
				return nil, nil, nil, nil, fmt.Errorf("tls route %s (alpn=%s) is not authorized for app %s; add it to tlsRoutes first", d, alpn, app.Name)
			}
			cleanDoms = append(cleanDoms, d)
			if mode == "" {
				mode = "terminate"
			}
			tlsRoutes = append(tlsRoutes, transport.TLSRoute{Domains: []string{d}, ALPN: alpn, Mode: mode, Target: rt.Target})
		}
		if len(cleanDoms) == 0 {
			return nil, nil, nil, nil, fmt.Errorf("tls route alpn %q has no domains", rt.ALPN)
		}
	}
	return domains, tcpBinds, udpBinds, tlsRoutes, nil
}

func (s *Server) serveTCPListener(as *activeSession, port int, bindIP string, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			stream, err := as.sess.OpenStream()
			if err != nil {
				as.recordError("tcp open stream: " + err.Error())
				s.totalErrors.Add(1)
				return
			}
			if err := transport.WriteFrame(stream, transport.StreamHeader{Kind: "tcp", Port: port, BindIP: bindIP}); err != nil {
				_ = stream.Close()
				as.recordError("tcp header: " + err.Error())
				s.totalErrors.Add(1)
				return
			}
			as.tcpConns.Add(1)
			s.totalTCPConns.Add(1)
			var inBytes, outBytes atomic.Int64
			transport.BridgeCount(c, stream, &outBytes, &inBytes)
			as.bytesIn.Add(inBytes.Load())
			as.bytesOut.Add(outBytes.Load())
			s.totalBytesIn.Add(inBytes.Load())
			s.totalBytesOut.Add(outBytes.Load())
		}(conn)
	}
}

type udpPeer struct {
	stream   *yamux.Stream
	lastSeen time.Time
}

func (s *Server) serveUDPListener(as *activeSession, port int, bindIP string, pc net.PacketConn) {
	var mu sync.Mutex
	peers := map[string]*udpPeer{}
	buf := make([]byte, 65535)

	done := make(chan struct{})
	defer close(done)
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				cutoff := time.Now().Add(-60 * time.Second)
				mu.Lock()
				for k, p := range peers {
					if p.lastSeen.Before(cutoff) {
						_ = p.stream.Close()
						delete(peers, k)
					}
				}
				mu.Unlock()
			}
		}
	}()

	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			mu.Lock()
			for _, p := range peers {
				_ = p.stream.Close()
			}
			mu.Unlock()
			return
		}
		key := addr.String()
		mu.Lock()
		peer, ok := peers[key]
		if !ok {
			stream, oerr := as.sess.OpenStream()
			if oerr != nil {
				mu.Unlock()
				continue
			}
			if werr := transport.WriteFrame(stream, transport.StreamHeader{Kind: "udp", Port: port, BindIP: bindIP}); werr != nil {
				_ = stream.Close()
				mu.Unlock()
				continue
			}
			peer = &udpPeer{stream: stream, lastSeen: time.Now()}
			peers[key] = peer
			go func(k string, a net.Addr, st *yamux.Stream) {
				rb := make([]byte, 65535)
				for {
					rn, rerr := transport.ReadPacket(st, rb)
					if rerr != nil {
						break
					}
					mu.Lock()
					if p, exists := peers[k]; exists {
						p.lastSeen = time.Now()
					}
					mu.Unlock()
					_, _ = pc.WriteTo(rb[:rn], a)
					as.udpPkts.Add(1)
					s.totalUDPPkts.Add(1)
					as.bytesOut.Add(int64(rn))
					s.totalBytesOut.Add(int64(rn))
				}
				_ = st.Close()
				mu.Lock()
				if cur, exists := peers[k]; exists && cur.stream == st {
					delete(peers, k)
				}
				mu.Unlock()
			}(key, addr, stream)
		} else {
			peer.lastSeen = time.Now()
		}
		st := peer.stream
		mu.Unlock()
		if err := transport.WritePacket(st, buf[:n]); err != nil {
			_ = st.Close()
		} else {
			as.udpPkts.Add(1)
			s.totalUDPPkts.Add(1)
			as.bytesIn.Add(int64(n))
			s.totalBytesIn.Add(int64(n))
		}
	}
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return s.requireAdminCaller(func(w http.ResponseWriter, r *http.Request, _ caller) {
		next(w, r)
	})
}

func (s *Server) handleTLSAsk(w http.ResponseWriter, r *http.Request) {
	if !isLoopback(r.RemoteAddr) || r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("CF-Connecting-IP") != "" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	host := normalizeHost(r.URL.Query().Get("domain"))
	if host == "" {
		http.Error(w, "missing domain", http.StatusBadRequest)
		return
	}
	if s.reservedHost != "" && host == s.reservedHost {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
		return
	}
	if s.defaultDomain != "" && domainListAllows([]string{s.defaultDomain, "*." + s.defaultDomain}, host) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
		return
	}
	if s.domainRegistered(host) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
		return
	}
	s.audit.recordThrottled("tls-denied:"+host, 60*time.Second, AuditEvent{
		Action: "tls.ask.denied",
		Actor:  "caddy",
		Detail: "domain=" + host,
	})
	http.Error(w, "denied", http.StatusNotFound)
}

func (s *Server) authApp(appID, secret string) (App, error) {
	appID = strings.TrimSpace(appID)
	secret = strings.TrimSpace(secret)
	if appID == "" || secret == "" {
		return App{}, errors.New("missing app id or secret")
	}
	s.mu.RLock()
	app, ok := s.apps[appID]
	s.mu.RUnlock()
	if !ok || app.Disabled {
		return App{}, errors.New("unknown or disabled app")
	}
	if !secureEq(hashSecret(secret), app.SecretHash) {
		return App{}, errors.New("invalid secret")
	}
	return app, nil
}

type appInput struct {
	Name               string    `json:"name"`
	Domains            []string  `json:"domains"`
	TCPPorts           []string  `json:"tcpPorts"`
	UDPPorts           []string  `json:"udpPorts"`
	TLSRules           []TLSRule    `json:"tlsRoutes"`
	Access             *AccessInput `json:"access"`
	Ephemeral          bool         `json:"ephemeral"`
	AllocateTCP        int          `json:"allocateTcp"`
	AllocateUDP        int      `json:"allocateUdp"`
	Disabled           *bool    `json:"disabled"`
	AllowSelfDomains   *bool    `json:"allowSelfDomains"`
	AllowSelfPorts     *bool    `json:"allowSelfPorts"`
	AllowSpecificPorts *bool    `json:"allowSpecificPorts"`
	MaxSelfPorts       *int     `json:"maxSelfPorts"`
}

type appView struct {
	App
	Access *AccessView `json:"access,omitempty"`
	Online bool        `json:"online"`
}

func (s *Server) appViewLocked(a App) appView {
	av := a.Access.view()
	a.SecretHash = ""
	a.Access = AccessConfig{}
	_, online := s.sessions[a.ID]
	return appView{App: a, Access: av, Online: online}
}

func (s *Server) handleListApps(w http.ResponseWriter, _ *http.Request, c caller) {
	s.mu.RLock()
	out := make([]appView, 0, len(s.apps))
	for _, a := range s.apps {
		if !c.canAccessApp(a) {
			continue
		}
		out = append(out, s.appViewLocked(a))
	}
	s.mu.RUnlock()
	writeJSON(w, 200, map[string]any{"apps": out})
}

func (s *Server) handleGetApp(w http.ResponseWriter, r *http.Request, c caller) {
	s.mu.RLock()
	a, ok := s.apps[r.PathValue("id")]
	if !ok || !c.canAccessApp(a) {
		s.mu.RUnlock()
		writeJSON(w, 404, map[string]any{"error": "app not found"})
		return
	}
	v := s.appViewLocked(a)
	s.mu.RUnlock()
	writeJSON(w, 200, map[string]any{"app": v})
}

func (s *Server) handleCreateApp(w http.ResponseWriter, r *http.Request, c caller) {
	var in appInput
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	if !c.IsAdmin && (len(in.TCPPorts) > 0 || len(in.UDPPorts) > 0) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "explicit ports are admin-only; use allocateTcp/allocateUdp for auto-assigned ports"})
		return
	}
	rawName := in.Name
	if in.Ephemeral && strings.TrimSpace(rawName) == "" {
		suf, _ := randomHex(3)
		rawName = "quick-" + suf
	}
	var name string
	var err error
	if c.User != nil && (!c.IsAdmin || len(in.Domains) == 0) {
		name, err = buildNamespacedServiceName(c.User.Username, rawName)
	} else {
		name, err = sanitizeAppName(rawName)
	}
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	rawDomains := in.Domains
	if len(rawDomains) == 0 && s.defaultDomain != "" {
		rawDomains = []string{name + "." + s.defaultDomain}
	}
	domains, err := normalizeDomains(rawDomains, s.reservedHost)
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	tcpPorts, err := parsePortSpecs(in.TCPPorts)
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": "tcpPorts: " + err.Error()})
		return
	}
	udpPorts, err := parsePortSpecs(in.UDPPorts)
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": "udpPorts: " + err.Error()})
		return
	}
	tlsRules, err := normalizeTLSRules(in.TLSRules)
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	for _, rule := range tlsRules {
		if !domainListAllows(domains, rule.Domain) {
			writeJSON(w, 400, map[string]any{"error": fmt.Sprintf("tlsRoutes domain %q must be covered by app domains", rule.Domain)})
			return
		}
	}
	if in.AllocateTCP < 0 || in.AllocateTCP > 50 || in.AllocateUDP < 0 || in.AllocateUDP > 50 {
		writeJSON(w, 400, map[string]any{"error": "allocateTcp and allocateUdp must be between 0 and 50"})
		return
	}
	accessCfg, err := applyAccessInput(AccessConfig{}, in.Access)
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	id, err := randomHex(8)
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	secret, err := randomHex(24)
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}

	s.mu.Lock()
	if !c.IsAdmin && c.User != nil {
		uApps, uPorts, uCust := s.countUserResourcesLocked(c.User.ID, "")
		if c.User.MaxApps >= 0 && uApps+1 > c.User.MaxApps {
			s.mu.Unlock()
			writeJSON(w, http.StatusForbidden, map[string]any{"error": fmt.Sprintf("tunnel quota reached (%d/%d services)", uApps, c.User.MaxApps)})
			return
		}
		if uPorts+in.AllocateTCP+in.AllocateUDP > c.User.MaxPorts {
			s.mu.Unlock()
			writeJSON(w, http.StatusForbidden, map[string]any{"error": fmt.Sprintf("port quota reached (%d/%d ports)", uPorts, c.User.MaxPorts)})
			return
		}
		newCust := s.countCustomDomains(name, domains)
		if uCust+newCust > c.User.MaxCustomDomains {
			s.mu.Unlock()
			writeJSON(w, http.StatusForbidden, map[string]any{"error": fmt.Sprintf("custom domain quota reached (%d/%d)", uCust, c.User.MaxCustomDomains)})
			return
		}
	}
	for _, existing := range s.apps {
		if strings.EqualFold(existing.Name, name) {
			s.mu.Unlock()
			writeJSON(w, 409, map[string]any{"error": fmt.Sprintf("app name %q is already taken", name)})
			return
		}
	}
	for i := 0; i < in.AllocateTCP; i++ {
		used := append(s.usedPortsLocked("tcp"), tcpPorts...)
		p, aerr := allocateRandomFreePort(s.fwTCP, used, true)
		if aerr != nil {
			s.mu.Unlock()
			writeJSON(w, 409, map[string]any{"error": "allocateTcp: " + aerr.Error()})
			return
		}
		tcpPorts = append(tcpPorts, PortRange{Start: p, End: p})
	}
	for i := 0; i < in.AllocateUDP; i++ {
		used := append(s.usedPortsLocked("udp"), udpPorts...)
		p, aerr := allocateRandomFreePort(s.fwUDP, used, true)
		if aerr != nil {
			s.mu.Unlock()
			writeJSON(w, 409, map[string]any{"error": "allocateUdp: " + aerr.Error()})
			return
		}
		udpPorts = append(udpPorts, PortRange{Start: p, End: p})
	}
	tcpPorts = mergeRanges(tcpPorts)
	udpPorts = mergeRanges(udpPorts)
	if err := s.checkConflictsLocked("", domains, tcpPorts, udpPorts); err != nil {
		s.mu.Unlock()
		writeJSON(w, 409, map[string]any{"error": err.Error()})
		return
	}
	ts := time.Now().Unix()
	maxSelf := 0
	if in.MaxSelfPorts != nil && *in.MaxSelfPorts > 0 {
		maxSelf = *in.MaxSelfPorts
	}
	ownerID := ""
	if c.User != nil {
		ownerID = c.User.ID
	}
	allowSelfDomains := in.AllowSelfDomains != nil && *in.AllowSelfDomains
	allowSelfPorts := in.AllowSelfPorts != nil && *in.AllowSelfPorts
	allowSpecificPorts := c.IsAdmin && in.AllowSpecificPorts != nil && *in.AllowSpecificPorts
	if !c.IsAdmin && c.User != nil {
		allowSelfDomains = true
		allowSelfPorts = true
		allowSpecificPorts = false
		maxSelf = c.User.MaxPorts
	}
	app := App{
		ID:                 id,
		OwnerUserID:        ownerID,
		Name:               name,
		SecretHash:         hashSecret(secret),
		Domains:            domains,
		TCPPorts:           tcpPorts,
		UDPPorts:           udpPorts,
		TLSRules:           tlsRules,
		Access:             accessCfg,
		Ephemeral:          in.Ephemeral,
		AllowSelfDomains:   allowSelfDomains,
		AllowSelfPorts:     allowSelfPorts,
		AllowSpecificPorts: allowSpecificPorts,
		MaxSelfPorts:       maxSelf,
		CreatedAt:          ts,
		UpdatedAt:          ts,
	}
	s.apps[app.ID] = app
	err = s.saveAppLocked(app)
	v := s.appViewLocked(app)
	s.mu.Unlock()
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	warnings := s.firewallWarnings(app.TCPPorts, app.UDPPorts)
	s.audit.record(AuditEvent{
		Action:  "app.create",
		Actor:   c.Actor,
		AppID:   app.ID,
		AppName: app.Name,
		Remote:  clientIP(r),
		Detail:  fmt.Sprintf("domains=%v tcp=%v udp=%v", app.Domains, formatPortRanges(app.TCPPorts), formatPortRanges(app.UDPPorts)),
	})
	s.log.Info("app registered", "id", app.ID, "name", app.Name, "domains", app.Domains, "actor", c.Actor)
	resp := map[string]any{
		"app":          v,
		"secret":       secret,
		"clientConfig": s.renderClientConfig(app, secret),
	}
	if len(warnings) > 0 {
		resp["warnings"] = warnings
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleUpdateApp(w http.ResponseWriter, r *http.Request, c caller) {
	id := r.PathValue("id")
	var in appInput
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	if !c.IsAdmin && (in.TCPPorts != nil || in.UDPPorts != nil || in.Disabled != nil || in.AllowSelfDomains != nil || in.AllowSelfPorts != nil || in.AllowSpecificPorts != nil || in.MaxSelfPorts != nil) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "only admins can modify explicit ports, disabled state, or capability flags"})
		return
	}
	s.mu.Lock()
	app, ok := s.apps[id]
	if !ok || !c.canAccessApp(app) {
		s.mu.Unlock()
		writeJSON(w, 404, map[string]any{"error": "app not found"})
		return
	}
	if strings.TrimSpace(in.Name) != "" {
		cleanName, nerr := sanitizeAppName(in.Name)
		if nerr != nil {
			s.mu.Unlock()
			writeJSON(w, 400, map[string]any{"error": nerr.Error()})
			return
		}
		for oid, other := range s.apps {
			if oid != id && strings.EqualFold(other.Name, cleanName) {
				s.mu.Unlock()
				writeJSON(w, 409, map[string]any{"error": fmt.Sprintf("app name %q is already taken", cleanName)})
				return
			}
		}
		app.Name = cleanName
	}
	if in.Domains != nil {
		domains, err := normalizeDomains(in.Domains, s.reservedHost)
		if err != nil {
			s.mu.Unlock()
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		if !c.IsAdmin && c.User != nil {
			_, _, otherCust := s.countUserResourcesLocked(c.User.ID, app.ID)
			if otherCust+s.countCustomDomains(app.Name, domains) > c.User.MaxCustomDomains {
				s.mu.Unlock()
				writeJSON(w, http.StatusForbidden, map[string]any{"error": fmt.Sprintf("custom domain quota reached (max %d)", c.User.MaxCustomDomains)})
				return
			}
		}
		app.Domains = domains
	}
	if in.TCPPorts != nil {
		tcpPorts, err := parsePortSpecs(in.TCPPorts)
		if err != nil {
			s.mu.Unlock()
			writeJSON(w, 400, map[string]any{"error": "tcpPorts: " + err.Error()})
			return
		}
		app.TCPPorts = tcpPorts
	}
	if in.UDPPorts != nil {
		udpPorts, err := parsePortSpecs(in.UDPPorts)
		if err != nil {
			s.mu.Unlock()
			writeJSON(w, 400, map[string]any{"error": "udpPorts: " + err.Error()})
			return
		}
		app.UDPPorts = udpPorts
	}
	if in.TLSRules != nil {
		rules, rerr := normalizeTLSRules(in.TLSRules)
		if rerr != nil {
			s.mu.Unlock()
			writeJSON(w, 400, map[string]any{"error": rerr.Error()})
			return
		}
		for _, rule := range rules {
			if !domainListAllows(app.Domains, rule.Domain) {
				s.mu.Unlock()
				writeJSON(w, 400, map[string]any{"error": fmt.Sprintf("tlsRoutes domain %q must be covered by app domains", rule.Domain)})
				return
			}
		}
		for oid, other := range s.apps {
			if oid == id {
				continue
			}
			for _, nr := range rules {
				for _, or := range other.TLSRules {
					if strings.EqualFold(nr.Domain, or.Domain) && strings.EqualFold(nr.ALPN, or.ALPN) {
						s.mu.Unlock()
						writeJSON(w, 409, map[string]any{"error": fmt.Sprintf("tls route %s (alpn=%s) is already assigned to %s", nr.Domain, nr.ALPN, other.Name)})
						return
					}
				}
			}
		}
		app.TLSRules = rules
	}
	if in.Access != nil {
		nextAcc, aerr := applyAccessInput(app.Access, in.Access)
		if aerr != nil {
			s.mu.Unlock()
			writeJSON(w, 400, map[string]any{"error": aerr.Error()})
			return
		}
		app.Access = nextAcc
	}
	wasDisabled := app.Disabled
	if in.Disabled != nil {
		app.Disabled = *in.Disabled
	}
	if in.AllowSelfDomains != nil {
		app.AllowSelfDomains = *in.AllowSelfDomains
	}
	if in.AllowSelfPorts != nil {
		app.AllowSelfPorts = *in.AllowSelfPorts
	}
	if in.AllowSpecificPorts != nil {
		app.AllowSpecificPorts = *in.AllowSpecificPorts
	}
	if in.MaxSelfPorts != nil {
		if *in.MaxSelfPorts < 0 {
			s.mu.Unlock()
			writeJSON(w, 400, map[string]any{"error": "maxSelfPorts must be >= 0"})
			return
		}
		app.MaxSelfPorts = *in.MaxSelfPorts
	}
	if err := s.checkConflictsLocked(id, app.Domains, app.TCPPorts, app.UDPPorts); err != nil {
		s.mu.Unlock()
		writeJSON(w, 409, map[string]any{"error": err.Error()})
		return
	}
	app.UpdatedAt = time.Now().Unix()
	s.apps[id] = app
	err := s.saveAppLocked(app)
	var drop *activeSession
	if app.Disabled {
		drop = s.sessions[id]
	}
	v := s.appViewLocked(app)
	s.mu.Unlock()
	if drop != nil {
		s.dropSession(drop)
	}
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	action := "app.update"
	if !wasDisabled && app.Disabled {
		action = "app.disable"
	} else if wasDisabled && !app.Disabled {
		action = "app.enable"
	}
	s.audit.record(AuditEvent{
		Action:  action,
		Actor:   c.Actor,
		AppID:   app.ID,
		AppName: app.Name,
		Remote:  clientIP(r),
		Detail:  fmt.Sprintf("domains=%v tcp=%v udp=%v selfDomains=%t", app.Domains, formatPortRanges(app.TCPPorts), formatPortRanges(app.UDPPorts), app.AllowSelfDomains),
	})
	resp := map[string]any{"app": v}
	if warnings := s.firewallWarnings(app.TCPPorts, app.UDPPorts); len(warnings) > 0 {
		resp["warnings"] = warnings
	}
	writeJSON(w, 200, resp)
}

func (s *Server) handleDeleteApp(w http.ResponseWriter, r *http.Request, c caller) {
	id := r.PathValue("id")
	s.mu.Lock()
	app, ok := s.apps[id]
	if !ok || !c.canAccessApp(app) {
		s.mu.Unlock()
		writeJSON(w, 404, map[string]any{"error": "app not found"})
		return
	}
	delete(s.apps, id)
	drop := s.sessions[id]
	err := s.removeAppLocked(id)
	s.mu.Unlock()
	if drop != nil {
		s.dropSession(drop)
	}
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	s.audit.record(AuditEvent{
		Action:  "app.delete",
		Actor:   c.Actor,
		AppID:   app.ID,
		AppName: app.Name,
		Remote:  clientIP(r),
	})
	s.log.Info("app removed", "id", id, "actor", c.Actor)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) renderClientConfig(app App, secret string) map[string]any {
	cfg := map[string]any{
		"server": "wss://" + s.reservedHost + "/connect",
		"appId":  app.ID,
		"secret": secret,
	}
	if len(app.Domains) > 0 {
		cfg["http"] = []map[string]any{
			{"domains": app.Domains, "target": "127.0.0.1:8080"},
		}
	}
	var tcp []map[string]any
	for _, r := range app.TCPPorts {
		if r.Start == r.End {
			entry := map[string]any{"publicPort": r.Start, "target": fmt.Sprintf("127.0.0.1:%d", r.Start)}
			if r.BindIP != "" {
				entry["bindIP"] = r.BindIP
			}
			tcp = append(tcp, entry)
		}
	}
	if len(tcp) > 0 {
		cfg["tcp"] = tcp
	}
	var udp []map[string]any
	for _, r := range app.UDPPorts {
		if r.Start == r.End {
			entry := map[string]any{"publicPort": r.Start, "target": fmt.Sprintf("127.0.0.1:%d", r.Start)}
			if r.BindIP != "" {
				entry["bindIP"] = r.BindIP
			}
			udp = append(udp, entry)
		}
	}
	if len(udp) > 0 {
		cfg["udp"] = udp
	}
	var tlsList []map[string]any
	for _, rt := range app.TLSRules {
		tlsList = append(tlsList, map[string]any{
			"domains": []string{rt.Domain},
			"alpn":    rt.ALPN,
			"mode":    rt.Mode,
			"target":  "127.0.0.1:5432",
		})
	}
	if len(tlsList) > 0 {
		cfg["tls"] = tlsList
	}
	return cfg
}

func (s *Server) domainRegistered(host string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, a := range s.apps {
		if a.Disabled {
			continue
		}
		if domainListAllows(a.Domains, host) {
			return true
		}
	}
	return false
}

func (s *Server) checkConflictsLocked(excludeID string, domains []string, tcpPorts, udpPorts []PortRange) error {
	for id, other := range s.apps {
		if id == excludeID {
			continue
		}
		for _, d := range domains {
			for _, od := range other.Domains {
				if d == od {
					return fmt.Errorf("domain %q is already assigned to %s", d, other.Name)
				}
			}
		}
		for _, r := range tcpPorts {
			for _, or := range other.TCPPorts {
				if rangesOverlap(r, or) && bindIPsConflict(r.BindIP, or.BindIP) {
					return fmt.Errorf("tcp port range %s overlaps with %s", formatPortRanges([]PortRange{r})[0], other.Name)
				}
			}
		}
		for _, r := range udpPorts {
			for _, or := range other.UDPPorts {
				if rangesOverlap(r, or) && bindIPsConflict(r.BindIP, or.BindIP) {
					return fmt.Errorf("udp port range %s overlaps with %s", formatPortRanges([]PortRange{r})[0], other.Name)
				}
			}
		}
	}
	return nil
}

func domainListAllows(allowed []string, host string) bool {
	h := normalizeHost(host)
	for _, pattern := range allowed {
		p := normalizeHost(pattern)
		if p == "" {
			continue
		}
		if p == h {
			return true
		}
		if strings.HasPrefix(p, "*.") {
			suffix := p[1:]
			if strings.HasSuffix(h, suffix) {
				sub := strings.TrimSuffix(h, suffix)
				if sub != "" && !strings.Contains(sub, ".") {
					return true
				}
			}
		}
	}
	return false
}

func portListAllows(allowed []PortRange, port int) bool {
	if port <= 0 {
		return false
	}
	for _, r := range allowed {
		if r.Contains(port) {
			return true
		}
	}
	return false
}

func portListAllowsBind(allowed []PortRange, port int, bindIP string) bool {
	if port <= 0 {
		return false
	}
	for _, r := range allowed {
		if r.Contains(port) && (r.BindIP == "" || r.BindIP == bindIP) {
			return true
		}
	}
	return false
}

func rangesOverlap(a, b PortRange) bool {
	return a.Start <= b.End && b.Start <= a.End
}

func normalizeDomains(raw []string, reservedHost string) ([]string, error) {
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		d := normalizeHost(item)
		if d == "" {
			continue
		}
		if isBlockedGatewayHost(d, reservedHost) {
			return nil, fmt.Errorf("domain %q (and its subdomains) are reserved for tunnel-gate", d)
		}
		bare := strings.TrimPrefix(d, "*.")
		if !strings.Contains(bare, ".") || strings.ContainsAny(bare, " /*\\@:") {
			return nil, fmt.Errorf("invalid domain %q", item)
		}
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out, nil
}

func parsePortSpecs(raw []string) ([]PortRange, error) {
	out := make([]PortRange, 0, len(raw))
	for _, item := range raw {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		bindIP := ""
		portSpec := s
		if strings.HasPrefix(s, "[") {
			if end := strings.IndexByte(s, ']'); end > 0 && end+1 < len(s) && s[end+1] == ':' {
				var err error
				bindIP, err = normalizeBindIP(s[1:end])
				if err != nil {
					return nil, err
				}
				portSpec = s[end+2:]
			}
		} else if i := strings.IndexByte(s, ':'); i > 0 && strings.Count(s, ":") == 1 {
			var err error
			bindIP, err = normalizeBindIP(s[:i])
			if err != nil {
				return nil, err
			}
			portSpec = s[i+1:]
		}
		parts := strings.SplitN(portSpec, "-", 2)
		start, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil || start < 1 || start > 65535 {
			return nil, fmt.Errorf("invalid port %q", item)
		}
		end := start
		if len(parts) == 2 {
			end, err = strconv.Atoi(strings.TrimSpace(parts[1]))
			if err != nil || end < start || end > 65535 {
				return nil, fmt.Errorf("invalid port range %q", item)
			}
		}
		out = append(out, PortRange{Start: start, End: end, BindIP: bindIP})
	}
	return out, nil
}

func acceptStreamWithTimeout(sess *yamux.Session, timeout time.Duration) (*yamux.Stream, error) {
	type res struct {
		st  *yamux.Stream
		err error
	}
	ch := make(chan res, 1)
	go func() {
		st, err := sess.AcceptStream()
		ch <- res{st, err}
	}()
	select {
	case r := <-ch:
		return r.st, r.err
	case <-time.After(timeout):
		return nil, errors.New("registration stream timeout")
	}
}

func normalizeHost(raw string) string {
	h := strings.TrimSpace(strings.ToLower(raw))
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.TrimSuffix(h, ".")
}

func isLoopback(remoteAddr string) bool {
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	ip := net.ParseIP(strings.Trim(strings.TrimSpace(host), "[]"))
	return ip != nil && ip.IsLoopback()
}

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	}
	return ""
}

func readSecretFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	return s, nil
}

func hashSecret(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func secureEq(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func (s *Server) load() error {
	b, err := os.ReadFile(s.dataPath)
	if err != nil {
		return err
	}
	var st stateFile
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.apps = map[string]App{}
	for _, a := range st.Apps {
		s.apps[a.ID] = a
	}
	return nil
}

func (s *Server) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(s.dataPath), 0o700); err != nil {
		return err
	}
	list := make([]App, 0, len(s.apps))
	for _, a := range s.apps {
		list = append(list, a)
	}
	b, err := json.MarshalIndent(stateFile{Apps: list}, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.dataPath + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.dataPath)
}
