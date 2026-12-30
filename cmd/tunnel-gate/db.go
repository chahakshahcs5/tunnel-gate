package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const (
	defaultUserMaxApps          = 3
	defaultUserMaxPorts         = 3
	defaultUserMaxCustomDomains = 1
	maxSQLiteAuditRows          = 5000
)

type User struct {
	ID               string `json:"id"`
	Username         string `json:"username"`
	Email            string `json:"email,omitempty"`
	PasswordHash     string `json:"-"`
	Role             string `json:"role"` // "admin" or "user"
	MaxApps          int    `json:"maxApps"`
	MaxPorts         int    `json:"maxPorts"`
	MaxCustomDomains int    `json:"maxCustomDomains"`
	Disabled         bool   `json:"disabled"`
	CreatedAt        int64  `json:"createdAt"`
	UpdatedAt        int64  `json:"updatedAt"`
}

type APITokenView struct {
	ID         string `json:"id"`
	UserID     string `json:"userId"`
	Name       string `json:"name"`
	Prefix     string `json:"prefix"`
	CreatedAt  int64  `json:"createdAt"`
	LastUsedAt int64  `json:"lastUsedAt"`
}

type InviteView struct {
	ID        string `json:"id"`
	Label     string `json:"label,omitempty"`
	MaxUses   int    `json:"maxUses"`
	Uses      int    `json:"uses"`
	MaxApps   *int   `json:"maxApps,omitempty"`
	MaxPorts  *int   `json:"maxPorts,omitempty"`
	ExpiresAt int64  `json:"expiresAt"`
	CreatedBy string `json:"createdBy,omitempty"`
	CreatedAt int64  `json:"createdAt"`
}

type GatewaySettings struct {
	AllowSignup             bool `json:"allowSignup"`
	DefaultMaxApps          int  `json:"defaultMaxApps"`
	DefaultMaxPorts         int  `json:"defaultMaxPorts"`
	DefaultMaxCustomDomains int  `json:"defaultMaxCustomDomains"`
	AllowAnonShare          bool `json:"allowAnonShare"`
	AnonMaxGlobal           int  `json:"anonMaxGlobal"`
	AnonMaxTTLMinutes       int  `json:"anonMaxTtlMinutes"`
}

func openDB(path string) (*sql.DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	dsn := "file:" + filepath.ToSlash(path) + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// Keep memory footprint minimal on 1 GB RAM VPS and avoid SQLITE_BUSY.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := initSchema(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func initSchema(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS users (
			id TEXT PRIMARY KEY,
			username TEXT NOT NULL UNIQUE COLLATE NOCASE,
			email TEXT NOT NULL DEFAULT '',
			password_hash TEXT NOT NULL,
			role TEXT NOT NULL DEFAULT 'user',
			max_apps INTEGER NOT NULL DEFAULT 3,
			max_ports INTEGER NOT NULL DEFAULT 3,
			max_custom_domains INTEGER NOT NULL DEFAULT 1,
			disabled INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS sessions (
			token_hash TEXT PRIMARY KEY,
			user_id TEXT NOT NULL,
			expires_at INTEGER NOT NULL,
			created_at INTEGER NOT NULL,
			FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)`,
		`CREATE TABLE IF NOT EXISTS api_tokens (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL,
			name TEXT NOT NULL,
			token_hash TEXT NOT NULL UNIQUE,
			prefix TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			last_used_at INTEGER NOT NULL DEFAULT 0,
			FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_api_tokens_user ON api_tokens(user_id)`,
		`CREATE TABLE IF NOT EXISTS invites (
			id TEXT PRIMARY KEY,
			code_hash TEXT NOT NULL UNIQUE,
			label TEXT NOT NULL DEFAULT '',
			max_uses INTEGER NOT NULL DEFAULT 1,
			uses INTEGER NOT NULL DEFAULT 0,
			max_apps INTEGER,
			max_ports INTEGER,
			expires_at INTEGER NOT NULL DEFAULT 0,
			created_by TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS apps (
			id TEXT PRIMARY KEY,
			owner_user_id TEXT NOT NULL DEFAULT '',
			name TEXT NOT NULL UNIQUE COLLATE NOCASE,
			secret_hash TEXT NOT NULL,
			domains_json TEXT NOT NULL,
			tcp_ports_json TEXT NOT NULL,
			udp_ports_json TEXT NOT NULL,
			disabled INTEGER NOT NULL DEFAULT 0,
			allow_self_domains INTEGER NOT NULL DEFAULT 0,
			allow_self_ports INTEGER NOT NULL DEFAULT 0,
			allow_specific_ports INTEGER NOT NULL DEFAULT 0,
			max_self_ports INTEGER NOT NULL DEFAULT 0,
			tls_routes_json TEXT NOT NULL DEFAULT '[]',
			access_json TEXT NOT NULL DEFAULT '{}',
			ephemeral INTEGER NOT NULL DEFAULT 0,
			anon_ip TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS audit_events (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ts INTEGER NOT NULL,
			action TEXT NOT NULL,
			actor TEXT NOT NULL,
			app_id TEXT NOT NULL DEFAULT '',
			app_name TEXT NOT NULL DEFAULT '',
			remote TEXT NOT NULL DEFAULT '',
			detail TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_app_ts ON audit_events(app_id, ts DESC)`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}
	// Additive column migrations for existing databases.
	for _, stmt := range []string{
		`ALTER TABLE apps ADD COLUMN tls_routes_json TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE apps ADD COLUMN access_json TEXT NOT NULL DEFAULT '{}'`,
		`ALTER TABLE apps ADD COLUMN ephemeral INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE apps ADD COLUMN anon_ip TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE invites ADD COLUMN max_apps INTEGER`,
		`ALTER TABLE invites ADD COLUMN max_ports INTEGER`,
	} {
		if _, err := db.Exec(stmt); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			return err
		}
	}
	return nil
}

func (s *Server) seedDefaultSettings(allowSignup, allowAnonShare bool) error {
	defaults := map[string]string{
		"allow_signup":               strconv.FormatBool(allowSignup),
		"default_max_apps":           strconv.Itoa(defaultUserMaxApps),
		"default_max_ports":          strconv.Itoa(defaultUserMaxPorts),
		"default_max_custom_domains": strconv.Itoa(defaultUserMaxCustomDomains),
		"allow_anon_share":           strconv.FormatBool(allowAnonShare),
		"anon_max_global":            strconv.Itoa(defaultAnonMaxGlobal),
		"anon_max_ttl_minutes":       strconv.Itoa(defaultAnonMaxTTLMin),
	}
	for k, v := range defaults {
		if _, err := s.db.Exec(`INSERT OR IGNORE INTO settings(key, value) VALUES(?, ?)`, k, v); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) getSetting(key, fallback string) string {
	if s.db == nil {
		return fallback
	}
	var v string
	if err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&v); err != nil {
		return fallback
	}
	return v
}

func (s *Server) setSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

func (s *Server) loadSettings() GatewaySettings {
	atoiMin := func(k string, def, minVal int) int {
		n, err := strconv.Atoi(s.getSetting(k, strconv.Itoa(def)))
		if err != nil || n < minVal {
			return def
		}
		return n
	}
	return GatewaySettings{
		AllowSignup:             s.getSetting("allow_signup", "false") == "true",
		DefaultMaxApps:          atoiMin("default_max_apps", defaultUserMaxApps, -1),
		DefaultMaxPorts:         atoiMin("default_max_ports", defaultUserMaxPorts, 0),
		DefaultMaxCustomDomains: atoiMin("default_max_custom_domains", defaultUserMaxCustomDomains, 0),
		AllowAnonShare:          s.getSetting("allow_anon_share", strconv.FormatBool(s.anonDefaultEnabled)) == "true",
		AnonMaxGlobal:           atoiMin("anon_max_global", defaultAnonMaxGlobal, 1),
		AnonMaxTTLMinutes:       atoiMin("anon_max_ttl_minutes", defaultAnonMaxTTLMin, 5),
	}
}

func (s *Server) attachDB(db *sql.DB, legacyAppsPath string, defaultAllowSignup bool) error {
	s.db = db
	if err := s.seedDefaultSettings(defaultAllowSignup, s.anonDefaultEnabled); err != nil {
		return err
	}
	if s.getSetting("migrated_apps_json", "") != "1" {
		if err := s.migrateLegacyAppsJSON(legacyAppsPath); err != nil {
			return err
		}
		if err := s.setSetting("migrated_apps_json", "1"); err != nil {
			return err
		}
	}
	if s.audit != nil {
		s.audit.attachDB(db)
	}
	return s.loadAppsFromDB()
}

func (s *Server) migrateLegacyAppsJSON(path string) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var st stateFile
	if err := json.Unmarshal(b, &st); err != nil {
		return fmt.Errorf("parse legacy apps.json: %w", err)
	}
	for _, a := range st.Apps {
		if err := s.upsertAppDB(a); err != nil {
			return fmt.Errorf("migrate app %s: %w", a.Name, err)
		}
	}
	if len(st.Apps) > 0 && s.log != nil {
		s.log.Info("migrated legacy apps.json into SQLite", "count", len(st.Apps), "path", path)
	}
	return nil
}

func (s *Server) loadAppsFromDB() error {
	rows, err := s.db.Query(`SELECT id, owner_user_id, name, secret_hash, domains_json, tcp_ports_json, udp_ports_json, disabled, allow_self_domains, allow_self_ports, allow_specific_ports, max_self_ports, tls_routes_json, access_json, ephemeral, anon_ip, created_at, updated_at FROM apps`)
	if err != nil {
		return err
	}
	defer rows.Close()
	loaded := map[string]App{}
	for rows.Next() {
		var (
			a                                          App
			domJSON, tcpJSON, udpJSON, tlsJSON, accJSON string
			disabled, selfDom, selfPort, specPort, eph int
		)
		if err := rows.Scan(&a.ID, &a.OwnerUserID, &a.Name, &a.SecretHash, &domJSON, &tcpJSON, &udpJSON,
			&disabled, &selfDom, &selfPort, &specPort, &a.MaxSelfPorts, &tlsJSON, &accJSON, &eph, &a.AnonIP, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return err
		}
		_ = json.Unmarshal([]byte(domJSON), &a.Domains)
		_ = json.Unmarshal([]byte(tcpJSON), &a.TCPPorts)
		_ = json.Unmarshal([]byte(udpJSON), &a.UDPPorts)
		_ = json.Unmarshal([]byte(tlsJSON), &a.TLSRules)
		_ = json.Unmarshal([]byte(accJSON), &a.Access)
		a.Disabled = disabled != 0
		a.AllowSelfDomains = selfDom != 0
		a.AllowSelfPorts = selfPort != 0
		a.AllowSpecificPorts = specPort != 0
		a.Ephemeral = eph != 0
		loaded[a.ID] = a
	}
	if err := rows.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	s.apps = loaded
	s.mu.Unlock()
	return nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *Server) upsertAppDB(a App) error {
	domJSON, _ := json.Marshal(nonNilStrings(a.Domains))
	tcpJSON, _ := json.Marshal(nonNilRanges(a.TCPPorts))
	udpJSON, _ := json.Marshal(nonNilRanges(a.UDPPorts))
	tlsRules := a.TLSRules
	if tlsRules == nil {
		tlsRules = []TLSRule{}
	}
	tlsJSON, _ := json.Marshal(tlsRules)
	accJSON, _ := json.Marshal(a.Access)
	_, err := s.db.Exec(`INSERT INTO apps
		(id, owner_user_id, name, secret_hash, domains_json, tcp_ports_json, udp_ports_json, disabled, allow_self_domains, allow_self_ports, allow_specific_ports, max_self_ports, tls_routes_json, access_json, ephemeral, anon_ip, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			owner_user_id=excluded.owner_user_id,
			name=excluded.name,
			secret_hash=excluded.secret_hash,
			domains_json=excluded.domains_json,
			tcp_ports_json=excluded.tcp_ports_json,
			udp_ports_json=excluded.udp_ports_json,
			disabled=excluded.disabled,
			allow_self_domains=excluded.allow_self_domains,
			allow_self_ports=excluded.allow_self_ports,
			allow_specific_ports=excluded.allow_specific_ports,
			max_self_ports=excluded.max_self_ports,
			tls_routes_json=excluded.tls_routes_json,
			access_json=excluded.access_json,
			ephemeral=excluded.ephemeral,
			anon_ip=excluded.anon_ip,
			updated_at=excluded.updated_at`,
		a.ID, a.OwnerUserID, a.Name, a.SecretHash, string(domJSON), string(tcpJSON), string(udpJSON),
		boolInt(a.Disabled), boolInt(a.AllowSelfDomains), boolInt(a.AllowSelfPorts), boolInt(a.AllowSpecificPorts),
		a.MaxSelfPorts, string(tlsJSON), string(accJSON), boolInt(a.Ephemeral), a.AnonIP, a.CreatedAt, a.UpdatedAt)
	return err
}

func (s *Server) deleteAppDB(id string) error {
	_, err := s.db.Exec(`DELETE FROM apps WHERE id = ?`, id)
	return err
}

func (s *Server) saveAppLocked(a App) error {
	if s.db != nil {
		return s.upsertAppDB(a)
	}
	return s.saveLocked()
}

func (s *Server) removeAppLocked(id string) error {
	if s.db != nil {
		return s.deleteAppDB(id)
	}
	return s.saveLocked()
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func nonNilRanges(in []PortRange) []PortRange {
	if in == nil {
		return []PortRange{}
	}
	return in
}

func (s *Server) countUsers() (int, error) {
	if s.db == nil {
		return 0, nil
	}
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

func (s *Server) scanUser(row interface{ Scan(...any) error }) (User, error) {
	var u User
	var disabled int
	err := row.Scan(&u.ID, &u.Username, &u.Email, &u.PasswordHash, &u.Role,
		&u.MaxApps, &u.MaxPorts, &u.MaxCustomDomains, &disabled, &u.CreatedAt, &u.UpdatedAt)
	u.Disabled = disabled != 0
	return u, err
}

const userCols = `id, username, email, password_hash, role, max_apps, max_ports, max_custom_domains, disabled, created_at, updated_at`

func (s *Server) getUserByID(id string) (User, error) {
	return s.scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE id = ?`, id))
}

func (s *Server) getUserByLogin(login string) (User, error) {
	l := strings.TrimSpace(login)
	return s.scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE lower(username) = lower(?) OR (email <> '' AND lower(email) = lower(?)) LIMIT 1`, l, l))
}

func (s *Server) listUsers() ([]User, error) {
	rows, err := s.db.Query(`SELECT ` + userCols + ` FROM users ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]User, 0)
	for rows.Next() {
		u, err := s.scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Server) createUser(u User) error {
	now := time.Now().Unix()
	if u.CreatedAt == 0 {
		u.CreatedAt = now
	}
	u.UpdatedAt = now
	_, err := s.db.Exec(`INSERT INTO users (`+userCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.ID, u.Username, u.Email, u.PasswordHash, u.Role,
		u.MaxApps, u.MaxPorts, u.MaxCustomDomains, boolInt(u.Disabled), u.CreatedAt, u.UpdatedAt)
	return err
}

func (s *Server) updateUser(u User) error {
	u.UpdatedAt = time.Now().Unix()
	_, err := s.db.Exec(`UPDATE users SET email=?, password_hash=?, role=?, max_apps=?, max_ports=?, max_custom_domains=?, disabled=?, updated_at=? WHERE id=?`,
		u.Email, u.PasswordHash, u.Role, u.MaxApps, u.MaxPorts, u.MaxCustomDomains, boolInt(u.Disabled), u.UpdatedAt, u.ID)
	return err
}

func (s *Server) deleteUser(id string) error {
	_, err := s.db.Exec(`DELETE FROM users WHERE id = ?`, id)
	return err
}

func (s *Server) adoptUnownedApps(adminUserID string) error {
	if _, err := s.db.Exec(`UPDATE apps SET owner_user_id = ? WHERE owner_user_id = ''`, adminUserID); err != nil {
		return err
	}
	s.mu.Lock()
	for id, a := range s.apps {
		if a.OwnerUserID == "" {
			a.OwnerUserID = adminUserID
			s.apps[id] = a
		}
	}
	s.mu.Unlock()
	return nil
}

func (s *Server) cleanupExpiredSessions() {
	if s.db == nil {
		return
	}
	_, _ = s.db.Exec(`DELETE FROM sessions WHERE expires_at < ?`, time.Now().Unix())
}
