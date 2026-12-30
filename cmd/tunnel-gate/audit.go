package main

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	defaultAuditRingSize = 1000
	defaultAuditMaxBytes = 5 << 20 // 5 MiB; rotates to .1
)

// AuditEvent records an administrative, auth, session, or sampled runtime event.
// Raw secrets and tokens are never stored.
type AuditEvent struct {
	TS      int64  `json:"ts"`
	Action  string `json:"action"`
	Actor   string `json:"actor"`
	AppID   string `json:"appId,omitempty"`
	AppName string `json:"appName,omitempty"`
	Remote  string `json:"remote,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

type auditLog struct {
	path     string
	maxRing  int
	maxBytes int64

	mu       sync.Mutex
	db       *sql.DB
	inserts  int
	events   []AuditEvent
	lastSpam map[string]time.Time
}

func newAuditLog(path string) *auditLog {
	al := &auditLog{
		path:     path,
		maxRing:  defaultAuditRingSize,
		maxBytes: defaultAuditMaxBytes,
		lastSpam: map[string]time.Time{},
	}
	al.loadTail()
	return al
}

func (al *auditLog) attachDB(db *sql.DB) {
	al.mu.Lock()
	al.db = db
	al.mu.Unlock()
}

func (al *auditLog) loadTail() {
	if al.path == "" {
		return
	}
	f, err := os.Open(al.path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), 256*1024)
	var loaded []AuditEvent
	for sc.Scan() {
		var ev AuditEvent
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			continue
		}
		loaded = append(loaded, ev)
		if len(loaded) > al.maxRing {
			loaded = loaded[len(loaded)-al.maxRing:]
		}
	}
	al.events = loaded
}

func (al *auditLog) record(ev AuditEvent) {
	if al == nil {
		return
	}
	if ev.TS == 0 {
		ev.TS = time.Now().Unix()
	}
	if len(ev.Detail) > 300 {
		ev.Detail = ev.Detail[:300]
	}
	al.mu.Lock()
	defer al.mu.Unlock()
	al.events = append(al.events, ev)
	if len(al.events) > al.maxRing {
		copy(al.events, al.events[len(al.events)-al.maxRing:])
		al.events = al.events[:al.maxRing]
	}
	if al.db != nil {
		_, _ = al.db.Exec(
			`INSERT INTO audit_events(ts, action, actor, app_id, app_name, remote, detail) VALUES(?, ?, ?, ?, ?, ?, ?)`,
			ev.TS, ev.Action, ev.Actor, ev.AppID, ev.AppName, ev.Remote, ev.Detail,
		)
		al.inserts++
		if al.inserts%100 == 0 {
			_, _ = al.db.Exec(`DELETE FROM audit_events WHERE id NOT IN (SELECT id FROM audit_events ORDER BY id DESC LIMIT ?)`, maxSQLiteAuditRows)
		}
		return
	}
	al.appendFileLocked(ev)
}

// recordThrottled suppresses duplicate high-frequency events (e.g. repeated
// 502s or failed auth probes) per key within interval.
func (al *auditLog) recordThrottled(key string, interval time.Duration, ev AuditEvent) {
	if al == nil {
		return
	}
	now := time.Now()
	al.mu.Lock()
	if prev, ok := al.lastSpam[key]; ok && now.Sub(prev) < interval {
		al.mu.Unlock()
		return
	}
	al.lastSpam[key] = now
	if len(al.lastSpam) > 512 {
		cutoff := now.Add(-10 * time.Minute)
		for k, t := range al.lastSpam {
			if t.Before(cutoff) {
				delete(al.lastSpam, k)
			}
		}
	}
	al.mu.Unlock()
	al.record(ev)
}

func (al *auditLog) appendFileLocked(ev AuditEvent) {
	if al.path == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(al.path), 0o700); err != nil {
		return
	}
	if st, err := os.Stat(al.path); err == nil && st.Size() >= al.maxBytes {
		_ = os.Rename(al.path, al.path+".1")
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	f, err := os.OpenFile(al.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(append(b, '\n'))
	_ = f.Close()
}

// query returns newest-first events matching optional appID and action filters.
func (al *auditLog) query(appID, action string, limit int) []AuditEvent {
	if al == nil {
		return []AuditEvent{}
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	action = strings.TrimSpace(action)
	al.mu.Lock()
	db := al.db
	al.mu.Unlock()
	if db != nil {
		q := `SELECT ts, action, actor, app_id, app_name, remote, detail FROM audit_events WHERE 1=1`
		var args []any
		if appID != "" {
			q += ` AND app_id = ?`
			args = append(args, appID)
		}
		if action != "" {
			q += ` AND (action = ? OR action LIKE ?)`
			args = append(args, action, action+".%")
		}
		q += ` ORDER BY id DESC LIMIT ?`
		args = append(args, limit)
		rows, err := db.Query(q, args...)
		if err == nil {
			defer rows.Close()
			out := make([]AuditEvent, 0)
			for rows.Next() {
				var ev AuditEvent
				if serr := rows.Scan(&ev.TS, &ev.Action, &ev.Actor, &ev.AppID, &ev.AppName, &ev.Remote, &ev.Detail); serr == nil {
					out = append(out, ev)
				}
			}
			return out
		}
	}
	al.mu.Lock()
	defer al.mu.Unlock()
	out := make([]AuditEvent, 0, min(limit, len(al.events)))
	for i := len(al.events) - 1; i >= 0 && len(out) < limit; i-- {
		ev := al.events[i]
		if appID != "" && ev.AppID != appID {
			continue
		}
		if action != "" && ev.Action != action && !strings.HasPrefix(ev.Action, action+".") {
			continue
		}
		out = append(out, ev)
	}
	return out
}
