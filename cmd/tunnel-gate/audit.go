package main

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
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

type auditFilter struct {
	App    string
	Action string
	Actor  string
	Query  string
	Sort   string // "newest" (default), "oldest", "action", "actor", "app"
	Limit  int
	Offset int
}

type auditQueryResult struct {
	Events  []AuditEvent
	Total   int
	Actions []string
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
	return al.queryFiltered(auditFilter{App: appID, Action: action, Limit: limit, Sort: "newest"}).Events
}

func (al *auditLog) queryFiltered(f auditFilter) auditQueryResult {
	res := auditQueryResult{Events: []AuditEvent{}, Actions: []string{}}
	if al == nil {
		return res
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	app := strings.TrimSpace(f.App)
	action := strings.TrimSpace(f.Action)
	actor := strings.TrimSpace(f.Actor)
	qText := strings.TrimSpace(f.Query)
	sortKey := strings.ToLower(strings.TrimSpace(f.Sort))

	orderSQL := "id DESC"
	switch sortKey {
	case "oldest":
		orderSQL = "id ASC"
	case "action":
		orderSQL = "action ASC, id DESC"
	case "action_desc":
		orderSQL = "action DESC, id DESC"
	case "actor":
		orderSQL = "actor ASC, id DESC"
	case "actor_desc":
		orderSQL = "actor DESC, id DESC"
	case "app":
		orderSQL = "lower(app_name) ASC, id DESC"
	case "app_desc":
		orderSQL = "lower(app_name) DESC, id DESC"
	}

	al.mu.Lock()
	db := al.db
	al.mu.Unlock()
	if db != nil {
		where := ` WHERE 1=1`
		var args []any
		if app != "" {
			where += ` AND (app_id = ? OR lower(app_name) LIKE ?)`
			args = append(args, app, "%"+strings.ToLower(app)+"%")
		}
		if action != "" {
			where += ` AND (action = ? OR action LIKE ?)`
			args = append(args, action, action+".%")
		}
		if actor != "" {
			where += ` AND lower(actor) LIKE ?`
			args = append(args, "%"+strings.ToLower(actor)+"%")
		}
		if qText != "" {
			like := "%" + strings.ToLower(qText) + "%"
			where += ` AND (lower(action) LIKE ? OR lower(actor) LIKE ? OR lower(app_name) LIKE ? OR lower(app_id) LIKE ? OR lower(remote) LIKE ? OR lower(detail) LIKE ?)`
			args = append(args, like, like, like, like, like, like)
		}
		_ = db.QueryRow(`SELECT COUNT(*) FROM audit_events`+where, args...).Scan(&res.Total)
		qArgs := append(append([]any{}, args...), limit, offset)
		rows, err := db.Query(`SELECT ts, action, actor, app_id, app_name, remote, detail FROM audit_events`+where+` ORDER BY `+orderSQL+` LIMIT ? OFFSET ?`, qArgs...)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var ev AuditEvent
				if serr := rows.Scan(&ev.TS, &ev.Action, &ev.Actor, &ev.AppID, &ev.AppName, &ev.Remote, &ev.Detail); serr == nil {
					res.Events = append(res.Events, ev)
				}
			}
		}
		aRows, aErr := db.Query(`SELECT DISTINCT action FROM audit_events ORDER BY action ASC LIMIT 100`)
		if aErr == nil {
			defer aRows.Close()
			for aRows.Next() {
				var act string
				if serr := aRows.Scan(&act); serr == nil && act != "" {
					res.Actions = append(res.Actions, act)
				}
			}
		}
		return res
	}

	// Fallback in-memory ring buffer mode (JSON-only / unit tests).
	al.mu.Lock()
	defer al.mu.Unlock()
	actSet := map[string]bool{}
	var matched []AuditEvent
	appL := strings.ToLower(app)
	actorL := strings.ToLower(actor)
	qL := strings.ToLower(qText)
	for _, ev := range al.events {
		if ev.Action != "" {
			actSet[ev.Action] = true
		}
		if app != "" && ev.AppID != app && !strings.Contains(strings.ToLower(ev.AppName), appL) {
			continue
		}
		if action != "" && ev.Action != action && !strings.HasPrefix(ev.Action, action+".") {
			continue
		}
		if actor != "" && !strings.Contains(strings.ToLower(ev.Actor), actorL) {
			continue
		}
		if qText != "" {
			hay := strings.ToLower(ev.Action + " " + ev.Actor + " " + ev.AppName + " " + ev.AppID + " " + ev.Remote + " " + ev.Detail)
			if !strings.Contains(hay, qL) {
				continue
			}
		}
		matched = append(matched, ev)
	}
	res.Total = len(matched)
	for a := range actSet {
		res.Actions = append(res.Actions, a)
	}
	sort.Strings(res.Actions)
	sort.SliceStable(matched, func(i, j int) bool {
		switch sortKey {
		case "oldest":
			return matched[i].TS < matched[j].TS
		case "action":
			return matched[i].Action < matched[j].Action
		case "action_desc":
			return matched[i].Action > matched[j].Action
		case "actor":
			return matched[i].Actor < matched[j].Actor
		case "actor_desc":
			return matched[i].Actor > matched[j].Actor
		case "app":
			return strings.ToLower(matched[i].AppName) < strings.ToLower(matched[j].AppName)
		case "app_desc":
			return strings.ToLower(matched[i].AppName) > strings.ToLower(matched[j].AppName)
		default:
			return matched[i].TS > matched[j].TS
		}
	})
	if offset >= len(matched) {
		matched = []AuditEvent{}
	} else {
		end := min(len(matched), offset+limit)
		matched = matched[offset:end]
	}
	res.Events = matched
	return res
}
