package store

import (
	"context"
	"strings"
	"time"
)

const (
	SevInfo     = "info"
	SevWarning  = "warning"
	SevCritical = "critical"

	KindSystem = "system"
	KindPodman = "podman"
	KindAudit  = "audit"
)

type Event struct {
	ID          int64     `json:"id"`
	TS          time.Time `json:"ts"`
	Severity    string    `json:"severity"`
	Kind        string    `json:"kind"`
	Action      string    `json:"action"`
	VPNID       *int64    `json:"vpn_id,omitempty"`
	VPNType     string    `json:"vpn_type"`
	ActorUserID *int64    `json:"actor_user_id,omitempty"`
	ActorKeyID  *int64    `json:"actor_key_id,omitempty"`
	Source      string    `json:"source"`
	Actor       string    `json:"actor"`
	Message     string    `json:"message"`
	Detail      string    `json:"detail"`
	IP          string    `json:"ip"`
}

func (s *Store) AddEvent(ctx context.Context, e Event) (int64, error) {
	ts := e.TS
	if ts.IsZero() {
		ts = time.Now()
	}
	if e.Severity == "" {
		e.Severity = SevInfo
	}
	if len(e.Detail) > 8192 {
		e.Detail = e.Detail[:8192]
	}
	res, err := s.writer.ExecContext(ctx,
		`INSERT INTO events (ts, severity, kind, action, vpn_id, actor_user_id, actor_key_id, source, actor, message, detail, ip)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ts.Unix(), e.Severity, e.Kind, e.Action, e.VPNID, e.ActorUserID, e.ActorKeyID, e.Source, e.Actor, e.Message, e.Detail, e.IP)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

type EventScope struct {
	All    bool
	VPNIDs []int64
}

func (sc EventScope) where(args *[]any) string {
	if sc.All {
		return "1=1"
	}
	if len(sc.VPNIDs) == 0 {
		return "0=1"
	}
	ph := make([]string, len(sc.VPNIDs))
	for i, id := range sc.VPNIDs {
		ph[i] = "?"
		*args = append(*args, id)
	}
	return "e.vpn_id IN (" + strings.Join(ph, ",") + ")"
}

type EventFilter struct {
	Scope    EventScope
	Severity string
	Engine   string
	VPNID    int64
	Query    string
	Since    time.Time
	Before   int64
	Limit    int
}

func (f EventFilter) build(args *[]any, withSeverity bool) string {
	conds := []string{f.Scope.where(args)}
	if withSeverity && f.Severity != "" {
		conds = append(conds, "e.severity = ?")
		*args = append(*args, f.Severity)
	}
	switch f.Engine {
	case "":
	case "panel":
		conds = append(conds, "e.vpn_id IS NULL")
	default:
		conds = append(conds, "v.type = ?")
		*args = append(*args, f.Engine)
	}
	if f.VPNID > 0 {
		conds = append(conds, "e.vpn_id = ?")
		*args = append(*args, f.VPNID)
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		like := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(q) + "%"
		conds = append(conds, `(e.source LIKE ? ESCAPE '\' OR e.message LIKE ? ESCAPE '\' OR e.actor LIKE ? ESCAPE '\' OR e.detail LIKE ? ESCAPE '\')`)
		*args = append(*args, like, like, like, like)
	}
	if !f.Since.IsZero() {
		conds = append(conds, "e.ts >= ?")
		*args = append(*args, f.Since.Unix())
	}
	return strings.Join(conds, " AND ")
}

func (s *Store) CountBySeverity(ctx context.Context, f EventFilter) (map[string]int, error) {
	args := []any{}
	where := f.build(&args, false)
	rows, err := s.reader.QueryContext(ctx,
		`SELECT e.severity, COUNT(*) FROM events e LEFT JOIN vpns v ON v.id = e.vpn_id WHERE `+where+` GROUP BY e.severity`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{SevInfo: 0, SevWarning: 0, SevCritical: 0}
	for rows.Next() {
		var sev string
		var n int
		if err := rows.Scan(&sev, &n); err != nil {
			return nil, err
		}
		out[sev] = n
	}
	return out, rows.Err()
}

func (s *Store) ListEvents(ctx context.Context, f EventFilter) ([]Event, error) {
	args := []any{}
	conds := []string{f.build(&args, true)}
	if f.Before > 0 {
		conds = append(conds, "e.id < ?")
		args = append(args, f.Before)
	}
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 200
	}
	args = append(args, f.Limit)
	rows, err := s.reader.QueryContext(ctx,
		`SELECT e.id, e.ts, e.severity, e.kind, e.action, e.vpn_id, COALESCE(v.type, ''),
		        e.actor_user_id, e.actor_key_id, e.source, e.actor, e.message, e.detail, e.ip
		 FROM events e LEFT JOIN vpns v ON v.id = e.vpn_id
		 WHERE `+strings.Join(conds, " AND ")+` ORDER BY e.id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var e Event
		var ts int64
		if err := rows.Scan(&e.ID, &ts, &e.Severity, &e.Kind, &e.Action, &e.VPNID, &e.VPNType,
			&e.ActorUserID, &e.ActorKeyID, &e.Source, &e.Actor, &e.Message, &e.Detail, &e.IP); err != nil {
			return nil, err
		}
		e.TS = time.Unix(ts, 0)
		out = append(out, e)
	}
	return out, rows.Err()
}

type EventStats struct {
	Today       int `json:"today"`
	Critical24h int `json:"critical_24h"`
	Warning24h  int `json:"warning_24h"`
	StartsToday int `json:"starts_today"`
	AccessToday int `json:"access_today"`
}

func (s *Store) EventStats(ctx context.Context, sc EventScope, dayStart time.Time) (EventStats, error) {
	args := []any{dayStart.Unix(), time.Now().Add(-24 * time.Hour).Unix(), time.Now().Add(-24 * time.Hour).Unix(),
		dayStart.Unix(), dayStart.Unix()}
	where := sc.where(&args)
	var st EventStats
	err := s.reader.QueryRowContext(ctx, `SELECT
		COALESCE(SUM(e.ts >= ?), 0),
		COALESCE(SUM(e.severity = 'critical' AND e.ts >= ?), 0),
		COALESCE(SUM(e.severity = 'warning' AND e.ts >= ?), 0),
		COALESCE(SUM(e.action IN ('podman.start', 'podman.restart') AND e.ts >= ?), 0),
		COALESCE(SUM(e.kind = 'audit' AND (e.action LIKE 'user.%' OR e.action LIKE 'profile.%'
			OR e.action LIKE 'settings.%' OR e.action LIKE 'sessions.%' OR e.action LIKE 'key.%' OR e.action = 'vpn.reveal') AND e.ts >= ?), 0)
		FROM events e WHERE `+where, args...).Scan(&st.Today, &st.Critical24h, &st.Warning24h, &st.StartsToday, &st.AccessToday)
	return st, err
}

func (s *Store) PurgeEvents(ctx context.Context, before time.Time) error {
	_, err := s.writer.ExecContext(ctx, `DELETE FROM events WHERE ts < ?`, before.Unix())
	return err
}
