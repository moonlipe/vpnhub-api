package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// Settings holds global panel/API configuration editable via API.
type Settings struct {
	OrgName                 string   `json:"org_name"`
	OrgSubtitle             string   `json:"org_subtitle"`
	SLALatencyMs            int      `json:"sla_latency_ms"`
	SLALossPct              float64  `json:"sla_loss_pct"`
	HandshakeMaxSec         int      `json:"handshake_max_s"`
	WebhookURL              string   `json:"webhook_url"`
	NotifyWarnings          bool     `json:"notify_warnings"`
	AutoRestart             bool     `json:"auto_restart"`
	AutoRestartAfter        int      `json:"auto_restart_min"`
	AllowedEmailDomains     []string `json:"allowed_email_domains"`
	AccountSessionTTLHours  int      `json:"account_session_ttl_hours"`
	AccountSessionSliding   bool     `json:"account_session_sliding"`
}

func DefaultSettings() Settings {
	return Settings{
		OrgName:                "Hub VPN",
		OrgSubtitle:            "Infraestrutura",
		SLALatencyMs:           40,
		SLALossPct:             1,
		HandshakeMaxSec:        180,
		AutoRestartAfter:       10,
		AllowedEmailDomains:    []string{},
		AccountSessionTTLHours: 168,
		AccountSessionSliding:  true,
	}
}

func (s *Store) GetSettings(ctx context.Context) (Settings, error) {
	st := DefaultSettings()
	var raw string
	err := s.reader.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = 'global'`).Scan(&raw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return st, nil
		}
		return st, err
	}
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return DefaultSettings(), nil
	}
	if st.AllowedEmailDomains == nil {
		st.AllowedEmailDomains = []string{}
	}
	if st.AccountSessionTTLHours <= 0 {
		st.AccountSessionTTLHours = 168
	}
	return st, nil
}

// SeedAllowedDomainsIfEmpty writes initial domains on startup only when global settings do not exist yet.
func (s *Store) SeedAllowedDomainsIfEmpty(ctx context.Context, domains []string) error {
	if len(domains) == 0 {
		return nil
	}
	var exists bool
	err := s.reader.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM settings WHERE key = 'global')`).Scan(&exists)
	if err != nil || exists {
		return err
	}
	st := DefaultSettings()
	st.AllowedEmailDomains = domains
	return s.SaveSettings(ctx, st)
}

func (s *Store) SaveSettings(ctx context.Context, st Settings) error {
	if st.AllowedEmailDomains == nil {
		st.AllowedEmailDomains = []string{}
	}
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	_, err = s.writer.ExecContext(ctx,
		`INSERT INTO settings (key, value) VALUES ('global', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, string(b))
	return err
}
