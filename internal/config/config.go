// Package config loads vpnhub-api runtime configuration from environment variables.
package config

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// SMTPConfig holds outbound email delivery settings.
type SMTPConfig struct {
	Host    string
	Port    int
	User    string
	Pass    string
	From    string
	TLSMode string // "starttls", "tls", or "none"
}

// Enabled reports whether enough SMTP configuration is present to send mail.
func (s SMTPConfig) Enabled() bool {
	return s.Host != "" && s.From != ""
}

// Config holds all validated runtime settings for vpnhub-api.
type Config struct {
	Addr                  string
	DataDir               string
	PodmanSocket          string
	CORSOrigins           []string
	PublicURL             string
	AllowedEmailDomains   []string
	SessionTTL            time.Duration
	EmailVerifyTTL        time.Duration
	BootstrapUser         string
	ImageMatch            string
	SyncInterval          time.Duration
	MetricsInterval       time.Duration
	VPNImage              string
	ForwardBindIP         string
	SMTP                  SMTPConfig
}

// Load reads configuration from environment variables and validates all constraints.
func Load() (*Config, error) {
	port := env("VPNHUB_PORT", "8080")
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return nil, fmt.Errorf("invalid VPNHUB_PORT: %q", port)
	}

	smtpPortStr := env("VPNHUB_SMTP_PORT", "587")
	smtpPort, err := strconv.Atoi(smtpPortStr)
	if err != nil || smtpPort < 1 || smtpPort > 65535 {
		return nil, fmt.Errorf("invalid VPNHUB_SMTP_PORT: %q", smtpPortStr)
	}

	tlsMode := strings.ToLower(env("VPNHUB_SMTP_TLS", "starttls"))
	switch tlsMode {
	case "starttls", "tls", "none":
	default:
		return nil, fmt.Errorf("invalid VPNHUB_SMTP_TLS %q (expected starttls, tls, or none)", tlsMode)
	}

	cfg := &Config{
		Addr:                net.JoinHostPort(env("VPNHUB_LISTEN_HOST", ""), port),
		DataDir:             env("VPNHUB_DATA_DIR", "/data"),
		PodmanSocket:        env("PODMAN_SOCKET", "/run/podman/podman.sock"),
		CORSOrigins:         splitCSV(os.Getenv("VPNHUB_CORS_ORIGINS")),
		PublicURL:           strings.TrimRight(env("VPNHUB_PUBLIC_URL", ""), "/"),
		AllowedEmailDomains: normalizeDomains(splitCSV(os.Getenv("VPNHUB_ALLOWED_EMAIL_DOMAINS"))),
		BootstrapUser:       env("VPNHUB_BOOTSTRAP_USER", "admin"),
		ImageMatch:          env("VPNHUB_IMAGE_MATCH", "vpn-hub"),
		VPNImage:            env("VPNHUB_VPN_IMAGE", "ghcr.io/moonlipe/vpn-hub:latest"),
		ForwardBindIP:       env("VPNHUB_FORWARD_BIND_IP", ""),
		SMTP: SMTPConfig{
			Host:    strings.TrimSpace(os.Getenv("VPNHUB_SMTP_HOST")),
			Port:    smtpPort,
			User:    strings.TrimSpace(os.Getenv("VPNHUB_SMTP_USER")),
			Pass:    os.Getenv("VPNHUB_SMTP_PASS"),
			From:    strings.TrimSpace(os.Getenv("VPNHUB_SMTP_FROM")),
			TLSMode: tlsMode,
		},
	}

	if cfg.SessionTTL, err = durationEnv("VPNHUB_SESSION_TTL", 7*24*time.Hour); err != nil {
		return nil, err
	}
	if cfg.EmailVerifyTTL, err = durationEnv("VPNHUB_EMAIL_VERIFY_TTL", 24*time.Hour); err != nil {
		return nil, err
	}
	if cfg.SyncInterval, err = durationEnv("VPNHUB_SYNC_INTERVAL", 15*time.Second); err != nil {
		return nil, err
	}
	if cfg.MetricsInterval, err = durationEnv("VPNHUB_METRICS_INTERVAL", 15*time.Second); err != nil {
		return nil, err
	}
	if cfg.ForwardBindIP != "" && net.ParseIP(cfg.ForwardBindIP) == nil {
		return nil, fmt.Errorf("invalid VPNHUB_FORWARD_BIND_IP: %q", cfg.ForwardBindIP)
	}
	return cfg, nil
}

func env(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func durationEnv(key string, def time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid %s: %q (e.g. 24h, 30s)", key, v)
	}
	return d, nil
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func normalizeDomains(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, d := range in {
		d = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "@"))
		if d == "" {
			continue
		}
		if _, ok := seen[d]; ok {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	return out
}
