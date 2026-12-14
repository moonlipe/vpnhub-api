package config

import (
	"testing"
	"time"
)

func TestLoadDefaults(t *testing.T) {
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if cfg.Addr != ":8080" {
		t.Fatalf("expected Addr :8080, got %q", cfg.Addr)
	}
	if cfg.DataDir != "/data" {
		t.Fatalf("expected DataDir /data, got %q", cfg.DataDir)
	}
	if cfg.SessionTTL != 7*24*time.Hour {
		t.Fatalf("expected SessionTTL 168h, got %v", cfg.SessionTTL)
	}
	if cfg.SMTP.Port != 587 || cfg.SMTP.TLSMode != "starttls" || cfg.SMTP.Enabled() {
		t.Fatalf("unexpected default SMTP config: %+v", cfg.SMTP)
	}
}

func TestLoadCustomAndValidation(t *testing.T) {
	t.Setenv("VPNHUB_PORT", "9090")
	t.Setenv("VPNHUB_LISTEN_HOST", "127.0.0.1")
	t.Setenv("VPNHUB_CORS_ORIGINS", "https://panel.example.com, http://localhost:5173 ")
	t.Setenv("VPNHUB_ALLOWED_EMAIL_DOMAINS", "@Example.COM, corp.local, example.com")
	t.Setenv("VPNHUB_FORWARD_BIND_IP", "127.0.0.1")
	t.Setenv("VPNHUB_SMTP_HOST", "smtp.example.com")
	t.Setenv("VPNHUB_SMTP_FROM", "noreply@example.com")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if cfg.Addr != "127.0.0.1:9090" {
		t.Fatalf("expected 127.0.0.1:9090, got %q", cfg.Addr)
	}
	if len(cfg.CORSOrigins) != 2 || cfg.CORSOrigins[1] != "http://localhost:5173" {
		t.Fatalf("unexpected CORSOrigins: %v", cfg.CORSOrigins)
	}
	if len(cfg.AllowedEmailDomains) != 2 || cfg.AllowedEmailDomains[0] != "example.com" {
		t.Fatalf("unexpected AllowedEmailDomains: %v", cfg.AllowedEmailDomains)
	}
	if !cfg.SMTP.Enabled() {
		t.Fatalf("expected SMTP.Enabled() to be true")
	}

	t.Setenv("VPNHUB_PORT", "invalid")
	if _, err := Load(); err == nil {
		t.Fatal("expected error for invalid VPNHUB_PORT")
	}

	t.Setenv("VPNHUB_PORT", "8080")
	t.Setenv("VPNHUB_FORWARD_BIND_IP", "not-an-ip")
	if _, err := Load(); err == nil {
		t.Fatal("expected error for invalid VPNHUB_FORWARD_BIND_IP")
	}

	t.Setenv("VPNHUB_FORWARD_BIND_IP", "")
	t.Setenv("VPNHUB_SMTP_TLS", "bogus")
	if _, err := Load(); err == nil {
		t.Fatal("expected error for invalid VPNHUB_SMTP_TLS")
	}
}
