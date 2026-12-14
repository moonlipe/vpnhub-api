// Package mailer sends outbound verification and diagnostic emails over SMTP.
package mailer

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"strings"
	"time"

	"github.com/moonlipe/vpnhub-api/internal/config"
)

var ErrNotConfigured = errors.New("SMTP is not configured")

// Mailer abstracts email delivery for onboarding and diagnostics.
type Mailer interface {
	Enabled() bool
	Send(ctx context.Context, to, subject, body string) error
	SendVerification(ctx context.Context, kind, to, token, publicURL string) error
}

type SMTPMailer struct {
	cfg config.SMTPConfig
}

func NewSMTP(cfg config.SMTPConfig) *SMTPMailer {
	return &SMTPMailer{cfg: cfg}
}

func (m *SMTPMailer) Enabled() bool {
	return m.cfg.Enabled()
}

func (m *SMTPMailer) SendVerification(ctx context.Context, kind, to, token, publicURL string) error {
	var subject, action string
	switch kind {
	case "invite":
		subject = "Convite para o VPN Hub"
		action = "Você foi convidado para acessar o VPN Hub."
	case "email_change":
		subject = "Confirme seu novo e-mail no VPN Hub"
		action = "Confirme a alteração do seu endereço de e-mail."
	default:
		subject = "Confirme seu cadastro no VPN Hub"
		action = "Confirme seu endereço de e-mail para concluir o cadastro."
	}

	link := ""
	if publicURL != "" {
		link = fmt.Sprintf("\nLink de verificação: %s/verify?token=%s\n", strings.TrimRight(publicURL, "/"), token)
	}
	body := fmt.Sprintf("%s\n%s\nToken de verificação: %s\n", action, link, token)
	return m.Send(ctx, to, subject, body)
}

func (m *SMTPMailer) Send(ctx context.Context, to, subject, body string) error {
	if !m.cfg.Enabled() {
		return ErrNotConfigured
	}
	addr := net.JoinHostPort(m.cfg.Host, fmt.Sprintf("%d", m.cfg.Port))
	dialer := &net.Dialer{Timeout: 10 * time.Second}

	var conn net.Conn
	var err error
	if m.cfg.TLSMode == "tls" {
		conn, err = (&tls.Dialer{NetDialer: dialer, Config: &tls.Config{ServerName: m.cfg.Host, MinVersion: tls.VersionTLS12}}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("smtp dial: %w", err)
	}

	client, err := smtp.NewClient(conn, m.cfg.Host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("smtp client: %w", err)
	}
	defer client.Close()

	if m.cfg.TLSMode == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(&tls.Config{ServerName: m.cfg.Host, MinVersion: tls.VersionTLS12}); err != nil {
				return fmt.Errorf("smtp starttls: %w", err)
			}
		}
	}

	if m.cfg.User != "" {
		auth := smtp.PlainAuth("", m.cfg.User, m.cfg.Pass, m.cfg.Host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}

	if err := client.Mail(m.cfg.From); err != nil {
		return fmt.Errorf("smtp MAIL FROM: %w", err)
	}
	if err := client.Rcpt(to); err != nil {
		return fmt.Errorf("smtp RCPT TO: %w", err)
	}
	wc, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp DATA: %w", err)
	}

	msg := strings.Join([]string{
		"From: " + m.cfg.From,
		"To: " + to,
		"Subject: " + subject,
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=UTF-8",
		"",
		body,
	}, "\r\n")
	if _, err := wc.Write([]byte(msg)); err != nil {
		_ = wc.Close()
		return fmt.Errorf("smtp write: %w", err)
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("smtp close data: %w", err)
	}
	return client.Quit()
}
