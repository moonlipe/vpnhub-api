package mailer

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/moonlipe/vpnhub-api/internal/config"
)

func TestSMTPNotConfigured(t *testing.T) {
	m := NewSMTP(config.SMTPConfig{})
	if m.Enabled() {
		t.Fatal("expected Enabled() == false")
	}
	if err := m.Send(context.Background(), "u@example.com", "hi", "body"); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("expected ErrNotConfigured, got %v", err)
	}
}

func TestSMTPSendVerificationWire(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	received := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = fmt.Fprint(conn, "220 mock-smtp ESMTP\r\n")
		r := bufio.NewReader(conn)
		var data strings.Builder
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				break
			}
			if inData {
				if line == ".\r\n" {
					inData = false
					_, _ = fmt.Fprint(conn, "250 OK\r\n")
					continue
				}
				data.WriteString(line)
				continue
			}
			upper := strings.ToUpper(line)
			switch {
			case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
				_, _ = fmt.Fprint(conn, "250-mock\r\n250 OK\r\n")
			case strings.HasPrefix(upper, "MAIL FROM"), strings.HasPrefix(upper, "RCPT TO"):
				_, _ = fmt.Fprint(conn, "250 OK\r\n")
			case strings.HasPrefix(upper, "DATA"):
				inData = true
				_, _ = fmt.Fprint(conn, "354 End data with <CR><LF>.<CR><LF>\r\n")
			case strings.HasPrefix(upper, "QUIT"):
				_, _ = fmt.Fprint(conn, "221 Bye\r\n")
				received <- data.String()
				return
			default:
				_, _ = fmt.Fprint(conn, "250 OK\r\n")
			}
		}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	m := NewSMTP(config.SMTPConfig{
		Host:    "127.0.0.1",
		Port:    tcpAddr.Port,
		From:    "noreply@example.com",
		TLSMode: "none",
	})

	if err := m.SendVerification(context.Background(), "signup", "alice@example.com", "tok123", "https://panel.example.com"); err != nil {
		t.Fatalf("SendVerification: %v", err)
	}
	got := <-received
	if !strings.Contains(got, "To: alice@example.com") || !strings.Contains(got, "tok123") || !strings.Contains(got, "https://panel.example.com/verify?token=tok123") {
		t.Fatalf("unexpected wire payload:\n%s", got)
	}
}
