package monitor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"time"
)

// Notification é enviada por POST JSON ao webhook configurado. Os campos
// "text" e "content" cobrem Slack/Mattermost/Google Chat e Discord.
type Notification struct {
	Text      string    `json:"text"`
	Content   string    `json:"content"`
	Severity  string    `json:"severity"`
	VPN       string    `json:"vpn,omitempty"`
	Container string    `json:"container,omitempty"`
	Status    string    `json:"status,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	TS        time.Time `json:"ts"`
}

type Notifier struct {
	client *http.Client
	log    *slog.Logger
}

func NewNotifier(log *slog.Logger) *Notifier {
	return &Notifier{client: &http.Client{Timeout: 10 * time.Second}, log: log}
}

// Send envia em segundo plano; falhas só vão para o log.
func (n *Notifier) Send(url string, msg Notification) {
	if url == "" {
		return
	}
	go func() {
		if err := n.Post(context.Background(), url, msg); err != nil {
			n.log.Warn("webhook falhou", "err", err)
		}
	}()
}

func (n *Notifier) Post(ctx context.Context, url string, msg Notification) error {
	msg.Content = msg.Text
	if msg.TS.IsZero() {
		msg.TS = time.Now()
	}
	b, _ := json.Marshal(msg)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "vpnhub-panel")
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook respondeu %d", resp.StatusCode)
	}
	return nil
}
