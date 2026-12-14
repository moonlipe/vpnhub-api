package monitor

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/moonlipe/vpnhub-api/internal/podman"
	"github.com/moonlipe/vpnhub-api/internal/store"
)

// Acompanha o log do daemon SAML (vpn_daemon.py) de cada container Forti
// ligado e expõe, em tempo real, o número de MFA a confirmar no celular.

const (
	daemonLog  = "/opt/vpn-daemon/.local/share/vpn-daemon/vpn_daemon.log"
	mfaWindow  = 170 * time.Second // o daemon desiste do ciclo de MFA após 150 s
	mfaErrKeep = 2 * time.Minute
	pidMarker  = "__vpnhub_pid="
)

// MFA é o estado de aprovação pendente de um túnel Forti SAML.
type MFA struct {
	Kind    string    `json:"kind"`             // pending | push | number | error
	Number  string    `json:"number,omitempty"` // number matching
	Message string    `json:"message"`
	At      time.Time `json:"at"`
}

var (
	mfaNumberRe = regexp.MustCompile(`Número para confirmar no celular:\s*(\d{1,3})`)
	logTSRe     = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\d+ - `)
)

type mfaWatch struct {
	cancel context.CancelFunc
}

type mfaTracker struct {
	mu       sync.Mutex
	state    map[string]*MFA // por container
	watchers map[string]*mfaWatch
}

func newMFATracker() *mfaTracker {
	return &mfaTracker{state: map[string]*MFA{}, watchers: map[string]*mfaWatch{}}
}

// MFA devolve a aprovação pendente do container, se houver e ainda for válida.
func (m *Monitor) MFA(container string) *MFA {
	t := m.mfa
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.state[container]
	if s == nil {
		return nil
	}
	keep := mfaWindow
	if s.Kind == "error" {
		keep = mfaErrKeep
	}
	if time.Since(s.At) > keep {
		delete(t.state, container)
		return nil
	}
	c := *s
	return &c
}

// reconcileMFA liga um observador por container Forti em execução e desliga os demais.
func (m *Monitor) reconcileMFA(ctx context.Context, vpns []store.VPN, live map[string]podman.Container) {
	t := m.mfa
	want := map[string]store.VPN{}
	for _, v := range vpns {
		if c, ok := live[v.ContainerName]; ok && v.Type == "forti" && c.State == "running" {
			want[v.ContainerName] = v
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for name, w := range t.watchers {
		if _, ok := want[name]; !ok {
			w.cancel()
			delete(t.watchers, name)
			delete(t.state, name)
		}
	}
	for name, v := range want {
		if _, ok := t.watchers[name]; ok {
			continue
		}
		wctx, cancel := context.WithCancel(ctx)
		t.watchers[name] = &mfaWatch{cancel: cancel}
		go m.watchMFA(wctx, v)
	}
}

func (m *Monitor) watchMFA(ctx context.Context, v store.VPN) {
	for ctx.Err() == nil {
		if err := m.followDaemonLog(ctx, v); err != nil && ctx.Err() == nil {
			m.log.Debug("mfa: log do daemon indisponível", "container", v.ContainerName, "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

func (m *Monitor) followDaemonLog(ctx context.Context, v store.VPN) error {
	// A primeira linha traz o PID (para encerrar o tail, já que o Podman não
	// fecha o exec quando o cliente desconecta) e o fuso do container, usado
	// para interpretar os horários do log.
	rc, err := m.pm.Exec(ctx, v.ContainerName, []string{"sh", "-c",
		`echo "` + pidMarker + `$$ $(date +%z)"; exec timeout 6h tail -n 60 -F "$0" 2>/dev/null`, daemonLog})
	if err != nil {
		return err
	}
	defer rc.Close()
	var pid atomic.Value
	defer func() {
		p, _ := pid.Load().(string)
		if p == "" {
			return
		}
		kctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = m.pm.ExecOutput(kctx, v.ContainerName, []string{"kill", p}, 1024)
	}()
	loc := time.UTC
	go func() { <-ctx.Done(); rc.Close() }()
	return podman.ForEachLine(rc, func(_, line string) error {
		if pid.Load() == nil && strings.HasPrefix(line, pidMarker) {
			f := strings.Fields(strings.TrimPrefix(line, pidMarker))
			if len(f) > 0 && pidRe.MatchString(f[0]) {
				pid.Store(f[0])
			}
			if len(f) > 1 {
				if t, err := time.Parse("-0700", f[1]); err == nil {
					_, off := t.Zone()
					loc = time.FixedZone("container", off)
				}
			}
			return nil
		}
		m.handleDaemonLine(ctx, v, line, loc)
		return nil
	})
}

var pidRe = regexp.MustCompile(`^[0-9]{1,9}$`)

func (m *Monitor) handleDaemonLine(ctx context.Context, v store.VPN, line string, loc *time.Location) {
	at := time.Now()
	if mt := logTSRe.FindStringSubmatch(line); mt != nil {
		if t, err := time.ParseInLocation("2006-01-02 15:04:05", mt[1], loc); err == nil {
			at = t
		}
	}
	// Linhas antigas (histórico do tail) não geram pendência nova.
	if time.Since(at) > mfaWindow {
		return
	}
	var next *MFA
	clear, event := false, ""
	switch {
	case strings.Contains(line, "Entrando no loop de MFA"):
		next = &MFA{Kind: "pending", Message: "Aguardando a tela de MFA da Microsoft"}
	case mfaNumberRe.MatchString(line):
		n := mfaNumberRe.FindStringSubmatch(line)[1]
		next = &MFA{Kind: "number", Number: n, Message: "Confirme este número no Microsoft Authenticator"}
	case strings.Contains(line, "aprove no celular"):
		next = &MFA{Kind: "push", Message: "Aprove a notificação no Microsoft Authenticator"}
	case strings.Contains(line, "Tela de erro de MFA"):
		next = &MFA{Kind: "pending", Message: "A Microsoft mostrou erro no MFA; tentando novamente"}
	case strings.Contains(line, "Timeout no ciclo de MFA"):
		next = &MFA{Kind: "error", Message: "O MFA expirou sem aprovação; o daemon tentará de novo"}
		event = "timeout"
	case strings.Contains(line, "MFA concluído"), strings.Contains(line, "VPN ESTABELECIDA"):
		clear = true
	default:
		return
	}

	t := m.mfa
	t.mu.Lock()
	prev := t.state[v.ContainerName]
	if clear {
		delete(t.state, v.ContainerName)
		t.mu.Unlock()
		if prev != nil && prev.Kind != "error" && strings.Contains(line, "MFA concluído") {
			m.mfaEvent(ctx, v, store.SevInfo, "mfa.approved", "MFA aprovado", "")
		}
		return
	}
	next.At = at
	// O push costuma vir depois do número: mantém o número visível.
	if next.Kind == "push" && prev != nil && prev.Kind == "number" {
		next.Kind, next.Number = "number", prev.Number
		next.Message = prev.Message
	}
	t.state[v.ContainerName] = next
	t.mu.Unlock()

	switch {
	case next.Kind == "number" && (prev == nil || prev.Number != next.Number):
		m.mfaEvent(ctx, v, store.SevWarning, "mfa.pending", "Aprovação de MFA pendente", "Número "+next.Number)
		m.notifyMFA(ctx, v, fmt.Sprintf("[%s] MFA pendente: confirme o número %s no Microsoft Authenticator", v.DisplayName, next.Number))
	case next.Kind == "push" && (prev == nil || prev.Kind == "pending"):
		m.mfaEvent(ctx, v, store.SevWarning, "mfa.pending", "Aprovação de MFA pendente", "Notificação enviada ao celular")
		m.notifyMFA(ctx, v, fmt.Sprintf("[%s] MFA pendente: aprove a notificação no Microsoft Authenticator", v.DisplayName))
	case event == "timeout":
		m.mfaEvent(ctx, v, store.SevWarning, "mfa.timeout", "MFA expirou sem aprovação", "")
	}
}

func (m *Monitor) mfaEvent(ctx context.Context, v store.VPN, sev, action, msg, detail string) {
	id := v.ID
	if _, err := m.st.AddEvent(ctx, store.Event{Severity: sev, Kind: store.KindSystem, Action: action, VPNID: &id,
		Source: v.ContainerName, Actor: "monitor", Message: msg, Detail: detail}); err != nil {
		m.log.Warn("mfa: gravar evento", "err", err)
	}
}

func (m *Monitor) notifyMFA(ctx context.Context, v store.VPN, text string) {
	set, err := m.st.GetSettings(ctx)
	if err != nil {
		return
	}
	m.notifier.Send(set.WebhookURL, Notification{Text: text, Severity: store.SevWarning,
		VPN: v.DisplayName, Container: v.ContainerName, Status: "mfa"})
}
