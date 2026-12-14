// Package monitor coleta periodicamente o estado dos túneis (via podman exec),
// calcula status/tráfego/latência, grava amostras e emite eventos de transição.
package monitor

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"sync"
	"time"

	"github.com/moonlipe/vpnhub-api/internal/inventory"
	"github.com/moonlipe/vpnhub-api/internal/podman"
	"github.com/moonlipe/vpnhub-api/internal/store"
)

// Status detalhado e o "balde" usado nos filtros da interface (Ativa/Degradada/Offline).
const (
	StatusActive     = "active"
	StatusDegraded   = "degraded"
	StatusConnecting = "connecting"
	StatusOffline    = "offline" // container rodando, túnel não estabelecido
	StatusStopped    = "stopped" // container parado
	StatusMissing    = "missing" // container não existe mais
	StatusUnknown    = "unknown" // ainda sem coleta / Podman indisponível

	BucketActive   = "active"
	BucketDegraded = "degraded"
	BucketOffline  = "offline"
)

const (
	connectGrace = 3 * time.Minute // tempo para o túnel subir antes de considerar offline
	probeTimeout = 20 * time.Second
	parallel     = 4
)

func Bucket(status string) string {
	switch status {
	case StatusActive:
		return BucketActive
	case StatusDegraded, StatusConnecting, StatusUnknown:
		return BucketDegraded
	}
	return BucketOffline
}

// State é o estado mais recente de uma VPN.
type State struct {
	VPNID          int64       `json:"vpn_id"`
	Status         string      `json:"status"`
	Reason         string      `json:"reason"`
	Since          time.Time   `json:"since"` // desde quando está neste status
	ContainerState string      `json:"container_state"`
	StartedAt      *time.Time  `json:"started_at,omitempty"`
	ExitCode       *int        `json:"exit_code,omitempty"`
	RxBps          float64     `json:"rx_bps"`
	TxBps          float64     `json:"tx_bps"`
	Info           *TunnelInfo `json:"-"`
	ProbedAt       time.Time   `json:"probed_at"`
	ProbeError     string      `json:"probe_error,omitempty"`

	// controle interno
	lastRx, lastTx uint64
	lastAt         time.Time
	pending        string // status candidato (histerese)
	pendingN       int
	pendingReason  string
	offlineSince   time.Time
	lastAutoRst    time.Time
	baseline       bool // já houve a primeira coleta (sem evento)
}

type Monitor struct {
	pm       *podman.Client
	st       *store.Store
	inv      *inventory.Inventory
	notifier *Notifier
	log      *slog.Logger
	every    time.Duration

	mu     sync.RWMutex
	states map[int64]*State
	mfa    *mfaTracker
}

func New(pm *podman.Client, st *store.Store, inv *inventory.Inventory, log *slog.Logger, every time.Duration) *Monitor {
	return &Monitor{pm: pm, st: st, inv: inv, log: log, every: every,
		notifier: NewNotifier(log), states: map[int64]*State{}, mfa: newMFATracker()}
}

// Snapshot devolve uma cópia do estado atual de cada VPN.
func (m *Monitor) Snapshot() map[int64]State {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[int64]State, len(m.states))
	for id, s := range m.states {
		cp := *s
		out[id] = cp
	}
	return out
}

func (m *Monitor) Get(id int64) (State, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.states[id]
	if !ok {
		return State{}, false
	}
	return *s, true
}

func (m *Monitor) Notifier() *Notifier { return m.notifier }

func (m *Monitor) Run(ctx context.Context) {
	t := time.NewTicker(m.every)
	defer t.Stop()
	for {
		m.cycle(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Refresh força uma coleta imediata de uma VPN (após ligar/desligar).
func (m *Monitor) Refresh(ctx context.Context, id int64) {
	v, err := m.st.VPNByID(ctx, id)
	if err != nil {
		return
	}
	live, err := m.inv.Snapshot(ctx)
	if err != nil {
		return
	}
	set, _ := m.st.GetSettings(ctx)
	var c *podman.Container
	if cc, ok := live[v.ContainerName]; ok {
		c = &cc
	}
	m.observe(ctx, *v, c, set, false)
}

func (m *Monitor) cycle(ctx context.Context) {
	vpns, err := m.st.ListVPNs(ctx)
	if err != nil {
		m.log.Warn("monitor: listar VPNs", "err", err)
		return
	}
	live, err := m.inv.Snapshot(ctx)
	if err != nil {
		m.log.Warn("monitor: podman indisponível", "err", err)
		m.mu.Lock()
		for _, v := range vpns {
			s := m.state(v.ID)
			s.Status, s.Reason = StatusUnknown, "Podman indisponível"
		}
		m.mu.Unlock()
		return
	}
	set, err := m.st.GetSettings(ctx)
	if err != nil {
		set = store.DefaultSettings()
	}

	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	keep := map[int64]bool{}
	for _, v := range vpns {
		keep[v.ID] = true
		var c *podman.Container
		if cc, ok := live[v.ContainerName]; ok {
			c = &cc
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(v store.VPN, c *podman.Container) {
			defer wg.Done()
			defer func() { <-sem }()
			m.observe(ctx, v, c, set, true)
		}(v, c)
	}
	wg.Wait()
	m.reconcileMFA(ctx, vpns, live)

	m.mu.Lock()
	for id := range m.states {
		if !keep[id] {
			delete(m.states, id)
		}
	}
	m.mu.Unlock()
}

// state devolve (criando) o estado da VPN. Chamar com m.mu travado.
func (m *Monitor) state(id int64) *State {
	s, ok := m.states[id]
	if !ok {
		s = &State{VPNID: id, Status: StatusUnknown, Since: time.Now()}
		m.states[id] = s
	}
	return s
}

func (m *Monitor) observe(ctx context.Context, v store.VPN, c *podman.Container, set store.Settings, record bool) {
	now := time.Now()
	var info *TunnelInfo
	var probeErr string
	if c != nil && c.State == "running" {
		pctx, cancel := context.WithTimeout(ctx, probeTimeout)
		out, err := m.pm.ExecOutput(pctx, v.ContainerName, []string{"sh", "-c", probeScript, "probe", v.LatencyTarget}, 256<<10)
		cancel()
		if err != nil {
			probeErr = err.Error()
		} else {
			info = parseProbe(string(out))
		}
	}

	status, reason := classify(v, c, info, set, now)

	m.mu.Lock()
	s := m.state(v.ID)
	s.ProbedAt, s.ProbeError = now, probeErr
	s.ContainerState, s.StartedAt, s.ExitCode = "", nil, nil
	if c != nil {
		s.ContainerState = c.State
		if c.State == "running" && c.StartedAt > 0 {
			t := time.Unix(c.StartedAt, 0)
			s.StartedAt = &t
		}
		if c.State == "exited" {
			code := c.ExitCode
			s.ExitCode = &code
		}
	}

	// tráfego: diferença de contadores desde a última coleta
	var drx, dtx uint64
	if info != nil {
		rx, tx := info.Counters()
		if !s.lastAt.IsZero() {
			drx, dtx = delta(rx, s.lastRx), delta(tx, s.lastTx)
			if dt := now.Sub(s.lastAt).Seconds(); dt > 0 {
				s.RxBps, s.TxBps = float64(drx)*8/dt, float64(dtx)*8/dt
			}
		}
		s.lastRx, s.lastTx, s.lastAt = rx, tx, now
		s.Info = info
	} else {
		s.RxBps, s.TxBps, s.lastAt = 0, 0, time.Time{}
		s.Info = nil
	}

	prev := s.Status
	transition := m.applyStatus(s, status, reason, now)
	if s.Status == StatusOffline {
		if s.offlineSince.IsZero() {
			s.offlineSince = now
		}
	} else {
		s.offlineSince = time.Time{}
	}
	doAutoRestart := set.AutoRestart && s.Status == StatusOffline && c != nil && c.State == "running" &&
		now.Sub(s.offlineSince) >= time.Duration(set.AutoRestartAfter)*time.Minute &&
		now.Sub(s.lastAutoRst) >= time.Duration(set.AutoRestartAfter)*time.Minute
	if doAutoRestart {
		s.lastAutoRst = now
	}
	cur, curReason := s.Status, s.Reason
	m.mu.Unlock()

	if record && c != nil && c.State == "running" {
		sample := store.Sample{VPNID: v.ID, At: now, RxBytes: drx, TxBytes: dtx, Up: info != nil && info.Up()}
		if info != nil && info.LatencyMs != nil {
			sample.LatencyMs = info.LatencyMs
		}
		if err := m.st.AddSample(ctx, sample); err != nil {
			m.log.Warn("monitor: gravar amostra", "err", err)
		}
	}
	if transition {
		m.emitTransition(ctx, v, prev, cur, curReason, set)
	}
	if doAutoRestart {
		m.autoRestart(ctx, v, set)
	}
}

func delta(cur, prev uint64) uint64 {
	if cur >= prev {
		return cur - prev
	}
	return cur // contador zerou (túnel reconectou)
}

// applyStatus aplica histerese: uma mudança só vale após 2 coletas seguidas,
// exceto mudanças de estado do container (parado/ausente), que valem na hora.
// Devolve true se houve transição que merece evento.
func (m *Monitor) applyStatus(s *State, status, reason string, now time.Time) bool {
	if !s.baseline {
		s.baseline = true
		s.Status, s.Reason, s.Since = status, reason, now
		return false
	}
	if status == s.Status {
		s.Reason = reason
		s.pending, s.pendingN = "", 0
		return false
	}
	immediate := status == StatusStopped || status == StatusMissing || s.Status == StatusUnknown ||
		s.Status == StatusStopped || s.Status == StatusMissing
	if !immediate {
		if s.pending != status {
			s.pending, s.pendingN, s.pendingReason = status, 1, reason
			return false
		}
		s.pendingN++
		if s.pendingN < 2 {
			return false
		}
	}
	s.pending, s.pendingN = "", 0
	s.Status, s.Reason, s.Since = status, reason, now
	return true
}

func classify(v store.VPN, c *podman.Container, info *TunnelInfo, set store.Settings, now time.Time) (string, string) {
	if c == nil {
		return StatusMissing, "Container não encontrado"
	}
	if c.State != "running" {
		if c.State == "exited" && c.ExitCode != 0 {
			return StatusStopped, fmt.Sprintf("Container parado (código %d)", c.ExitCode)
		}
		return StatusStopped, "Container parado"
	}
	if info == nil {
		return StatusUnknown, "Sem resposta do container"
	}
	started := time.Unix(c.StartedAt, 0)
	if !info.Up() {
		if now.Sub(started) < connectGrace {
			return StatusConnecting, "Estabelecendo túnel"
		}
		return StatusOffline, "Túnel não estabelecido"
	}
	if v.Type == inventory.TypeWireGuard && len(info.Peers) > 0 {
		hs := info.LastHandshake()
		if hs == nil {
			if now.Sub(started) > connectGrace {
				return StatusDegraded, "Nenhum handshake com o peer"
			}
		} else if age := now.Sub(*hs); set.HandshakeMaxSec > 0 && age > time.Duration(set.HandshakeMaxSec)*time.Second {
			return StatusDegraded, "Sem handshake há " + HumanDuration(age)
		}
	}
	if info.LatencyTarget != "" {
		if info.LossPct != nil && *info.LossPct >= 100 {
			return StatusDegraded, "Alvo " + info.LatencyTarget + " sem resposta"
		}
		if info.LossPct != nil && *info.LossPct > set.SLALossPct {
			return StatusDegraded, fmt.Sprintf("Perda de %s%% de pacotes", fmtPct(*info.LossPct))
		}
		if info.LatencyMs != nil && set.SLALatencyMs > 0 && *info.LatencyMs > float64(set.SLALatencyMs) {
			return StatusDegraded, fmt.Sprintf("Latência de %d ms acima do SLA", int(math.Round(*info.LatencyMs)))
		}
	}
	return StatusActive, ""
}

func fmtPct(v float64) string {
	s := fmt.Sprintf("%.1f", v)
	return replaceDot(s)
}

func replaceDot(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] == '.' {
			b[i] = ','
		}
	}
	return string(b)
}

// HumanDuration formata durações curtas em pt-BR ("12 s", "4 min", "2 h", "3 d").
func HumanDuration(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d s", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h", int(d.Hours()))
	}
	return fmt.Sprintf("%d d", int(d.Hours()/24))
}

func (m *Monitor) emitTransition(ctx context.Context, v store.VPN, prev, cur, reason string, set store.Settings) {
	var sev, msg string
	notify := false
	switch {
	case cur == StatusOffline:
		sev, msg, notify = store.SevCritical, "Túnel caiu", true
	case cur == StatusDegraded:
		sev, msg, notify = store.SevWarning, "Túnel degradado", set.NotifyWarnings
	case cur == StatusActive && (prev == StatusOffline || prev == StatusDegraded):
		sev, msg = store.SevInfo, "Túnel restabelecido"
		notify = prev == StatusOffline || set.NotifyWarnings
	case cur == StatusActive && prev == StatusConnecting:
		sev, msg = store.SevInfo, "Túnel estabelecido"
	default:
		return // parado/ausente/conectando: os eventos do Podman já registram
	}
	id := v.ID
	e := store.Event{Severity: sev, Kind: store.KindSystem, Action: "tunnel." + cur, VPNID: &id,
		Source: v.ContainerName, Actor: "monitor", Message: msg, Detail: reason}
	if _, err := m.st.AddEvent(ctx, e); err != nil {
		m.log.Warn("monitor: gravar evento", "err", err)
	}
	if notify {
		text := fmt.Sprintf("[%s] %s: %s", v.DisplayName, msg, reason)
		if reason == "" {
			text = fmt.Sprintf("[%s] %s", v.DisplayName, msg)
		}
		m.notifier.Send(set.WebhookURL, Notification{
			Text: text, Severity: sev, VPN: v.DisplayName, Container: v.ContainerName, Status: cur, Reason: reason,
		})
	}
}

func (m *Monitor) autoRestart(ctx context.Context, v store.VPN, set store.Settings) {
	m.log.Warn("reinício automático", "container", v.ContainerName)
	rctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	err := m.pm.Restart(rctx, v.ContainerName, 20*time.Second)
	cancel()
	id := v.ID
	e := store.Event{Severity: store.SevWarning, Kind: store.KindSystem, Action: "auto.restart", VPNID: &id,
		Source: v.ContainerName, Actor: "monitor",
		Message: fmt.Sprintf("Reinício automático após %d min offline", set.AutoRestartAfter)}
	if err != nil {
		e.Severity, e.Message, e.Detail = store.SevCritical, "Falha no reinício automático", err.Error()
	}
	_, _ = m.st.AddEvent(ctx, e)
	m.notifier.Send(set.WebhookURL, Notification{
		Text: fmt.Sprintf("[%s] %s", v.DisplayName, e.Message), Severity: e.Severity,
		VPN: v.DisplayName, Container: v.ContainerName, Status: StatusOffline, Reason: e.Detail,
	})
}
