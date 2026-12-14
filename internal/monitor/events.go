package monitor

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/moonlipe/vpnhub-api/internal/podman"
	"github.com/moonlipe/vpnhub-api/internal/store"
)

// expectedStop lembra paradas pedidas (painel ou evento stop/kill), para que o
// "died" seguinte seja registrado como parada normal e não como falha.
var expectedStop sync.Map // nome → time.Time

// ExpectStop avisa que o container vai parar a pedido (ligar/desligar pelo painel).
func ExpectStop(name string) { expectedStop.Store(name, time.Now()) }

func stopExpected(name string) bool {
	v, ok := expectedStop.Load(name)
	return ok && time.Since(v.(time.Time)) < time.Minute
}

// WatchEvents acompanha o stream de eventos do Podman e grava os relevantes
// para containers de VPN. Reconecta sozinho se o stream cair.
func (m *Monitor) WatchEvents(ctx context.Context) {
	backoff := time.Second
	health := map[string]string{}
	for ctx.Err() == nil {
		dec, closer, err := m.pm.Events(ctx)
		if err != nil {
			m.log.Warn("eventos do podman indisponíveis", "err", err)
		} else {
			backoff = time.Second
			for {
				var e podman.Event
				if err := dec.Decode(&e); err != nil {
					break
				}
				m.handleEvent(ctx, e, health)
			}
			closer.Close()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < time.Minute {
			backoff *= 2
		}
	}
}

func (m *Monitor) handleEvent(ctx context.Context, e podman.Event, health map[string]string) {
	name := e.Name()
	action := e.Action
	if action == "" {
		action = e.Status
	}
	switch action {
	case "create", "start":
		// container novo pode ser uma VPN ainda não descoberta
		if action == "create" || !m.known(ctx, name) {
			_ = m.inv.Sync(ctx)
		}
	case "stop", "kill":
		ExpectStop(name)
	}

	v := m.vpnByName(ctx, name)
	if v == nil {
		return
	}
	ev := store.Event{Kind: store.KindPodman, Action: "podman." + action, VPNID: &v.ID, Source: name,
		Actor: "podman", Severity: store.SevInfo}
	if e.Time > 0 {
		ev.TS = time.Unix(e.Time, 0)
	}
	code := e.Actor.Attributes["containerExitCode"]
	switch action {
	case "start":
		ev.Message = "Container iniciado"
	case "restart":
		ev.Message = "Container reiniciado"
	case "stop":
		ev.Message = "Container parado"
	case "died", "die":
		ev.Action = "podman.died"
		switch {
		case stopExpected(name):
			return // já registrado como "stop" / ação do painel
		case code == "143" || code == "137" || code == "130":
			// SIGTERM/SIGKILL/SIGINT: parada pela CLI (o Podman não emite "stop")
			ev.Severity, ev.Message = store.SevWarning, fmt.Sprintf("Container parado por sinal (código %s)", code)
		case code != "" && code != "0":
			ev.Severity, ev.Message = store.SevCritical, fmt.Sprintf("Container encerrou inesperadamente (código %s)", code)
		default:
			ev.Severity, ev.Message = store.SevWarning, "Container encerrou"
		}
	case "oom":
		ev.Severity, ev.Message = store.SevCritical, "Container sem memória (OOM)"
	case "remove":
		ev.Severity, ev.Message = store.SevWarning, "Container removido"
		if stopExpected(name) {
			ev.Severity, ev.Message = store.SevInfo, "Container removido pelo painel"
		}
		defer func() { _ = m.inv.Sync(ctx) }()
	case "health_status":
		hs := e.HealthStatus
		if hs == "" {
			hs = e.Actor.Attributes["health_status"]
		}
		if hs == "" || health[name] == hs {
			return
		}
		prev := health[name]
		health[name] = hs
		if prev == "" && hs == "healthy" {
			return
		}
		switch hs {
		case "unhealthy":
			ev.Severity, ev.Message = store.SevWarning, "Healthcheck falhou (túnel fora do ar)"
		case "healthy":
			ev.Message = "Healthcheck voltou a passar"
		default:
			return
		}
	default:
		return
	}
	if _, err := m.st.AddEvent(ctx, ev); err != nil {
		m.log.Warn("gravar evento do podman", "err", err)
	}
	if ev.Severity == store.SevCritical {
		set, _ := m.st.GetSettings(ctx)
		m.notifier.Send(set.WebhookURL, Notification{
			Text: fmt.Sprintf("[%s] %s", v.DisplayName, ev.Message), Severity: ev.Severity,
			VPN: v.DisplayName, Container: name, Status: action,
		})
	}
}

func (m *Monitor) known(ctx context.Context, name string) bool { return m.vpnByName(ctx, name) != nil }

func (m *Monitor) vpnByName(ctx context.Context, name string) *store.VPN {
	if name == "" {
		return nil
	}
	vs, err := m.st.ListVPNs(ctx)
	if err != nil {
		return nil
	}
	for i := range vs {
		if vs[i].ContainerName == name {
			return &vs[i]
		}
	}
	return nil
}
