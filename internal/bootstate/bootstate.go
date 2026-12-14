// Package bootstate restaura, depois de um reboot do host, o estado
// (ligado/desligado) que cada túnel tinha no painel.
//
// Os túneis gerenciados usam restart-policy=on-failure: o podman-restart.service
// não os liga no boot, quem liga é o painel, a partir de vpns.desired_state.
// Containers adotados do compose (restart=always) sobem sozinhos; os que estavam
// desligados no painel são desligados de novo aqui.
//
// O reboot é detectado pelo boot_id do kernel (global, igual dentro do
// container). Reiniciar só o painel não mexe em nenhum túnel.
package bootstate

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/moonlipe/vpnhub-api/internal/inventory"
	"github.com/moonlipe/vpnhub-api/internal/monitor"
	"github.com/moonlipe/vpnhub-api/internal/podman"
	"github.com/moonlipe/vpnhub-api/internal/store"
)

const (
	bootIDPath  = "/proc/sys/kernel/random/boot_id"
	metaBootID  = "boot_id"
	stopTimeout = 20 * time.Second
	// Segunda passada: o podman-restart.service pode ligar containers "always"
	// depois da primeira (o painel sobe no mesmo `podman start --all`).
	secondPass = 45 * time.Second
)

type Restorer struct {
	PM  *podman.Client
	St  *store.Store
	Inv *inventory.Inventory
	Mon *monitor.Monitor
	Log *slog.Logger
}

// Run espera o Podman responder e, se o host reiniciou desde a última
// execução do painel, liga/desliga os túneis conforme o estado desejado.
func (r *Restorer) Run(ctx context.Context) {
	raw, err := os.ReadFile(bootIDPath)
	if err != nil {
		r.Log.Warn("boot_id ilegível; estado dos túneis não será restaurado após reboot", "err", err)
		return
	}
	bootID := strings.TrimSpace(string(raw))

	for r.PM.Ping(ctx) != nil {
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
	if err := r.Inv.Sync(ctx); err != nil {
		r.Log.Warn("sync antes de restaurar estado falhou", "err", err)
	}

	last, err := r.St.GetMeta(ctx, metaBootID)
	if err != nil {
		r.Log.Warn("leitura do boot_id salvo falhou", "err", err)
		return
	}
	switch last {
	case bootID:
		return // só o painel reiniciou
	case "":
		r.Log.Info("primeira execução com restauração de estado; estado atual adotado")
	default:
		r.Log.Info("reboot do host detectado; restaurando estado dos túneis")
		r.reconcile(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(secondPass):
		}
		r.reconcile(ctx)
	}
	if err := r.St.SetMeta(ctx, metaBootID, bootID); err != nil {
		r.Log.Warn("gravar boot_id falhou", "err", err)
	}
}

func (r *Restorer) reconcile(ctx context.Context) {
	live, err := r.Inv.Snapshot(ctx)
	if err != nil {
		r.Log.Warn("listar containers falhou", "err", err)
		return
	}
	vpns, err := r.St.ListVPNs(ctx)
	if err != nil {
		r.Log.Warn("listar túneis falhou", "err", err)
		return
	}
	// Em paralelo: um stop lento (timeout do container) não atrasa os outros túneis.
	var wg sync.WaitGroup
	for _, v := range vpns {
		c, ok := live[v.ContainerName]
		if !ok || v.DesiredState == "" {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.apply(ctx, v, inventory.IsRunning(c.State))
		}()
	}
	wg.Wait()
}

func (r *Restorer) apply(ctx context.Context, v store.VPN, running bool) {
	var action, msg string
	var err error
	switch {
	case v.DesiredState == store.DesiredRunning && !running:
		action, msg = "boot.start", "Túnel religado após reboot do servidor"
		err = r.PM.Start(ctx, v.ContainerName)
	case v.DesiredState == store.DesiredStopped && running:
		action, msg = "boot.stop", "Túnel mantido desligado após reboot do servidor"
		monitor.ExpectStop(v.ContainerName)
		err = r.PM.Stop(ctx, v.ContainerName, stopTimeout)
	default:
		return
	}
	id := v.ID
	e := store.Event{Severity: store.SevInfo, Kind: store.KindSystem, Action: action, VPNID: &id,
		Source: v.ContainerName, Actor: "painel", Message: msg}
	if err != nil {
		e.Severity, e.Message, e.Detail = store.SevCritical, fmt.Sprintf("Falha ao restaurar estado (%s)", action), err.Error()
		r.Log.Error("restaurar estado falhou", "container", v.ContainerName, "action", action, "err", err)
	} else {
		r.Log.Info("estado restaurado", "container", v.ContainerName, "action", action)
	}
	_, _ = r.St.AddEvent(ctx, e)
	r.Mon.Refresh(ctx, v.ID)
}
