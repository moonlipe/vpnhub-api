// Package inventory descobre os containers de VPN no Podman e os registra no banco.
//
// Fase 1: os containers ainda são criados pelo compose; o painel só os adota.
// Um container é VPN se tiver a label vpnhub.type ou se a imagem contiver
// PANEL_IMAGE_MATCH (padrão "vpn-hub"). O próprio painel (label
// vpnhub.role=panel) é ignorado.
package inventory

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/moonlipe/vpnhub-api/internal/podman"
	"github.com/moonlipe/vpnhub-api/internal/store"
)

const (
	TypeForti     = "forti"
	TypeSNX       = "snx"
	TypeWireGuard = "wireguard"
	TypeUnknown   = "unknown"
)

type Inventory struct {
	pm         *podman.Client
	st         *store.Store
	imageMatch string
	log        *slog.Logger
	mu         sync.Mutex // serializa Sync
}

func New(pm *podman.Client, st *store.Store, imageMatch string, log *slog.Logger) *Inventory {
	return &Inventory{pm: pm, st: st, imageMatch: imageMatch, log: log}
}

func (inv *Inventory) IsVPN(c podman.Container) bool {
	if role := c.Labels["vpnhub.role"]; role == "panel" || role == "api" || c.IsInfra {
		return false
	}
	if _, ok := c.Labels["vpnhub.type"]; ok {
		return true
	}
	// Pela imagem, ignora containers efêmeros (--rm): são usos pontuais da
	// imagem (wg genkey, testes), não túneis. A label acima força a adoção.
	return inv.imageMatch != "" && !c.AutoRemove && strings.Contains(c.Image, inv.imageMatch) &&
		!strings.Contains(c.Image, "vpn-hub-panel") && !strings.Contains(c.Image, "vpnhub-api")
}

// Snapshot devolve os containers de VPN atuais indexados pelo nome.
func (inv *Inventory) Snapshot(ctx context.Context) (map[string]podman.Container, error) {
	list, err := inv.pm.List(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]podman.Container, len(list))
	for _, c := range list {
		if inv.IsVPN(c) {
			out[c.Name()] = c
		}
	}
	return out, nil
}

// Sync registra containers novos e marca como ausentes os que sumiram.
func (inv *Inventory) Sync(ctx context.Context) error {
	inv.mu.Lock()
	defer inv.mu.Unlock()

	live, err := inv.Snapshot(ctx)
	if err != nil {
		return err
	}
	known, err := inv.st.ListVPNs(ctx)
	if err != nil {
		return err
	}
	byName := make(map[string]store.VPN, len(known))
	for _, v := range known {
		byName[v.ContainerName] = v
		c, present := live[v.ContainerName]
		if present && v.DesiredState == "" {
			// Túnel adotado (ou banco recém-migrado): o estado atual vira o desejado.
			if err := inv.st.InitDesiredState(ctx, v.ID, DesiredFromState(c.State)); err != nil {
				return err
			}
		}
		if v.Missing == present { // mudou de estado
			if err := inv.st.SetVPNMissing(ctx, v.ID, !present); err != nil {
				return err
			}
			inv.log.Info("vpn mudou de presença", "container", v.ContainerName, "missing", !present)
		}
	}
	for name, c := range live {
		if _, ok := byName[name]; ok {
			continue
		}
		typ := inv.detectType(ctx, c)
		if err := inv.st.CreateVPN(ctx, name, typ); err != nil {
			return err
		}
		inv.log.Info("vpn descoberta", "container", name, "type", typ)
	}
	return nil
}

func (inv *Inventory) detectType(ctx context.Context, c podman.Container) string {
	if t := c.Labels["vpnhub.type"]; t != "" {
		return normalizeType(t)
	}
	ins, err := inv.pm.Inspect(ctx, c.Name())
	if err != nil {
		inv.log.Warn("inspect falhou ao detectar tipo", "container", c.Name(), "err", err)
		return TypeUnknown
	}
	for _, m := range ins.Mounts {
		switch {
		case strings.HasPrefix(m.Destination, "/etc/vpn-hub/snx"):
			return TypeSNX
		case strings.HasPrefix(m.Destination, "/etc/vpn-hub/wireguard"):
			return TypeWireGuard
		}
	}
	// Só olha o NOME da variável; o Env traz senhas e não sai daqui.
	for _, e := range ins.Config.Env {
		if strings.HasPrefix(e, "VPN_GATEWAY=") {
			return TypeForti
		}
	}
	return TypeUnknown
}

// DesiredFromState converte o State do Podman no estado desejado equivalente.
func DesiredFromState(state string) string {
	if IsRunning(state) {
		return store.DesiredRunning
	}
	return store.DesiredStopped
}

// IsRunning diz se o State do Podman conta como ligado.
func IsRunning(state string) bool { return state == "running" || state == "paused" }

func normalizeType(t string) string {
	switch strings.ToLower(t) {
	case "forti", "fortinet", "openfortivpn":
		return TypeForti
	case "snx", "checkpoint", "snx-rs":
		return TypeSNX
	case "wg", "wireguard":
		return TypeWireGuard
	}
	return TypeUnknown
}

// Run sincroniza periodicamente até ctx ser cancelado.
func (inv *Inventory) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := inv.Sync(ctx); err != nil && ctx.Err() == nil {
			inv.log.Warn("sync de inventário falhou", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
