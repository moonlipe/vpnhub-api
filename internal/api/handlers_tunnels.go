package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/danielgtaylor/huma/v2"

	"github.com/moonlipe/vpnhub-api/internal/monitor"
	"github.com/moonlipe/vpnhub-api/internal/podman"
	"github.com/moonlipe/vpnhub-api/internal/store"
	"github.com/moonlipe/vpnhub-api/internal/tunnels"
)

const tunnelOpTimeout = 5 * time.Minute

var tunnelMu sync.Mutex

func (s *Server) registerTunnelRoutes() {
	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "get-mfa",
		Method:      http.MethodGet,
		Path:        "/api/v1/mfa",
		Summary:     "List pending Forti SAML MFA prompts visible to the operator",
		Tags:        []string{"Tunnels"},
		Security:    secOp,
	}, s.handleMFA)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "get-tunnel-defaults",
		Method:      http.MethodGet,
		Path:        "/api/v1/tunnels/defaults",
		Summary:     "Get default VPN image and bind IP (superadmin)",
		Tags:        []string{"Tunnels"},
		Security:    secOp,
	}, s.handleTunnelDefaults)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "post-tunnel",
		Method:      http.MethodPost,
		Path:        "/api/v1/tunnels",
		Summary:     "Create a managed VPN tunnel and Podman secrets (superadmin)",
		Tags:        []string{"Tunnels"},
		Security:    secOp,
	}, s.handleCreateTunnel)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "get-tunnel",
		Method:      http.MethodGet,
		Path:        "/api/v1/tunnels/{id}",
		Summary:     "Read managed tunnel spec and secret presence flags (superadmin)",
		Tags:        []string{"Tunnels"},
		Security:    secOp,
	}, s.handleGetTunnel)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "put-tunnel",
		Method:      http.MethodPut,
		Path:        "/api/v1/tunnels/{id}",
		Summary:     "Update a managed tunnel spec/secrets and recreate container (superadmin)",
		Tags:        []string{"Tunnels"},
		Security:    secOp,
	}, s.handleUpdateTunnel)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "delete-tunnel",
		Method:      http.MethodDelete,
		Path:        "/api/v1/tunnels/{id}",
		Summary:     "Delete a managed tunnel container and secrets (superadmin)",
		Tags:        []string{"Tunnels"},
		Security:    secOp,
	}, s.handleDeleteTunnel)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "post-tunnel-import",
		Method:      http.MethodPost,
		Path:        "/api/v1/tunnels/{id}/import",
		Summary:     "Import an existing container into managed tunnel storage (superadmin)",
		Tags:        []string{"Tunnels"},
		Security:    secOp,
	}, s.handleImportTunnel)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "post-tunnels-batch-import",
		Method:      http.MethodPost,
		Path:        "/api/v1/tunnels/import",
		Summary:     "Validate and batch-import a vpnhub-tunnels v1 bundle (superadmin)",
		Tags:        []string{"Tunnels"},
		Security:    secOp,
	}, s.handleBatchImportTunnels)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "get-tunnels-export",
		Method:      http.MethodGet,
		Path:        "/api/v1/tunnels/export",
		Summary:     "Export all managed tunnels as a vpnhub-tunnels v1 bundle (superadmin)",
		Tags:        []string{"Tunnels"},
		Security:    secOp,
	}, s.handleExportTunnels)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "get-tunnel-export",
		Method:      http.MethodGet,
		Path:        "/api/v1/tunnels/{id}/export",
		Summary:     "Export a single managed tunnel (superadmin)",
		Tags:        []string{"Tunnels"},
		Security:    secOp,
	}, s.handleExportTunnel)
}

type secretsInput struct {
	Password    string            `json:"password,omitempty"`
	PasswordB64 bool              `json:"password_base64,omitempty"`
	PrivateKey  string            `json:"private_key,omitempty"`
	GenerateKey bool              `json:"generate_key,omitempty"`
	PSK         map[string]string `json:"psk,omitempty"`
}

type tunnelPayload struct {
	ContainerName string       `json:"container_name,omitempty"`
	DisplayName   string       `json:"display_name"`
	LatencyTarget string       `json:"latency_target,omitempty"`
	Spec          tunnels.Spec `json:"spec"`
	Secrets       secretsInput `json:"secrets,omitempty"`
}

type tunnelConfigView struct {
	ID            int64        `json:"id"`
	ContainerName string       `json:"container_name"`
	DisplayName   string       `json:"display_name"`
	LatencyTarget string       `json:"latency_target"`
	Spec          tunnels.Spec `json:"spec"`
	HasPassword   bool         `json:"has_password"`
	HasPrivateKey bool         `json:"has_private_key"`
	Image         string       `json:"image"`
	BindIP        string       `json:"bind_ip"`
}

func (s *Server) requireAdmin(ctx context.Context, h OpAuthHeaders) (*opCtx, error) {
	rc, err := s.resolveOperational(ctx, h)
	if err != nil {
		return nil, err
	}
	if !rc.Access.Admin {
		return nil, huma.Error403Forbidden("superadmin privileges required")
	}
	return rc, nil
}

type mfaItem struct {
	*monitor.MFA
	VPNID       int64  `json:"vpn_id"`
	DisplayName string `json:"display_name"`
}

type mfaOut struct {
	Body struct {
		MFA []mfaItem `json:"mfa"`
	}
}

func (s *Server) handleMFA(ctx context.Context, h *OpAuthHeaders) (*mfaOut, error) {
	rc, err := s.resolveOperational(ctx, *h)
	if err != nil {
		return nil, err
	}
	vpns, err := s.Store.ListVPNs(ctx)
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to list VPNs")
	}
	out := &mfaOut{}
	out.Body.MFA = []mfaItem{}
	for _, v := range vpns {
		if v.Type != "forti" || !rc.Access.CanView(v.ID) {
			continue
		}
		if m := s.Monitor.MFA(v.ContainerName); m != nil {
			out.Body.MFA = append(out.Body.MFA, mfaItem{
				MFA:         m,
				VPNID:       v.ID,
				DisplayName: v.DisplayName,
			})
		}
	}
	return out, nil
}

func specEngine(spec *tunnels.Spec) string {
	switch {
	case spec.Forti != nil:
		return "forti"
	case spec.WireGuard != nil:
		return "wireguard"
	case spec.SNX != nil:
		return "snx"
	default:
		return "unknown"
	}
}

type defaultsOut struct {
	Body struct {
		Image  string `json:"image"`
		BindIP string `json:"bind_ip"`
	}
}

func (s *Server) handleTunnelDefaults(ctx context.Context, h *OpAuthHeaders) (*defaultsOut, error) {
	if _, err := s.requireAdmin(ctx, *h); err != nil {
		return nil, err
	}
	out := &defaultsOut{}
	out.Body.Image = s.Tunnels.Image
	out.Body.BindIP = s.Tunnels.BindIP
	return out, nil
}

func mergeSecrets(spec *tunnels.Spec, in secretsInput, cur tunnels.Secrets) (tunnels.Secrets, error) {
	out := tunnels.Secrets{Password: cur.Password, PrivateKey: cur.PrivateKey, PSK: map[string]string{}}
	if in.Password != "" {
		out.Password = in.Password
	}
	if spec.WireGuard != nil {
		switch {
		case in.GenerateKey:
			k, err := tunnels.GenerateKey()
			if err != nil {
				return out, err
			}
			out.PrivateKey = k
		case strings.TrimSpace(in.PrivateKey) != "":
			out.PrivateKey = strings.TrimSpace(in.PrivateKey)
		}
		for _, p := range spec.WireGuard.Peers {
			if !p.HasPSK {
				continue
			}
			if v := strings.TrimSpace(in.PSK[p.PublicKey]); v != "" {
				out.PSK[p.PublicKey] = v
			} else if v := cur.PSK[p.PublicKey]; v != "" {
				out.PSK[p.PublicKey] = v
			}
		}
	} else {
		out.PrivateKey = ""
	}
	if spec.Forti == nil && spec.SNX == nil {
		out.Password = ""
	}
	return out, nil
}

func validDisplay(name, target string) string {
	if n := utf8.RuneCountInString(strings.TrimSpace(name)); n < 1 || n > 80 {
		return "display_name must be between 1 and 80 characters"
	}
	if t := strings.TrimSpace(target); t != "" && net.ParseIP(t) == nil && !hostRe.MatchString(t) {
		return "latency_target must be a valid IP or hostname"
	}
	return ""
}

func (s *Server) applyTunnel(ctx context.Context, name string, in *tunnelPayload, cur tunnels.Secrets) (int64, error) {
	in.Spec.Normalize()
	if in.Spec.Forti != nil && in.Spec.StateVolume == "" {
		in.Spec.StateVolume = name + "-state"
	}
	if in.Secrets.PasswordB64 && in.Secrets.Password != "" {
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(in.Secrets.Password))
		if err != nil {
			return 0, huma.Error400BadRequest("invalid base64 password")
		}
		in.Secrets.Password = string(b)
	}
	if msg := validDisplay(in.DisplayName, in.LatencyTarget); msg != "" {
		return 0, huma.Error400BadRequest(msg)
	}
	sec, err := mergeSecrets(&in.Spec, in.Secrets, cur)
	if err != nil {
		return 0, huma.Error500InternalServerError("failed to generate key")
	}
	if err := in.Spec.Validate(sec); err != nil {
		return 0, huma.Error400BadRequest(err.Error())
	}
	if err := s.Tunnels.Apply(ctx, name, &in.Spec, sec); err != nil {
		return 0, huma.Error502BadGateway("podman tunnel apply failed: " + err.Error())
	}
	raw, _ := json.Marshal(in.Spec)
	id, err := s.Store.SaveManagedVPN(ctx, name, specEngine(&in.Spec), strings.TrimSpace(in.DisplayName), strings.TrimSpace(in.LatencyTarget), string(raw))
	if err != nil {
		return 0, huma.Error500InternalServerError("failed to persist tunnel metadata")
	}
	_ = s.Store.SetDesiredState(ctx, id, store.DesiredRunning)
	return id, nil
}

type createTunnelInput struct {
	OpAuthHeaders
	Body tunnelPayload
}

type createTunnelOut struct {
	Status int `status:"-"`
	Body   struct {
		ID int64 `json:"id"`
	}
}

func (s *Server) handleCreateTunnel(ctx context.Context, in *createTunnelInput) (*createTunnelOut, error) {
	rc, err := s.requireAdmin(ctx, in.OpAuthHeaders)
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(in.Body.ContainerName)
	if !tunnels.ValidName(name) {
		return nil, huma.Error400BadRequest("invalid container_name")
	}
	if in.Body.DisplayName == "" {
		in.Body.DisplayName = name
	}

	tunnelMu.Lock()
	defer tunnelMu.Unlock()

	cctx, cancel := context.WithTimeout(ctx, tunnelOpTimeout)
	defer cancel()

	if _, err := s.Store.VPNByName(cctx, name); err == nil {
		return nil, huma.Error409Conflict("a tunnel with this container_name already exists")
	}
	if _, err := s.Podman.Inspect(cctx, name); err == nil {
		return nil, huma.Error409Conflict("a Podman container with this name already exists")
	} else if !errors.Is(err, podman.ErrNotFound) {
		return nil, huma.Error502BadGateway("podman inspect failed: " + err.Error())
	}

	id, herr := s.applyTunnel(cctx, name, &in.Body, tunnels.Secrets{})
	if herr != nil {
		return nil, herr
	}
	s.audit(ctx, rc, store.SevInfo, "tunnel.create", &store.VPN{ID: id, ContainerName: name}, "Managed tunnel created", specEngine(&in.Body.Spec))
	s.Monitor.Refresh(context.WithoutCancel(ctx), id)
	return &createTunnelOut{Status: http.StatusCreated, Body: struct {
		ID int64 `json:"id"`
	}{ID: id}}, nil
}

func (s *Server) loadManaged(ctx context.Context, id int64) (*store.VPN, error) {
	v, err := s.Store.VPNByID(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, huma.Error404NotFound("tunnel not found")
	}
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to load tunnel")
	}
	if !v.Managed {
		return nil, huma.Error409Conflict("tunnel is not managed by API; import it first")
	}
	return v, nil
}

type getTunnelOut struct {
	Body tunnelConfigView
}

func (s *Server) handleGetTunnel(ctx context.Context, in *vpnIDInput) (*getTunnelOut, error) {
	if _, err := s.requireAdmin(ctx, in.OpAuthHeaders); err != nil {
		return nil, err
	}
	v, err := s.loadManaged(ctx, in.ID)
	if err != nil {
		return nil, err
	}
	var spec tunnels.Spec
	_ = json.Unmarshal([]byte(v.Spec), &spec)
	sec, _ := s.Tunnels.LoadSecrets(ctx, v.ContainerName)
	return &getTunnelOut{Body: tunnelConfigView{
		ID:            v.ID,
		ContainerName: v.ContainerName,
		DisplayName:   v.DisplayName,
		LatencyTarget: v.LatencyTarget,
		Spec:          spec,
		HasPassword:   sec.Password != "",
		HasPrivateKey: sec.PrivateKey != "",
		Image:         s.Tunnels.Image,
		BindIP:        s.Tunnels.BindIP,
	}}, nil
}

type updateTunnelInput struct {
	OpAuthHeaders
	ID   int64 `path:"id"`
	Body tunnelPayload
}

func (s *Server) handleUpdateTunnel(ctx context.Context, in *updateTunnelInput) (*struct{}, error) {
	rc, err := s.requireAdmin(ctx, in.OpAuthHeaders)
	if err != nil {
		return nil, err
	}
	tunnelMu.Lock()
	defer tunnelMu.Unlock()

	v, err := s.loadManaged(ctx, in.ID)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, tunnelOpTimeout)
	defer cancel()

	cur, _ := s.Tunnels.LoadSecrets(cctx, v.ContainerName)
	if _, herr := s.applyTunnel(cctx, v.ContainerName, &in.Body, cur); herr != nil {
		return nil, herr
	}
	s.audit(ctx, rc, store.SevInfo, "tunnel.update", v, "Managed tunnel updated", specEngine(&in.Body.Spec))
	s.Monitor.Refresh(context.WithoutCancel(ctx), v.ID)
	return nil, nil
}

func (s *Server) handleDeleteTunnel(ctx context.Context, in *vpnIDInput) (*struct{}, error) {
	rc, err := s.requireAdmin(ctx, in.OpAuthHeaders)
	if err != nil {
		return nil, err
	}
	tunnelMu.Lock()
	defer tunnelMu.Unlock()

	v, err := s.Store.VPNByID(ctx, in.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, huma.Error404NotFound("tunnel not found")
	}
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to load tunnel")
	}
	cctx, cancel := context.WithTimeout(ctx, tunnelOpTimeout)
	defer cancel()

	var spec *tunnels.Spec
	if v.Spec != "" {
		var sp tunnels.Spec
		if err := json.Unmarshal([]byte(v.Spec), &sp); err == nil {
			spec = &sp
		}
	}
	if err := s.Tunnels.Remove(cctx, v.ContainerName, spec, false); err != nil {
		return nil, huma.Error502BadGateway("podman delete failed: " + err.Error())
	}
	_ = s.Store.DeleteVPN(cctx, v.ID)
	s.audit(ctx, rc, store.SevWarning, "tunnel.delete", nil, "Managed tunnel deleted", v.ContainerName)
	return nil, nil
}

func (s *Server) handleImportTunnel(ctx context.Context, in *vpnIDInput) (*getTunnelOut, error) {
	rc, err := s.requireAdmin(ctx, in.OpAuthHeaders)
	if err != nil {
		return nil, err
	}
	tunnelMu.Lock()
	defer tunnelMu.Unlock()

	v, err := s.Store.VPNByID(ctx, in.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, huma.Error404NotFound("tunnel not found")
	}
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to load tunnel")
	}
	cctx, cancel := context.WithTimeout(ctx, tunnelOpTimeout)
	defer cancel()

	spec, sec, err := s.Tunnels.Import(cctx, v.ContainerName, v.Type)
	if err != nil {
		return nil, huma.Error502BadGateway("container import failed: " + err.Error())
	}
	raw, _ := json.Marshal(spec)
	if _, err := s.Store.SaveManagedVPN(cctx, v.ContainerName, specEngine(spec), v.DisplayName, v.LatencyTarget, string(raw)); err != nil {
		return nil, huma.Error500InternalServerError("failed to save imported tunnel")
	}
	s.audit(ctx, rc, store.SevInfo, "tunnel.import", v, "Container imported into managed mode", specEngine(spec))
	return &getTunnelOut{Body: tunnelConfigView{
		ID:            v.ID,
		ContainerName: v.ContainerName,
		DisplayName:   v.DisplayName,
		LatencyTarget: v.LatencyTarget,
		Spec:          *spec,
		HasPassword:   sec.Password != "",
		HasPrivateKey: sec.PrivateKey != "",
		Image:         s.Tunnels.Image,
		BindIP:        s.Tunnels.BindIP,
	}}, nil
}

type exportedNeeds struct {
	Password   bool     `json:"password"`
	PrivateKey bool     `json:"private_key"`
	PSKPeers   []string `json:"psk_peers,omitempty"`
}

type exportedTunnel struct {
	ContainerName string        `json:"container_name"`
	DisplayName   string        `json:"display_name"`
	LatencyTarget string        `json:"latency_target,omitempty"`
	Spec          tunnels.Spec  `json:"spec"`
	Needs         exportedNeeds `json:"needs"`
}

type tunnelBundle struct {
	Format  string           `json:"format"`
	Version int              `json:"version"`
	Tunnels []exportedTunnel `json:"tunnels"`
}

type batchImportItem struct {
	ContainerName string         `json:"container_name"`
	DisplayName   string         `json:"display_name,omitempty"`
	LatencyTarget string         `json:"latency_target,omitempty"`
	Spec          tunnels.Spec   `json:"spec"`
	Needs         *exportedNeeds `json:"needs,omitempty"`
	Secrets       secretsInput   `json:"secrets,omitempty"`
}

type batchImportInput struct {
	OpAuthHeaders
	Body struct {
		Format     string            `json:"format"`
		Version    int               `json:"version"`
		ExportedAt *time.Time        `json:"exported_at,omitempty"`
		Tunnels    []batchImportItem `json:"tunnels" minItems:"1"`
	}
}

type batchImportResult struct {
	ContainerName string `json:"container_name"`
	ID            int64  `json:"id,omitempty"`
	Status        string `json:"status"` // "created", "skipped", "error"
	Detail        string `json:"detail,omitempty"`
}

type batchImportOut struct {
	Body struct {
		Results []batchImportResult `json:"results"`
	}
}

func (s *Server) handleBatchImportTunnels(ctx context.Context, in *batchImportInput) (*batchImportOut, error) {
	rc, err := s.requireAdmin(ctx, in.OpAuthHeaders)
	if err != nil {
		return nil, err
	}
	if in.Body.Format != "vpnhub-tunnels" || in.Body.Version != 1 {
		return nil, huma.Error400BadRequest("expected format 'vpnhub-tunnels' and version 1")
	}

	tunnelMu.Lock()
	defer tunnelMu.Unlock()

	cctx, cancel := context.WithTimeout(ctx, tunnelOpTimeout)
	defer cancel()

	out := &batchImportOut{}
	out.Body.Results = make([]batchImportResult, 0, len(in.Body.Tunnels))
	for _, item := range in.Body.Tunnels {
		name := strings.TrimSpace(item.ContainerName)
		if !tunnels.ValidName(name) {
			out.Body.Results = append(out.Body.Results, batchImportResult{ContainerName: name, Status: "error", Detail: "invalid container_name"})
			continue
		}
		if _, err := s.Store.VPNByName(cctx, name); err == nil {
			out.Body.Results = append(out.Body.Results, batchImportResult{ContainerName: name, Status: "skipped", Detail: "already exists"})
			continue
		}
		payload := tunnelPayload{
			ContainerName: name,
			DisplayName:   item.DisplayName,
			LatencyTarget: item.LatencyTarget,
			Spec:          item.Spec,
			Secrets:       item.Secrets,
		}
		if payload.DisplayName == "" {
			payload.DisplayName = name
		}
		id, herr := s.applyTunnel(cctx, name, &payload, tunnels.Secrets{})
		if herr != nil {
			out.Body.Results = append(out.Body.Results, batchImportResult{ContainerName: name, Status: "error", Detail: herr.Error()})
			continue
		}
		s.audit(ctx, rc, store.SevInfo, "tunnel.import.batch", &store.VPN{ID: id, ContainerName: name}, "Tunnel batch-imported", specEngine(&item.Spec))
		s.Monitor.Refresh(context.WithoutCancel(ctx), id)
		out.Body.Results = append(out.Body.Results, batchImportResult{ContainerName: name, ID: id, Status: "created"})
	}
	return out, nil
}

func (s *Server) exportOne(ctx context.Context, v *store.VPN) (exportedTunnel, error) {
	var spec tunnels.Spec
	if err := json.Unmarshal([]byte(v.Spec), &spec); err != nil {
		return exportedTunnel{}, err
	}
	sec, _ := s.Tunnels.LoadSecrets(ctx, v.ContainerName)
	var pskPeers []string
	if spec.WireGuard != nil {
		for _, p := range spec.WireGuard.Peers {
			if p.HasPSK {
				pskPeers = append(pskPeers, p.PublicKey)
			}
		}
	}
	return exportedTunnel{
		ContainerName: v.ContainerName,
		DisplayName:   v.DisplayName,
		LatencyTarget: v.LatencyTarget,
		Spec:          spec,
		Needs: exportedNeeds{
			Password:   sec.Password != "",
			PrivateKey: sec.PrivateKey != "",
			PSKPeers:   pskPeers,
		},
	}, nil
}

type exportOut struct {
	Body tunnelBundle
}

func (s *Server) handleExportTunnels(ctx context.Context, h *OpAuthHeaders) (*exportOut, error) {
	if _, err := s.requireAdmin(ctx, *h); err != nil {
		return nil, err
	}
	vpns, err := s.Store.ListVPNs(ctx)
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to list VPNs")
	}
	out := make([]exportedTunnel, 0, len(vpns))
	for i := range vpns {
		if !vpns[i].Managed {
			continue
		}
		exp, err := s.exportOne(ctx, &vpns[i])
		if err == nil {
			out = append(out, exp)
		}
	}
	return &exportOut{Body: tunnelBundle{Format: "vpnhub-tunnels", Version: 1, Tunnels: out}}, nil
}

func (s *Server) handleExportTunnel(ctx context.Context, in *vpnIDInput) (*exportOut, error) {
	if _, err := s.requireAdmin(ctx, in.OpAuthHeaders); err != nil {
		return nil, err
	}
	v, err := s.loadManaged(ctx, in.ID)
	if err != nil {
		return nil, err
	}
	exp, err := s.exportOne(ctx, v)
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to export tunnel")
	}
	return &exportOut{Body: tunnelBundle{Format: "vpnhub-tunnels", Version: 1, Tunnels: []exportedTunnel{exp}}}, nil
}
