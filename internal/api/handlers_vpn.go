package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/danielgtaylor/huma/v2"

	"github.com/moonlipe/vpnhub-api/internal/monitor"
	"github.com/moonlipe/vpnhub-api/internal/podman"
	"github.com/moonlipe/vpnhub-api/internal/store"
	"github.com/moonlipe/vpnhub-api/internal/tunnels"
)

const (
	logDir         = "/var/log/vpn-hub"
	samlLogPath    = "/opt/vpn-daemon/.local/share/vpn-daemon/openfortivpn_saml.log"
	samlLogSource  = "forti-saml"
	containerLog   = "container"
	actionTimeout  = 60 * time.Second
	stopTimeout    = 20 * time.Second
	maxTail        = 2000
	defaultTail    = 200
	followDeadline = "6h"
	pidMarker      = "__vpnhub_pid="
)

var (
	logFileRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}\.log$`)
	pidRe     = regexp.MustCompile(`^[0-9]{1,9}$`)
	hostRe    = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$`)
)

func (s *Server) registerVPNRoutes() {
	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "get-whoami",
		Method:      http.MethodGet,
		Path:        "/api/v1/whoami",
		Summary:     "Return the authenticated operator, API key, effective RBAC access, and org info",
		Tags:        []string{"Operational"},
		Security:    secOp,
	}, s.handleWhoami)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "get-vpns",
		Method:      http.MethodGet,
		Path:        "/api/v1/vpns",
		Summary:     "List VPN tunnels visible to the authenticated operator",
		Tags:        []string{"VPNs"},
		Security:    secOp,
	}, s.handleListVPNs)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "get-vpn",
		Method:      http.MethodGet,
		Path:        "/api/v1/vpns/{id}",
		Summary:     "Get details of a visible VPN tunnel",
		Tags:        []string{"VPNs"},
		Security:    secOp,
	}, s.handleGetVPN)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "patch-vpn",
		Method:      http.MethodPatch,
		Path:        "/api/v1/vpns/{id}",
		Summary:     "Update VPN display name and latency target (requires perm_edit)",
		Tags:        []string{"VPNs"},
		Security:    secOp,
	}, s.handleUpdateVPN)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "delete-vpn",
		Method:      http.MethodDelete,
		Path:        "/api/v1/vpns/{id}",
		Summary:     "Remove VPN inventory record (requires perm_settings)",
		Tags:        []string{"VPNs"},
		Security:    secOp,
	}, s.handleDeleteVPN)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "get-vpn-secrets",
		Method:      http.MethodGet,
		Path:        "/api/v1/vpns/{id}/secrets",
		Summary:     "Reveal permitted tunnel endpoints and public keys (requires perm_reveal)",
		Tags:        []string{"VPNs"},
		Security:    secOp,
	}, s.handleVPNSecrets)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "post-vpn-action",
		Method:      http.MethodPost,
		Path:        "/api/v1/vpns/{id}/{action}",
		Summary:     "Start, stop, or restart a VPN container (requires perm_power)",
		Tags:        []string{"VPNs"},
		Security:    secOp,
	}, s.handleVPNAction)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "get-vpn-log-sources",
		Method:      http.MethodGet,
		Path:        "/api/v1/vpns/{id}/logs/sources",
		Summary:     "List available log sources for a VPN container",
		Tags:        []string{"VPNs"},
		Security:    secOp,
	}, s.handleLogSources)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "get-vpn-logs",
		Method:      http.MethodGet,
		Path:        "/api/v1/vpns/{id}/logs",
		Summary:     "Stream VPN container or daemon logs via Server-Sent Events (SSE)",
		Tags:        []string{"VPNs"},
		Security:    secOp,
	}, s.handleLogs)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "post-inventory-sync",
		Method:      http.MethodPost,
		Path:        "/api/v1/inventory/sync",
		Summary:     "Trigger immediate Podman container inventory sync (requires perm_settings)",
		Tags:        []string{"VPNs"},
		Security:    secOp,
	}, s.handleInventorySync)
}

type whoamiOut struct {
	Body struct {
		User   *store.User `json:"user"`
		Key    any         `json:"key"`
		Access struct {
			Admin    bool `json:"admin"`
			Settings bool `json:"settings"`
			Power    bool `json:"power"`
			Edit     bool `json:"edit"`
			Reveal   bool `json:"reveal"`
		} `json:"access"`
		Profiles         []string `json:"profiles"`
		Org              any      `json:"org"`
		BootstrapWarning bool     `json:"bootstrap_warning"`
	}
}

func (s *Server) handleWhoami(ctx context.Context, h *OpAuthHeaders) (*whoamiOut, error) {
	rc, err := s.resolveOperational(ctx, *h)
	if err != nil {
		return nil, err
	}
	set, err := s.Store.GetSettings(ctx)
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to load settings")
	}
	profiles, err := s.Store.ListProfiles(ctx)
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to load profiles")
	}
	names := []string{}
	for _, p := range profiles {
		for _, m := range p.MemberIDs {
			if m == rc.User.ID {
				names = append(names, p.Name)
			}
		}
	}
	warn, _ := s.Auth.BootstrapWarning(ctx)
	out := &whoamiOut{}
	out.Body.User = rc.User
	out.Body.Key = map[string]any{"id": rc.Key.ID, "name": rc.Key.Name, "key_id": rc.Key.KeyID}
	out.Body.Access.Admin = rc.Access.Admin
	out.Body.Access.Settings = rc.Access.Settings()
	out.Body.Access.Power = rc.Access.Global.Power
	out.Body.Access.Edit = rc.Access.Global.Edit
	out.Body.Access.Reveal = rc.Access.Global.Reveal
	out.Body.Profiles = names
	out.Body.Org = map[string]string{"name": set.OrgName, "subtitle": set.OrgSubtitle}
	out.Body.BootstrapWarning = warn
	return out, nil
}

type portView struct {
	Alias         string `json:"alias,omitempty"`
	HostIP        string `json:"host_ip,omitempty"`
	HostPort      int    `json:"host_port"`
	ContainerPort int    `json:"container_port"`
	Protocol      string `json:"protocol"`
}

type vpnView struct {
	ID            int64       `json:"id"`
	DisplayName   string      `json:"display_name"`
	ContainerName string      `json:"container_name"`
	Type          string      `json:"type"`
	Perms         store.Perms `json:"perms"`
	Managed       bool        `json:"managed"`
	Image         string      `json:"image,omitempty"`
	Ports         []portView  `json:"ports"`

	Status         string     `json:"status"`
	Bucket         string     `json:"bucket"`
	Reason         string     `json:"reason"`
	Since          time.Time  `json:"since"`
	ContainerState string     `json:"container_state"`
	StartedAt      *time.Time `json:"started_at,omitempty"`
	ExitCode       *int       `json:"exit_code,omitempty"`

	RxBps         float64      `json:"rx_bps"`
	TxBps         float64      `json:"tx_bps"`
	LatencyMs     *float64     `json:"latency_ms"`
	LossPct       *float64     `json:"loss_pct"`
	LatencyTarget string       `json:"latency_target"`
	ProbeTarget   string       `json:"probe_target"`
	Interfaces    []string     `json:"interfaces"`
	TunnelAddrs   []string     `json:"tunnel_addrs"`
	Routes        []string     `json:"routes"`
	MTU           int          `json:"mtu"`
	Peers         int          `json:"peers"`
	Keepalive     int          `json:"keepalive"`
	Handshake     *time.Time   `json:"handshake,omitempty"`
	HasEndpoint   bool         `json:"has_endpoint"`
	HasPublicKey  bool         `json:"has_public_key"`
	ProbedAt      *time.Time   `json:"probed_at,omitempty"`
	ProbeError    string       `json:"probe_error,omitempty"`
	MFA           *monitor.MFA `json:"mfa,omitempty"`
}

func (s *Server) loadVPN(ctx context.Context, rc *opCtx, id int64, need func(store.Perms) bool, actionName string) (*store.VPN, error) {
	v, err := s.Store.VPNByID(ctx, id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !rc.Access.CanView(id)) {
		return nil, huma.Error404NotFound("tunnel not found")
	}
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to load tunnel")
	}
	if need != nil && !need(rc.Access.On(id)) {
		return nil, huma.Error403Forbidden("profile does not permit " + actionName + " on this tunnel")
	}
	return v, nil
}

func canPower(p store.Perms) bool  { return p.Power }
func canEdit(p store.Perms) bool   { return p.Edit }
func canReveal(p store.Perms) bool { return p.Reveal }

func (s *Server) buildView(v store.VPN, perms store.Perms, c *podman.Container, st monitor.State, haveState bool) vpnView {
	view := vpnView{
		ID: v.ID, DisplayName: v.DisplayName, ContainerName: v.ContainerName, Type: v.Type, Perms: perms, Managed: v.Managed,
		Ports: []portView{}, LatencyTarget: v.LatencyTarget,
		Interfaces: []string{}, TunnelAddrs: []string{}, Routes: []string{},
		Status: monitor.StatusUnknown, Reason: "Awaiting first probe",
	}
	if c != nil {
		view.Image = c.Image
		aliases := forwardAliases(v)
		for _, p := range c.Ports {
			view.Ports = append(view.Ports, portView{
				Alias:         aliases[p.HostPort],
				HostIP:        p.HostIP,
				HostPort:      p.HostPort,
				ContainerPort: p.ContainerPort,
				Protocol:      p.Protocol,
			})
		}
	} else {
		view.Status, view.Reason = monitor.StatusMissing, "Container not found"
	}
	if haveState {
		view.Status, view.Reason, view.Since = st.Status, st.Reason, st.Since
		view.ContainerState, view.StartedAt, view.ExitCode = st.ContainerState, st.StartedAt, st.ExitCode
		view.RxBps, view.TxBps = st.RxBps, st.TxBps
		view.ProbeError = st.ProbeError
		if !st.ProbedAt.IsZero() {
			t := st.ProbedAt
			view.ProbedAt = &t
		}
		if info := st.Info; info != nil {
			view.LatencyMs, view.LossPct, view.ProbeTarget = info.LatencyMs, info.LossPct, info.LatencyTarget
			for _, i := range info.Tunnels {
				view.Interfaces = append(view.Interfaces, i.Name)
				view.TunnelAddrs = append(view.TunnelAddrs, i.Addrs...)
				if view.MTU == 0 {
					view.MTU = i.MTU
				}
			}
			view.Routes = info.Routes
			view.Peers = len(info.Peers)
			for _, p := range info.Peers {
				if p.Keepalive > view.Keepalive {
					view.Keepalive = p.Keepalive
				}
				if p.Endpoint != "" {
					view.HasEndpoint = true
				}
			}
			view.Handshake = info.LastHandshake()
			view.HasEndpoint = view.HasEndpoint || info.Gateway != ""
			view.HasPublicKey = len(info.WGPublicKeys) > 0
		}
	}
	if v.Type == "forti" && s.Monitor != nil {
		view.MFA = s.Monitor.MFA(v.ContainerName)
	}
	if c == nil {
		view.Status, view.Reason = monitor.StatusMissing, "Container not found"
	}
	view.Bucket = monitor.Bucket(view.Status)
	return view
}

func forwardAliases(v store.VPN) map[int]string {
	if !v.Managed || v.Spec == "" {
		return nil
	}
	var spec tunnels.Spec
	if err := json.Unmarshal([]byte(v.Spec), &spec); err != nil {
		return nil
	}
	out := make(map[int]string, len(spec.Forwards))
	for _, f := range spec.Forwards {
		if a := strings.TrimSpace(f.Alias); a != "" {
			out[f.HostPort] = a
		}
	}
	return out
}

type listVPNsOut struct {
	Body struct {
		VPNs       []vpnView `json:"vpns"`
		PodmanOK   bool      `json:"podman_ok"`
		PodmanErr  string    `json:"podman_err,omitempty"`
		SyncedAt   time.Time `json:"synced_at"`
	}
}

func (s *Server) handleListVPNs(ctx context.Context, h *OpAuthHeaders) (*listVPNsOut, error) {
	rc, err := s.resolveOperational(ctx, *h)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	vpns, err := s.Store.ListVPNs(cctx)
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to list VPNs")
	}
	live, podErr := s.Inventory.Snapshot(cctx)
	states := s.Monitor.Snapshot()

	out := &listVPNsOut{}
	out.Body.VPNs = []vpnView{}
	out.Body.PodmanOK = podErr == nil
	out.Body.SyncedAt = time.Now()
	if podErr != nil {
		out.Body.PodmanErr = podErr.Error()
	}
	for _, v := range vpns {
		if !rc.Access.CanView(v.ID) {
			continue
		}
		var cp *podman.Container
		if podErr == nil {
			if c, ok := live[v.ContainerName]; ok {
				cp = &c
			}
		}
		st, ok := states[v.ID]
		out.Body.VPNs = append(out.Body.VPNs, s.buildView(v, rc.Access.On(v.ID), cp, st, ok))
	}
	return out, nil
}

type vpnIDInput struct {
	OpAuthHeaders
	ID int64 `path:"id"`
}

type getVPNOut struct {
	Body vpnView
}

func (s *Server) handleGetVPN(ctx context.Context, in *vpnIDInput) (*getVPNOut, error) {
	rc, err := s.resolveOperational(ctx, in.OpAuthHeaders)
	if err != nil {
		return nil, err
	}
	v, err := s.loadVPN(ctx, rc, in.ID, nil, "")
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	live, podErr := s.Inventory.Snapshot(cctx)
	var cp *podman.Container
	if podErr == nil {
		if c, ok := live[v.ContainerName]; ok {
			cp = &c
		}
	}
	st, ok := s.Monitor.Get(v.ID)
	return &getVPNOut{Body: s.buildView(*v, rc.Access.On(v.ID), cp, st, ok)}, nil
}

type updateVPNInput struct {
	OpAuthHeaders
	ID   int64 `path:"id"`
	Body struct {
		DisplayName   *string `json:"display_name,omitempty"`
		LatencyTarget *string `json:"latency_target,omitempty"`
	}
}

func (s *Server) handleUpdateVPN(ctx context.Context, in *updateVPNInput) (*struct{}, error) {
	rc, err := s.resolveOperational(ctx, in.OpAuthHeaders)
	if err != nil {
		return nil, err
	}
	v, err := s.loadVPN(ctx, rc, in.ID, canEdit, "edit")
	if err != nil {
		return nil, err
	}
	name, target := v.DisplayName, v.LatencyTarget
	if in.Body.DisplayName != nil {
		name = strings.TrimSpace(*in.Body.DisplayName)
		if n := utf8.RuneCountInString(name); n < 1 || n > 80 {
			return nil, huma.Error400BadRequest("display_name must be between 1 and 80 characters")
		}
	}
	if in.Body.LatencyTarget != nil {
		target = strings.TrimSpace(*in.Body.LatencyTarget)
		if target != "" && net.ParseIP(target) == nil && !hostRe.MatchString(target) {
			return nil, huma.Error400BadRequest("latency_target must be a valid IP or hostname")
		}
	}
	if err := s.Store.UpdateVPNParams(ctx, v.ID, name, target); err != nil {
		return nil, huma.Error500InternalServerError("failed to update VPN")
	}
	s.audit(ctx, rc, store.SevInfo, "vpn.edit", v, "Tunnel parameters updated", fmt.Sprintf("name=%q target=%q", name, target))
	s.Monitor.Refresh(context.WithoutCancel(ctx), v.ID)
	return nil, nil
}

func (s *Server) handleDeleteVPN(ctx context.Context, in *vpnIDInput) (*struct{}, error) {
	rc, err := s.resolveOperational(ctx, in.OpAuthHeaders)
	if err != nil {
		return nil, err
	}
	if !rc.Access.Settings() {
		return nil, huma.Error403Forbidden("requires global settings permission")
	}
	v, err := s.Store.VPNByID(ctx, in.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, huma.Error404NotFound("tunnel not found")
	}
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to load tunnel")
	}
	if err := s.Store.DeleteVPN(ctx, v.ID); err != nil {
		return nil, huma.Error500InternalServerError("failed to delete tunnel")
	}
	s.audit(ctx, rc, store.SevWarning, "vpn.delete", nil, "Tunnel removed from inventory", v.ContainerName)
	return nil, nil
}

type vpnSecretsOut struct {
	Body struct {
		Gateway      string            `json:"gateway,omitempty"`
		Endpoints    map[string]string `json:"endpoints,omitempty"`
		WGPublicKeys map[string]string `json:"wg_public_keys,omitempty"`
	}
}

func (s *Server) handleVPNSecrets(ctx context.Context, in *vpnIDInput) (*vpnSecretsOut, error) {
	rc, err := s.resolveOperational(ctx, in.OpAuthHeaders)
	if err != nil {
		return nil, err
	}
	v, err := s.loadVPN(ctx, rc, in.ID, canReveal, "reveal secrets")
	if err != nil {
		return nil, err
	}
	st, ok := s.Monitor.Get(v.ID)
	out := &vpnSecretsOut{}
	out.Body.Endpoints = map[string]string{}
	out.Body.WGPublicKeys = map[string]string{}
	if ok && st.Info != nil {
		out.Body.Gateway = st.Info.Gateway
		out.Body.WGPublicKeys = st.Info.WGPublicKeys
		for _, p := range st.Info.Peers {
			if p.Endpoint != "" {
				out.Body.Endpoints[p.PublicKey] = p.Endpoint
			}
		}
	}
	s.audit(ctx, rc, store.SevInfo, "vpn.reveal", v, "Sensitive tunnel info revealed", "")
	return out, nil
}

type vpnActionInput struct {
	OpAuthHeaders
	ID     int64  `path:"id"`
	Action string `path:"action" enum:"start,stop,restart"`
}

func (s *Server) handleVPNAction(ctx context.Context, in *vpnActionInput) (*struct{}, error) {
	rc, err := s.resolveOperational(ctx, in.OpAuthHeaders)
	if err != nil {
		return nil, err
	}
	v, err := s.loadVPN(ctx, rc, in.ID, canPower, "start, stop, or restart")
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, actionTimeout)
	defer cancel()

	switch in.Action {
	case "start":
		err = s.Podman.Start(cctx, v.ContainerName)
	case "stop":
		monitor.ExpectStop(v.ContainerName)
		err = s.Podman.Stop(cctx, v.ContainerName, stopTimeout)
	case "restart":
		monitor.ExpectStop(v.ContainerName)
		err = s.Podman.Restart(cctx, v.ContainerName, stopTimeout)
	}
	if errors.Is(err, podman.ErrNotFound) {
		return nil, huma.Error409Conflict("container no longer exists")
	}
	if err != nil {
		s.audit(ctx, rc, store.SevCritical, "vpn."+in.Action+".failed", v, "Tunnel action failed", err.Error())
		return nil, huma.Error502BadGateway("podman action failed: " + err.Error())
	}
	desired := store.DesiredRunning
	if in.Action == "stop" {
		desired = store.DesiredStopped
	}
	_ = s.Store.SetDesiredState(cctx, v.ID, desired)
	s.audit(ctx, rc, store.SevInfo, "vpn."+in.Action, v, "Tunnel "+in.Action+" executed", "")
	s.Monitor.Refresh(context.WithoutCancel(ctx), v.ID)
	return nil, nil
}

type logSourcesOut struct {
	Body struct {
		Sources []string `json:"sources"`
	}
}

func (s *Server) handleLogSources(ctx context.Context, in *vpnIDInput) (*logSourcesOut, error) {
	rc, err := s.resolveOperational(ctx, in.OpAuthHeaders)
	if err != nil {
		return nil, err
	}
	v, err := s.loadVPN(ctx, rc, in.ID, nil, "")
	if err != nil {
		return nil, err
	}
	sources := []string{containerLog}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	cmd := []string{"sh", "-c", fmt.Sprintf("ls -1 %s/*.log 2>/dev/null || true", logDir)}
	if raw, err := s.Podman.ExecOutput(cctx, v.ContainerName, cmd, 16<<10); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			base := line[strings.LastIndexByte(line, '/')+1:]
			if logFileRe.MatchString(base) {
				sources = append(sources, base)
			}
		}
	}
	if v.Type == "forti" {
		sources = append(sources, samlLogSource)
	}
	return &logSourcesOut{Body: struct {
		Sources []string `json:"sources"`
	}{Sources: sources}}, nil
}

type logsInput struct {
	OpAuthHeaders
	ID     int64  `path:"id"`
	Source string `query:"source" default:"container"`
	Tail   int    `query:"tail" default:"200" minimum:"1" maximum:"2000"`
	Follow bool   `query:"follow" default:"true"`
}

func (s *Server) handleLogs(ctx context.Context, in *logsInput) (*huma.StreamResponse, error) {
	rc, err := s.resolveOperational(ctx, in.OpAuthHeaders)
	if err != nil {
		return nil, err
	}
	v, err := s.loadVPN(ctx, rc, in.ID, nil, "")
	if err != nil {
		return nil, err
	}
	src := strings.TrimSpace(in.Source)
	if src == "" {
		src = containerLog
	}
	var filePath string
	switch src {
	case containerLog:
	case samlLogSource:
		filePath = samlLogPath
	default:
		if !logFileRe.MatchString(src) {
			return nil, huma.Error400BadRequest("invalid log source")
		}
		filePath = logDir + "/" + src
	}

	tail := in.Tail
	if tail <= 0 {
		tail = defaultTail
	}
	if tail > maxTail {
		tail = maxTail
	}

	return &huma.StreamResponse{
		Body: func(hctx huma.Context) {
			hctx.SetHeader("Content-Type", "text/event-stream")
			hctx.SetHeader("Cache-Control", "no-cache")
			hctx.SetHeader("X-Accel-Buffering", "no")

			w := hctx.BodyWriter()
			fl, _ := w.(http.Flusher)

			streamCtx, cancel := context.WithCancel(hctx.Context())
			defer cancel()

			if filePath == "" {
				body, err := s.Podman.Logs(streamCtx, v.ContainerName, tail, in.Follow)
				if err != nil {
					_, _ = fmt.Fprintf(w, "event: error\ndata: %s\n\n", err.Error())
					if fl != nil {
						fl.Flush()
					}
					return
				}
				defer body.Close()
				_ = podman.ForEachLine(body, func(_, line string) error {
					_, err := fmt.Fprintf(w, "data: %s\n\n", line)
					if fl != nil {
						fl.Flush()
					}
					return err
				})
				return
			}

			var tailPID atomic.Value
			if in.Follow {
				defer func() {
					if p, _ := tailPID.Load().(string); p != "" && pidRe.MatchString(p) {
						kctx, kcancel := context.WithTimeout(context.Background(), 3*time.Second)
						defer kcancel()
						_, _ = s.Podman.ExecOutput(kctx, v.ContainerName, []string{"kill", p}, 1024)
					}
				}()
			}

			cmd := []string{"tail", "-n", fmt.Sprintf("%d", tail), filePath}
			if in.Follow {
				cmd = []string{"sh", "-c", fmt.Sprintf("echo %s$$; exec timeout %s tail -n %d -F %s", pidMarker, followDeadline, tail, filePath)}
			}
			body, err := s.Podman.Exec(streamCtx, v.ContainerName, cmd)
			if err != nil {
				_, _ = fmt.Fprintf(w, "event: error\ndata: %s\n\n", err.Error())
				if fl != nil {
					fl.Flush()
				}
				return
			}
			defer body.Close()
			_ = podman.ForEachLine(body, func(_, line string) error {
				if strings.HasPrefix(line, pidMarker) {
					tailPID.Store(strings.TrimPrefix(line, pidMarker))
					return nil
				}
				_, err := fmt.Fprintf(w, "data: %s\n\n", line)
				if fl != nil {
					fl.Flush()
				}
				return err
			})
		},
	}, nil
}

func (s *Server) handleInventorySync(ctx context.Context, h *OpAuthHeaders) (*struct{}, error) {
	rc, err := s.resolveOperational(ctx, *h)
	if err != nil {
		return nil, err
	}
	if !rc.Access.Settings() {
		return nil, huma.Error403Forbidden("requires global settings permission")
	}
	if err := s.Inventory.Sync(ctx); err != nil {
		return nil, huma.Error502BadGateway("inventory sync failed: " + err.Error())
	}
	return nil, nil
}
