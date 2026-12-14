// Package api exposes the Huma v2 OpenAPI 3.1 REST API for vpnhub-api.
package api

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"

	"github.com/moonlipe/vpnhub-api/internal/auth"
	"github.com/moonlipe/vpnhub-api/internal/inventory"
	"github.com/moonlipe/vpnhub-api/internal/mailer"
	"github.com/moonlipe/vpnhub-api/internal/monitor"
	"github.com/moonlipe/vpnhub-api/internal/podman"
	"github.com/moonlipe/vpnhub-api/internal/store"
	"github.com/moonlipe/vpnhub-api/internal/tunnels"
)

type Options struct {
	Store          *store.Store
	Podman         *podman.Client
	Inventory      *inventory.Inventory
	Monitor        *monitor.Monitor
	Tunnels        *tunnels.Manager
	Auth           *auth.Manager
	Limiter        *auth.Limiter
	Mailer         mailer.Mailer
	CORSOrigins    []string
	PublicURL      string
	EmailVerifyTTL time.Duration
	Log            *slog.Logger
}

type Server struct {
	Options
	mux         *http.ServeMux
	humaAPI     huma.API
	corsAllowed map[string]struct{}
}

type reqMeta struct {
	ip string
	ua string
}

type metaCtxKey struct{}

// New builds the HTTP server and registers all OpenAPI 3.1 operations.
func New(o Options) *Server {
	if o.Log == nil {
		o.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if o.EmailVerifyTTL <= 0 {
		o.EmailVerifyTTL = 24 * time.Hour
	}
	corsMap := make(map[string]struct{}, len(o.CORSOrigins))
	for _, orig := range o.CORSOrigins {
		orig = strings.TrimRight(strings.TrimSpace(orig), "/")
		if orig != "" {
			corsMap[orig] = struct{}{}
		}
	}

	mux := http.NewServeMux()
	cfg := huma.DefaultConfig("VPN Hub API", "1.0.0")
	cfg.Info.Description = "Standalone API-first REST backend for managing local Podman VPN tunnels."
	if cfg.Components == nil {
		cfg.Components = &huma.Components{}
	}
	cfg.Components.SecuritySchemes = map[string]*huma.SecurityScheme{
		"AccountBearer": {
			Type:        "http",
			Scheme:      "bearer",
			Description: "Zone 1 Account Session token issued by POST /api/v1/account/login (user + password). Valid only on /api/v1/account/*.",
		},
		"ApiKeyAuth": {
			Type:        "apiKey",
			In:          "header",
			Name:        "X-API-Key",
			Description: "Zone 2 Operational API Key identifier (vhk_...). Must be paired with X-API-Secret.",
		},
		"ApiSecretAuth": {
			Type:        "apiKey",
			In:          "header",
			Name:        "X-API-Secret",
			Description: "Zone 2 Operational API Secret (vhs_...). Must be paired with X-API-Key.",
		},
	}

	api := humago.New(mux, cfg)
	s := &Server{
		Options:     o,
		mux:         mux,
		humaAPI:     api,
		corsAllowed: corsMap,
	}
	s.registerRoutes()
	return s
}

// NewContractAPI creates a Server solely for offline OpenAPI specification export.
func NewContractAPI() *Server {
	return New(Options{})
}

// OpenAPIYAML serializes the OpenAPI 3.1 document as YAML.
func (s *Server) OpenAPIYAML() ([]byte, error) {
	return s.humaAPI.OpenAPI().YAML()
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")

	if origin := strings.TrimRight(r.Header.Get("Origin"), "/"); origin != "" {
		if _, ok := s.corsAllowed[origin]; ok {
			h.Set("Access-Control-Allow-Origin", origin)
			h.Set("Vary", "Origin")
			h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-API-Key, X-API-Secret")
			h.Set("Access-Control-Max-Age", "600")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}

	ctx := context.WithValue(r.Context(), metaCtxKey{}, reqMeta{
		ip: extractClientIP(r),
		ua: r.UserAgent(),
	})
	s.mux.ServeHTTP(w, r.WithContext(ctx))
}

func clientMeta(ctx context.Context) reqMeta {
	if m, ok := ctx.Value(metaCtxKey{}).(reqMeta); ok {
		return m
	}
	return reqMeta{}
}

func extractClientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		if i := strings.IndexByte(xff, ','); i > 0 {
			xff = xff[:i]
		}
		return strings.TrimSpace(xff)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

var (
	secAccount = []map[string][]string{{"AccountBearer": {}}}
	secOp      = []map[string][]string{{"ApiKeyAuth": {}, "ApiSecretAuth": {}}}
)

func (s *Server) registerRoutes() {
	s.registerHealth()
	s.registerOnboardingRoutes()
	s.registerAccountRoutes()
	s.registerVPNRoutes()
	s.registerTunnelRoutes()
	s.registerAdminRoutes()
}

type healthOut struct {
	Status int `status:"-"`
	Body   struct {
		DB     string `json:"db"`
		Podman string `json:"podman"`
	}
}

func (s *Server) registerHealth() {
	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "get-healthz",
		Method:      http.MethodGet,
		Path:        "/healthz",
		Summary:     "Check database and Podman socket health",
		Tags:        []string{"System"},
	}, func(ctx context.Context, _ *struct{}) (*healthOut, error) {
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		out := &healthOut{Status: http.StatusOK}
		out.Body.DB = "ok"
		out.Body.Podman = "ok"
		if s.Store == nil {
			out.Body.DB = "not initialized"
			out.Status = http.StatusServiceUnavailable
		} else if err := s.Store.Ping(cctx); err != nil {
			out.Body.DB = err.Error()
			out.Status = http.StatusServiceUnavailable
		}
		if s.Podman == nil {
			out.Body.Podman = "not initialized"
			out.Status = http.StatusServiceUnavailable
		} else if err := s.Podman.Ping(cctx); err != nil {
			out.Body.Podman = err.Error()
			out.Status = http.StatusServiceUnavailable
		}
		return out, nil
	})
}

// ---------------------------------------------------------------- Zone 1 & Zone 2 Auth Resolvers

type accountCtx struct {
	User     *store.User
	SessHash string
}

func (s *Server) resolveAccount(ctx context.Context, authorization string, allowPending bool) (*accountCtx, error) {
	const prefix = "Bearer "
	if !strings.HasPrefix(authorization, prefix) {
		return nil, huma.Error401Unauthorized("account bearer token required")
	}
	tok := strings.TrimSpace(strings.TrimPrefix(authorization, prefix))
	u, sessHash, err := s.Auth.ResolveAccountSession(ctx, tok)
	if errors.Is(err, auth.ErrUnauthorized) {
		return nil, huma.Error401Unauthorized("invalid or expired account session")
	}
	if err != nil {
		s.Log.Error("resolve account session failed", "err", err)
		return nil, huma.Error500InternalServerError("internal authentication error")
	}
	if u.MustChangePassword && !allowPending {
		return nil, huma.Error403Forbidden("password change required")
	}
	return &accountCtx{User: u, SessHash: sessHash}, nil
}

type opCtx struct {
	User   *store.User
	Key    *store.APIKey
	Access *store.Access
}

type OpAuthHeaders struct {
	APIKey    string `header:"X-API-Key" doc:"Operational API key ID"`
	APISecret string `header:"X-API-Secret" doc:"Operational API secret"`
}

func (s *Server) resolveOperational(ctx context.Context, h OpAuthHeaders) (*opCtx, error) {
	u, k, err := s.Auth.ResolveAPIKey(ctx, strings.TrimSpace(h.APIKey), strings.TrimSpace(h.APISecret))
	if errors.Is(err, auth.ErrUnauthorized) {
		return nil, huma.Error401Unauthorized("invalid or revoked API credentials")
	}
	if errors.Is(err, auth.ErrUserDisabled) {
		return nil, huma.Error403Forbidden("user account is disabled")
	}
	if errors.Is(err, auth.ErrPasswordChangeReq) {
		return nil, huma.Error403Forbidden("password change required")
	}
	if err != nil {
		s.Log.Error("resolve API key failed", "err", err)
		return nil, huma.Error500InternalServerError("internal authentication error")
	}
	acc, err := s.Store.AccessFor(ctx, u)
	if err != nil {
		s.Log.Error("load access failed", "err", err)
		return nil, huma.Error500InternalServerError("internal authorization error")
	}
	return &opCtx{User: u, Key: k, Access: acc}, nil
}

func (s *Server) audit(ctx context.Context, rc *opCtx, sev, action string, v *store.VPN, message, detail string) {
	meta := clientMeta(ctx)
	e := store.Event{
		Severity: sev,
		Kind:     store.KindAudit,
		Action:   action,
		Source:   "api",
		Message:  message,
		Detail:   detail,
		IP:       meta.ip,
	}
	if rc != nil && rc.User != nil {
		uid := rc.User.ID
		e.ActorUserID = &uid
		if rc.Key != nil {
			kid := rc.Key.ID
			e.ActorKeyID = &kid
			e.Actor = rc.User.Username + " [" + rc.Key.Name + "]"
		} else {
			e.Actor = rc.User.Username
		}
	}
	if v != nil {
		vid := v.ID
		e.VPNID = &vid
		e.Source = v.ContainerName
	}
	if _, err := s.Store.AddEvent(context.WithoutCancel(ctx), e); err != nil {
		s.Log.Error("failed to write audit event", "err", err, "action", action)
	}
}

func (s *Server) auditUser(ctx context.Context, u *store.User, sev, action, message, detail string) {
	s.audit(ctx, &opCtx{User: u}, sev, action, nil, message, detail)
}
