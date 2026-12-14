// Binary vpnhub-api runs the standalone VPN Hub REST API server, healthcheck,
// or offline OpenAPI 3.1 contract export.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/moonlipe/vpnhub-api/internal/api"
	"github.com/moonlipe/vpnhub-api/internal/auth"
	"github.com/moonlipe/vpnhub-api/internal/bootstate"
	"github.com/moonlipe/vpnhub-api/internal/config"
	"github.com/moonlipe/vpnhub-api/internal/inventory"
	"github.com/moonlipe/vpnhub-api/internal/mailer"
	"github.com/moonlipe/vpnhub-api/internal/monitor"
	"github.com/moonlipe/vpnhub-api/internal/podman"
	"github.com/moonlipe/vpnhub-api/internal/store"
	"github.com/moonlipe/vpnhub-api/internal/tunnels"
)

func main() {
	sub := "serve"
	args := os.Args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		args = args[1:]
	}

	switch sub {
	case "serve":
		if err := runServe(); err != nil {
			slog.Error("fatal", "err", err)
			os.Exit(1)
		}
	case "healthcheck":
		if err := runHealthcheck(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "openapi":
		if err := runOpenAPI(args); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q (expected serve, healthcheck, or openapi)\n", sub)
		os.Exit(2)
	}
}

func runOpenAPI(args []string) error {
	fs := flag.NewFlagSet("openapi", flag.ContinueOnError)
	outPath := fs.String("o", "openapi.yaml", "output YAML file path (or '-' for stdout)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	b, err := api.NewContractAPI().OpenAPIYAML()
	if err != nil {
		return err
	}
	if *outPath == "-" {
		_, err = os.Stdout.Write(b)
		return err
	}
	return os.WriteFile(*outPath, b, 0o644)
}

func runHealthcheck() error {
	port := strings.TrimSpace(os.Getenv("VPNHUB_PORT"))
	if port == "" {
		port = "8080"
	}
	cl := &http.Client{Timeout: 3 * time.Second}
	resp, err := cl.Get("http://" + net.JoinHostPort("127.0.0.1", port) + "/healthz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz status %d", resp.StatusCode)
	}
	return nil
}

func runServe() error {
	log := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	st, err := store.Open(cfg.DataDir)
	if err != nil {
		return err
	}
	defer st.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := st.SeedAllowedDomainsIfEmpty(ctx, cfg.AllowedEmailDomains); err != nil {
		return fmt.Errorf("seed allowed domains: %w", err)
	}

	authMgr := auth.New(st, cfg.SessionTTL)
	created, bootPW, err := authMgr.EnsureBootstrapAdmin(ctx, cfg.BootstrapUser)
	if err != nil {
		return err
	}
	if created {
		log.Warn("DISPOSABLE BOOTSTRAP SUPERADMIN CREATED — create a verified superadmin and delete this account",
			"username", cfg.BootstrapUser, "password", bootPW)
	} else if warn, _ := authMgr.BootstrapWarning(ctx); warn {
		log.Warn("disposable bootstrap superadmin is still active; replace and delete it as soon as possible")
	}

	pm := podman.New(cfg.PodmanSocket)
	if err := pm.Ping(ctx); err != nil {
		log.Warn("podman socket unreachable at startup; running in degraded mode", "socket", cfg.PodmanSocket, "err", err)
	}

	inv := inventory.New(pm, st, cfg.ImageMatch, log)
	mon := monitor.New(pm, st, inv, log, cfg.MetricsInterval)
	tun := tunnels.NewManager(pm, cfg.VPNImage)
	tun.BindIP = cfg.ForwardBindIP
	rest := &bootstate.Restorer{PM: pm, St: st, Inv: inv, Mon: mon, Log: log}
	ml := mailer.NewSMTP(cfg.SMTP)

	srv := api.New(api.Options{
		Store:          st,
		Podman:         pm,
		Inventory:      inv,
		Monitor:        mon,
		Tunnels:        tun,
		Auth:           authMgr,
		Limiter:        auth.NewLimiter(8, 15*time.Minute, 15*time.Minute),
		Mailer:         ml,
		CORSOrigins:    cfg.CORSOrigins,
		PublicURL:      cfg.PublicURL,
		EmailVerifyTTL: cfg.EmailVerifyTTL,
		Log:            log,
	})

	go inv.Run(ctx, cfg.SyncInterval)
	go mon.Run(ctx)
	go rest.Run(ctx)
	go runRetentionLoop(ctx, st, log)

	httpSrv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Info("vpnhub-api listening", "addr", cfg.Addr, "data_dir", cfg.DataDir)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		log.Info("shutting down vpnhub-api")
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return httpSrv.Shutdown(shutCtx)
	}
}

func runRetentionLoop(ctx context.Context, st *store.Store, log *slog.Logger) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = st.PurgeExpiredAccountSessions(ctx)
			_ = st.PurgeExpiredPendingRegistrations(ctx)
			_ = st.PurgeSamples(ctx, time.Now().Add(-30*24*time.Hour))
			_ = st.PurgeEvents(ctx, time.Now().Add(-30*24*time.Hour))
		}
	}
}
